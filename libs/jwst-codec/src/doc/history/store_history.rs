use std::{collections::HashMap, sync::Arc};

use crate::doc::{store::DocStore, store::StoreRef, *};
use crate::sync::RwLock;

/// Action type for history entries
#[derive(Debug, Clone, PartialEq)]
pub enum HistoryAction {
    Update,
    Delete,
}

/// A single history entry
#[derive(Debug, Clone)]
pub struct History {
    pub id: String,
    pub field_name: Option<String>,
    pub parent: Vec<String>,
    pub content: String,
    pub action: HistoryAction,
}

/// Options for querying history
#[derive(Clone, Default)]
pub struct HistoryOptions {
    pub client: Option<u64>,
    /// Only available when client is set
    pub skip: Option<usize>,
    /// Only available when client is set
    pub limit: Option<usize>,
}

/// Manager for document history tracking
#[derive(Debug, Clone, Default)]
pub struct StoreHistory {
    store: StoreRef,
    parents: Arc<RwLock<HashMap<Id, Somr<Item>>>>,
}

enum ParentNode {
    Root(String),
    Node(Somr<Item>),
    Unknown,
}

impl StoreHistory {
    pub(crate) fn new(store: &StoreRef) -> Self {
        Self {
            store: store.clone(),
            ..Default::default()
        }
    }

    pub fn resolve(&self) {
        let store = self.store.read().unwrap();
        self.resolve_with_store(&store);
    }

    pub(crate) fn resolve_with_store(&self, store: &DocStore) {
        let mut parents = self.parents.write().unwrap();

        for node in store.items.values().flat_map(|items| items.iter()) {
            let node = node.as_item();
            if let Some(item) = node.get() {
                parents
                    .entry(item.id)
                    .and_modify(|e| {
                        if *e != node {
                            *e = node.clone();
                        }
                    })
                    .or_insert(node.clone());
            }
        }
    }

    pub fn parse_update(&self, update: &Update) -> Vec<History> {
        let mut store_items = Vec::new();

        // Collect all items from the update
        for structs in update.structs.values() {
            for node in structs.iter() {
                if let Some(item) = node.as_item().get() {
                    store_items.push(item.clone());
                }
            }
        }

        // Sort items by clock
        store_items.sort_by_key(|item| item.id.clock);

        // Convert to references for parse_items
        let item_refs = store_items.iter().collect::<Vec<_>>();
        self.parse_items(item_refs)
    }

    pub fn parse_delete_sets(
        &self,
        old_sets: &ClientMap<OrderRange>,
        new_sets: &ClientMap<OrderRange>,
    ) -> Vec<History> {
        let store = self.store.read().unwrap();
        let deleted_items = new_sets
            .iter()
            .filter_map(|(id, new_range)| {
                // diff range if old range exists, or use new range
                let range = old_sets
                    .get(id)
                    .map(|r| r.diff_range(new_range).into())
                    .unwrap_or(new_range.clone());
                (!range.is_empty()).then_some((id, range))
            })
            .filter_map(|(client, range)| {
                // check items contains in deleted range
                store.items.get(client).map(move |items| {
                    items
                        .iter()
                        .filter(move |i| range.contains(i.clock()))
                        .filter_map(|i| i.as_item().get().cloned())
                })
            })
            .flatten()
            .collect();

        self.parse_deleted_items(deleted_items)
    }

    pub fn parse_store(&self, options: HistoryOptions) -> Vec<History> {
        let store = self.store.read().unwrap();
        let mut store_items = Vec::new();

        let client = options
            .client
            .as_ref()
            .and_then(|client| client.ne(&0).then_some(client));

        // Collect items based on client filter
        if let Some(client) = client {
            if let Some(items) = store.items.get(client) {
                for node in items.iter() {
                    if let Some(item) = node.as_item().get() {
                        store_items.push(item.clone());
                    }
                }
            }
        } else {
            // Collect all items from all clients
            for items in store.items.values() {
                for node in items.iter() {
                    if let Some(item) = node.as_item().get() {
                        store_items.push(item.clone());
                    }
                }
            }
        }

        // Sort items by clock
        store_items.sort_by_key(|item| item.id.clock);

        // Apply skip and limit if client is set
        if client.is_some() {
            if let Some(skip) = options.skip {
                store_items = store_items.into_iter().skip(skip).collect();
            }
            if let Some(limit) = options.limit {
                store_items = store_items.into_iter().take(limit).collect();
            }
        }

        // Convert to references for parse_items
        let item_refs = store_items.iter().collect::<Vec<_>>();
        self.parse_items(item_refs)
    }

    fn parse_items(&self, store_items: Vec<&Item>) -> Vec<History> {
        let parents = self.parents.read().unwrap();
        let mut histories = vec![];

        for item in store_items {
            if item.deleted() {
                continue;
            }

            histories.push(History {
                id: item.id.to_string(),
                field_name: item.parent_sub.as_ref().map(|s| s.to_string()),
                parent: Self::parse_path(item, &parents),
                content: Value::from(&item.content).to_string(),
                action: HistoryAction::Update,
            })
        }

        histories
    }

    fn parse_deleted_items(&self, deleted_items: Vec<Item>) -> Vec<History> {
        let parents = self.parents.read().unwrap();
        let mut histories = vec![];

        for item in deleted_items {
            histories.push(History {
                id: item.id.to_string(),
                field_name: item.parent_sub.as_ref().map(|s| s.to_string()),
                parent: Self::parse_path(&item, &parents),
                content: Value::from(&item.content).to_string(),
                action: HistoryAction::Delete,
            })
        }

        histories
    }

    fn parse_path(item: &Item, parents: &HashMap<Id, Somr<Item>>) -> Vec<String> {
        let mut path = Vec::new();
        let mut cur = item.clone();

        while let Some(node) = cur.find_node_with_parent_info() {
            path.push(Self::get_node_name(&node));

            if let Some(ref parent) = node.parent {
                match Self::get_parent(parents, parent) {
                    ParentNode::Root(name) => {
                        path.push(name);
                        break;
                    }
                    ParentNode::Node(parent) => {
                        if let Some(parent) = parent.get() {
                            cur = parent.clone();
                        } else {
                            break;
                        }
                    }
                    ParentNode::Unknown => {
                        break;
                    }
                }
            } else {
                break;
            }
        }

        path.reverse();
        path
    }

    fn get_node_name(node: &Item) -> String {
        node.parent_sub
            .as_ref()
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("#{}", node.id))
    }

    fn get_parent(parents: &HashMap<Id, Somr<Item>>, parent_info: &Parent) -> ParentNode {
        match parent_info {
            Parent::String(s) => ParentNode::Root(s.to_string()),
            Parent::Type(ty) => {
                // Try to find item associated with this type
                if let Some(ty_inner) = ty.ty() {
                    if let Some(item) = ty_inner.item.get() {
                        if let Some(parent) = parents.get(&item.id) {
                            return ParentNode::Node(parent.clone());
                        }
                    }
                }
                ParentNode::Unknown
            }
            _ => ParentNode::Unknown,
        }
    }
}
