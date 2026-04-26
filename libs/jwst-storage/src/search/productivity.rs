use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

/// Tag for categorizing documents
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct Tag {
    pub name: String,
    pub color: Option<String>,
    pub description: Option<String>,
    pub created_at: DateTime<Utc>,
}

impl Tag {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            color: None,
            description: None,
            created_at: Utc::now(),
        }
    }

    pub fn with_color(mut self, color: impl Into<String>) -> Self {
        self.color = Some(color.into());
        self
    }

    pub fn with_description(mut self, desc: impl Into<String>) -> Self {
        self.description = Some(desc.into());
        self
    }
}

/// Collection for organizing related documents
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Collection {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub icon: Option<String>,
    pub color: Option<String>,
    pub parent_id: Option<String>, // For nested collections
    pub view_type: ViewType,
    pub sort_order: SortOrder,
    pub filters: Vec<CollectionFilter>,
    pub is_smart: bool,        // Smart collections based on search queries
    pub query: Option<String>, // Search query for smart collections
    pub created_at: DateTime<Utc>,
    pub modified_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ViewType {
    List,
    Grid,
    Board,
    Timeline,
    Gallery,
    Calendar,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SortOrder {
    Manual,
    AlphabeticalAsc,
    AlphabeticalDesc,
    CreatedAsc,
    CreatedDesc,
    ModifiedAsc,
    ModifiedDesc,
    Custom(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollectionFilter {
    pub field: String,
    pub operator: FilterOperator,
    pub value: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum FilterOperator {
    Equals,
    NotEquals,
    Contains,
    NotContains,
    StartsWith,
    EndsWith,
    GreaterThan,
    LessThan,
    Between,
    In,
    NotIn,
}

impl Collection {
    pub fn new(id: impl Into<String>, name: impl Into<String>) -> Self {
        let now = Utc::now();
        Self {
            id: id.into(),
            name: name.into(),
            description: None,
            icon: None,
            color: None,
            parent_id: None,
            view_type: ViewType::List,
            sort_order: SortOrder::Manual,
            filters: Vec::new(),
            is_smart: false,
            query: None,
            created_at: now,
            modified_at: now,
        }
    }

    pub fn smart(id: impl Into<String>, name: impl Into<String>, query: impl Into<String>) -> Self {
        let mut collection = Self::new(id, name);
        collection.is_smart = true;
        collection.query = Some(query.into());
        collection
    }
}

/// Productivity metadata for documents and blocks
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProductivityMetadata {
    pub is_favorite: bool,
    pub tags: HashSet<String>,
    pub collections: HashSet<String>,
    pub priority: Option<Priority>,
    pub status: Option<Status>,
    pub due_date: Option<DateTime<Utc>>,
    pub reminder: Option<DateTime<Utc>>,
    pub custom_fields: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum Priority {
    Low,
    Medium,
    High,
    Urgent,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum Status {
    Draft,
    InProgress,
    Review,
    Complete,
    Archived,
    Custom(String),
}

impl ProductivityMetadata {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn favorite(mut self) -> Self {
        self.is_favorite = true;
        self
    }

    pub fn add_tag(mut self, tag: impl Into<String>) -> Self {
        self.tags.insert(tag.into());
        self
    }

    pub fn add_tags<I, S>(mut self, tags: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        for tag in tags {
            self.tags.insert(tag.into());
        }
        self
    }

    pub fn add_to_collection(mut self, collection_id: impl Into<String>) -> Self {
        self.collections.insert(collection_id.into());
        self
    }

    pub fn with_priority(mut self, priority: Priority) -> Self {
        self.priority = Some(priority);
        self
    }

    pub fn with_status(mut self, status: Status) -> Self {
        self.status = Some(status);
        self
    }

    pub fn with_due_date(mut self, date: DateTime<Utc>) -> Self {
        self.due_date = Some(date);
        self
    }
}

/// Manager for productivity features
pub struct ProductivityManager {
    tags: HashMap<String, Tag>,
    collections: HashMap<String, Collection>,
}

impl Default for ProductivityManager {
    fn default() -> Self {
        Self::new()
    }
}

impl ProductivityManager {
    pub fn new() -> Self {
        Self {
            tags: HashMap::new(),
            collections: HashMap::new(),
        }
    }

    pub fn create_tag(&mut self, tag: Tag) -> &Tag {
        self.tags.entry(tag.name.clone()).or_insert(tag)
    }

    pub fn get_tag(&self, name: &str) -> Option<&Tag> {
        self.tags.get(name)
    }

    pub fn list_tags(&self) -> Vec<&Tag> {
        self.tags.values().collect()
    }

    pub fn create_collection(&mut self, collection: Collection) -> &Collection {
        self.collections.entry(collection.id.clone()).or_insert(collection)
    }

    pub fn get_collection(&self, id: &str) -> Option<&Collection> {
        self.collections.get(id)
    }

    pub fn list_collections(&self) -> Vec<&Collection> {
        self.collections.values().collect()
    }

    pub fn get_collection_hierarchy(&self) -> Vec<&Collection> {
        // Return collections organized by parent-child relationships
        let mut root_collections: Vec<&Collection> =
            self.collections.values().filter(|c| c.parent_id.is_none()).collect();

        root_collections.sort_by_key(|c| &c.name);
        root_collections
    }

    pub fn get_smart_collections(&self) -> Vec<&Collection> {
        self.collections.values().filter(|c| c.is_smart).collect()
    }

    /// Get suggested tags based on content
    pub fn suggest_tags(&self, content: &str) -> Vec<String> {
        // Simple implementation - in production, use ML or more sophisticated matching
        let content_lower = content.to_lowercase();
        self.tags
            .keys()
            .filter(|tag| content_lower.contains(&tag.to_lowercase()))
            .cloned()
            .collect()
    }
}

/// Predefined productivity templates
pub mod templates {
    use super::*;

    pub fn gtd_collections() -> Vec<Collection> {
        vec![
            Collection::smart("inbox", "Inbox", "NOT tag:processed"),
            Collection::smart("next-actions", "Next Actions", "tag:next AND NOT status:complete"),
            Collection::smart("waiting-for", "Waiting For", "tag:waiting"),
            Collection::smart("someday-maybe", "Someday/Maybe", "tag:someday"),
            Collection::smart("projects", "Projects", "type:project"),
        ]
    }

    pub fn knowledge_base_tags() -> Vec<Tag> {
        vec![
            Tag::new("reference").with_color("#3B82F6"),
            Tag::new("idea").with_color("#10B981"),
            Tag::new("question").with_color("#F59E0B"),
            Tag::new("learn").with_color("#8B5CF6"),
            Tag::new("archive").with_color("#6B7280"),
        ]
    }

    pub fn project_status_tags() -> Vec<Tag> {
        vec![
            Tag::new("todo").with_color("#EF4444"),
            Tag::new("in-progress").with_color("#F59E0B"),
            Tag::new("review").with_color("#3B82F6"),
            Tag::new("done").with_color("#10B981"),
            Tag::new("blocked").with_color("#6B7280"),
        ]
    }
}
