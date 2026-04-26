mod database;
mod utils;

use std::ops::Deref;

#[cfg(test)]
#[cfg(feature = "postgres")]
pub(super) use database::full_migration_stress_test;
use database::DocDBStorage;
#[cfg(test)]
pub(super) use database::{
    docs_storage_ambiguous_root_guid_fails_closed_test, docs_storage_partial_test, docs_storage_test,
    docs_storage_workspace_guid_isolation_test,
};
use tokio::sync::{broadcast::Sender, RwLock};

use super::*;

#[derive(Clone)]
pub struct SharedDocDBStorage(pub(super) Arc<DocDBStorage>);

impl SharedDocDBStorage {
    pub async fn init_with_pool(pool: DatabaseConnection, bucket: Arc<Bucket>) -> JwstStorageResult<Self> {
        Ok(Self(Arc::new(DocDBStorage::init_with_pool(pool, bucket).await?)))
    }

    pub async fn init_pool(database: &str) -> JwstStorageResult<Self> {
        Ok(Self(Arc::new(DocDBStorage::init_pool(database).await?)))
    }

    pub fn remote(&self) -> &RwLock<HashMap<String, Sender<Vec<u8>>>> {
        self.0.remote()
    }
}

impl Deref for SharedDocDBStorage {
    type Target = DocDBStorage;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[cfg(test)]
mod test {
    use std::{collections::HashSet, time::Instant};

    use jwst_storage_migration::Migrator;
    use rand::random;
    use sea_orm_migration::MigratorTrait;
    use tokio::task::JoinSet;

    use super::{error, info, DocStorage, SharedDocDBStorage};
    use crate::{JwstStorageError, JwstStorageResult};

    async fn create_workspace_stress_test(storage: SharedDocDBStorage, range: usize) -> JwstStorageResult<()> {
        let mut join_set = JoinSet::new();
        let mut set = HashSet::new();

        for _ in 0..range {
            let id = random::<u64>().to_string();
            set.insert(id.clone());
            let storage = storage.clone();

            join_set.spawn(async move {
                info!("create workspace: {}", id);
                let workspace = storage.get_or_create_workspace(id.clone()).await?;
                info!("create workspace finish: {}", id);
                assert_eq!(workspace.id(), id);
                Ok::<_, JwstStorageError>(())
            });
        }

        drain_workspace_tasks(&mut join_set).await?;

        for (i, id) in set.iter().enumerate() {
            let storage = storage.clone();
            info!("check {i}: {id}");
            let id = id.clone();
            join_set.spawn(async move {
                info!("get workspace: {}", id);
                let workspace = storage.get_or_create_workspace(id.clone()).await?;
                assert_eq!(workspace.id(), id);
                Ok::<_, JwstStorageError>(())
            });
        }

        drain_workspace_tasks(&mut join_set).await?;

        Ok(())
    }

    async fn drain_workspace_tasks(join_set: &mut JoinSet<Result<(), JwstStorageError>>) -> JwstStorageResult<()> {
        while let Some(ret) = join_set.join_next().await {
            match ret.map_err(JwstStorageError::DocMerge)? {
                Ok(()) => {}
                Err(error) => {
                    error!("workspace stress task failed: {error}");
                    return Err(error);
                }
            }
        }

        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn sqlite_create_workspace_stress_test_faster() -> anyhow::Result<()> {
        jwst_logger::init_logger("jwst-storage");
        let storage = SharedDocDBStorage::init_pool("sqlite::memory:").await?;
        Migrator::up(&storage.0.pool, None).await.unwrap();
        create_workspace_stress_test(storage.clone(), 100).await?;

        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn sqlite_in_memory_workspace_stress_budget_test() -> anyhow::Result<()> {
        jwst_logger::init_logger("jwst-storage");
        let storage = SharedDocDBStorage::init_pool("sqlite::memory:").await?;
        Migrator::up(&storage.0.pool, None).await.unwrap();

        let start = Instant::now();
        create_workspace_stress_test(storage.clone(), 100).await?;

        assert!(
            start.elapsed().as_secs_f32() < 5.0,
            "in-memory sqlite stress path regressed: {:?}",
            start.elapsed()
        );

        Ok(())
    }

    #[ignore = "for stress testing"]
    #[tokio::test(flavor = "multi_thread")]
    async fn sqlite_create_workspace_stress_test() -> anyhow::Result<()> {
        jwst_logger::init_logger("jwst-storage");
        let storage = SharedDocDBStorage::init_pool("sqlite::memory:").await?;
        Migrator::up(&storage.0.pool, None).await.unwrap();
        create_workspace_stress_test(storage.clone(), 10000).await?;

        Ok(())
    }

    #[ignore = "for stress testing"]
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn postgres_create_workspace_stress_test() -> anyhow::Result<()> {
        jwst_logger::init_logger("jwst-storage");
        let storage = SharedDocDBStorage::init_pool("postgresql://affine:affine@localhost:5432/affine_binary").await?;
        create_workspace_stress_test(storage.clone(), 10000).await?;

        Ok(())
    }

    #[ignore = "for stress testing"]
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn mysql_create_workspace_stress_test() -> anyhow::Result<()> {
        // jwst_logger::init_logger();
        let storage = SharedDocDBStorage::init_pool("mysql://affine:affine@localhost:3306/affine_binary").await?;
        create_workspace_stress_test(storage.clone(), 10000).await?;

        Ok(())
    }
}
