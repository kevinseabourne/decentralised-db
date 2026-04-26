use sea_orm_migration::prelude::*;

use super::schemas::Docs;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_index(
                Index::create()
                    .name("docs_workspace_guid")
                    .table(Docs::Table)
                    .col(Docs::Workspace)
                    .col(Docs::Guid)
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_index(Index::drop().name("docs_workspace_guid").to_owned())
            .await
    }
}
