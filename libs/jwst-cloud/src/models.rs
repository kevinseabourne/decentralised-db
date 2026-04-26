use chrono::{DateTime, Utc};
use jwst_auth::IdentityId;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum PublicContent {
    Article(Article),
    Comment(Comment),
    Reaction(Reaction),
    Video(Video),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Article {
    pub article_id: Uuid,
    pub user_id: IdentityId,
    pub title: String,
    pub body: String,
    pub tags: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Comment {
    pub comment_id: Uuid,
    pub article_id: Uuid,
    pub user_id: IdentityId,
    pub body: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Reaction {
    pub target_type: String, // "article" | "comment" | "video"
    pub target_id: Uuid,
    pub user_id: IdentityId,
    pub reaction: String, // like, love, etc.
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Video {
    pub video_id: Uuid,
    pub user_id: IdentityId,
    pub title: String,
    pub url: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PrivacySettings {
    pub enable_cloud_sync: bool,
    pub auto_publish: bool,
    pub share_analysis: bool,
    pub share_charts: bool,
    pub allow_comments: bool,
    pub allow_collaboration: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DataExport {
    pub articles: Vec<Article>,
    pub comments: Vec<Comment>,
    pub reactions: Vec<Reaction>,
    pub videos: Vec<Video>,
}
