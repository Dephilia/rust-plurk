//! Timeline-related API methods and types.
//!
//! This module provides methods for retrieving and posting plurks to timelines.

use crate::client::endpoints::{TIMELINE_GET_PLURKS, TIMELINE_PLURK_ADD};
use crate::client::PlurkClient;
use crate::error::Result;
use crate::types::HttpMethod;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// A plurk (micro-blog post).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Plurk {
    /// Plurk ID
    pub plurk_id: i64,

    /// Content of the plurk
    pub content: String,

    /// Content in raw format
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_raw: Option<String>,

    /// Qualifier (e.g., "says", "thinks", "loves")
    pub qualifier: String,

    /// Owner's user ID
    pub owner_id: i64,

    /// Posted timestamp
    #[serde(skip_serializing_if = "Option::is_none")]
    pub posted: Option<String>,

    /// Number of responses
    #[serde(default)]
    pub response_count: i32,

    /// Number of responses seen
    #[serde(default)]
    pub responses_seen: i32,

    /// Limited to users
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limited_to: Option<String>,

    /// Is unread
    #[serde(default)]
    pub is_unread: i32,

    /// Language
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lang: Option<String>,

    /// Plurk type
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plurk_type: Option<i32>,

    /// Qualifier translated
    #[serde(skip_serializing_if = "Option::is_none")]
    pub qualifier_translated: Option<String>,

    /// No comments
    #[serde(default)]
    pub no_comments: i32,

    /// Favorite count
    #[serde(default)]
    pub favorite_count: i32,

    /// Favorers (user IDs)
    #[serde(default)]
    pub favorers: Vec<i64>,

    /// Replurkable
    #[serde(default)]
    pub replurkable: bool,

    /// Replurked
    #[serde(default)]
    pub replurked: bool,

    /// Replurker IDs
    #[serde(default)]
    pub replurkers: Vec<i64>,

    /// Replurkers count
    #[serde(default)]
    pub replurkers_count: i32,
}

/// Timeline response containing plurks and user information.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimelineResponse {
    /// List of plurks
    #[serde(default)]
    pub plurks: Vec<Plurk>,

    /// User information map (user_id -> user data)
    #[serde(default)]
    pub plurk_users: HashMap<String, serde_json::Value>,
}

/// Qualifier for a plurk.
///
/// Qualifiers describe the type of action or emotion in a plurk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Qualifier {
    /// Default qualifier
    Says,
    /// Thinking
    Thinks,
    /// Loving something
    Loves,
    /// Hating something
    Hates,
    /// Wanting something
    Wants,
    /// Wishing for something
    Wishes,
    /// Asking something
    Asks,
    /// Has something
    Has,
    /// Will do something
    Will,
    /// Giving something
    Gives,
    /// Feeling something
    Feels,
    /// Being something
    Is,
    /// Was something
    Was,
    /// Sharing something
    Shares,
    /// Drawing something
    Draws,
    /// Buying something
    Buys,
    /// Selling something
    Sells,
    /// Reading something
    Reads,
    /// Watching something
    Watches,
    /// Playing something
    Plays,
    /// Listening to something
    Listens,
    /// Eating something
    Eats,
    /// Drinking something
    Drinks,
    /// Wondering something
    Wonders,
    /// Needing something
    Needs,
    /// Working on something
    WorksOn,
}

impl Qualifier {
    /// Converts the qualifier to its API string representation.
    pub fn as_str(&self) -> &'static str {
        match self {
            Qualifier::Says => "says",
            Qualifier::Thinks => "thinks",
            Qualifier::Loves => "loves",
            Qualifier::Hates => "hates",
            Qualifier::Wants => "wants",
            Qualifier::Wishes => "wishes",
            Qualifier::Asks => "asks",
            Qualifier::Has => "has",
            Qualifier::Will => "will",
            Qualifier::Gives => "gives",
            Qualifier::Feels => "feels",
            Qualifier::Is => "is",
            Qualifier::Was => "was",
            Qualifier::Shares => "shares",
            Qualifier::Draws => "draws",
            Qualifier::Buys => "buys",
            Qualifier::Sells => "sells",
            Qualifier::Reads => "reads",
            Qualifier::Watches => "watches",
            Qualifier::Plays => "plays",
            Qualifier::Listens => "listens_to",
            Qualifier::Eats => "eats",
            Qualifier::Drinks => "drinks",
            Qualifier::Wonders => "wonders",
            Qualifier::Needs => "needs",
            Qualifier::WorksOn => "works_on",
        }
    }
}

/// Options for retrieving plurks from the timeline.
#[derive(Debug, Clone, Default)]
pub struct TimelineOptions {
    /// Offset (timestamp or plurk ID)
    pub offset: Option<String>,

    /// Maximum number of plurks to retrieve
    pub limit: Option<u32>,

    /// Filter type
    pub filter: Option<String>,
}

impl TimelineOptions {
    /// Creates new timeline options.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the offset.
    pub fn offset(mut self, offset: impl Into<String>) -> Self {
        self.offset = Some(offset.into());
        self
    }

    /// Sets the limit.
    pub fn limit(mut self, limit: u32) -> Self {
        self.limit = Some(limit);
        self
    }

    /// Sets the filter.
    pub fn filter(mut self, filter: impl Into<String>) -> Self {
        self.filter = Some(filter.into());
        self
    }

    /// Converts options to API parameters.
    fn to_params(&self) -> Vec<(String, String)> {
        let mut params = Vec::new();

        if let Some(ref offset) = self.offset {
            params.push(("offset".to_string(), offset.clone()));
        }
        if let Some(limit) = self.limit {
            params.push(("limit".to_string(), limit.to_string()));
        }
        if let Some(ref filter) = self.filter {
            params.push(("filter".to_string(), filter.clone()));
        }

        params
    }
}

/// Extension trait for timeline-related API methods on [`PlurkClient`].
///
/// This trait is automatically implemented for all [`PlurkClient`] instances.
pub trait TimelineApi {
    /// Gets plurks from the timeline.
    ///
    /// # Arguments
    ///
    /// * `options` - Options for filtering and pagination
    ///
    /// # Errors
    ///
    /// Returns [`PlurkError::MissingToken`](crate::error::PlurkError::MissingToken) if not authenticated.
    /// Returns [`PlurkError::Http`](crate::error::PlurkError::Http) if the request fails.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use plurrrk::PlurkClient;
    /// use plurrrk::api::{TimelineApi, TimelineOptions};
    ///
    /// # async fn example() -> Result<(), plurrrk::PlurkError> {
    /// let client = PlurkClient::with_token("ck", "cs", "tk", "ts");
    ///
    /// // Get latest 20 plurks
    /// let options = TimelineOptions::new().limit(20);
    /// let timeline = client.get_plurks(options).await?;
    ///
    /// println!("Got {} plurks", timeline.plurks.len());
    /// # Ok(())
    /// # }
    /// ```
    async fn get_plurks(&self, options: TimelineOptions) -> Result<TimelineResponse>;

    /// Posts a new plurk.
    ///
    /// # Arguments
    ///
    /// * `content` - The content of the plurk
    /// * `qualifier` - The qualifier (e.g., "says", "thinks")
    ///
    /// # Errors
    ///
    /// Returns [`PlurkError::MissingToken`](crate::error::PlurkError::MissingToken) if not authenticated.
    /// Returns [`PlurkError::Http`](crate::error::PlurkError::Http) if the request fails.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use plurrrk::PlurkClient;
    /// use plurrrk::api::{TimelineApi, Qualifier};
    ///
    /// # async fn example() -> Result<(), plurrrk::PlurkError> {
    /// let client = PlurkClient::with_token("ck", "cs", "tk", "ts");
    ///
    /// let plurk = client.add_plurk("Hello, world!", Qualifier::Says).await?;
    /// println!("Posted plurk with ID: {}", plurk.plurk_id);
    /// # Ok(())
    /// # }
    /// ```
    async fn add_plurk(&self, content: &str, qualifier: Qualifier) -> Result<Plurk>;
}

impl TimelineApi for PlurkClient {
    async fn get_plurks(&self, options: TimelineOptions) -> Result<TimelineResponse> {
        let params = options.to_params();
        let params_ref: Vec<(&str, &str)> = params
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();

        self.call_with_params(HttpMethod::Get, TIMELINE_GET_PLURKS, &params_ref)
            .await
    }

    async fn add_plurk(&self, content: &str, qualifier: Qualifier) -> Result<Plurk> {
        let params = [
            ("content", content),
            ("qualifier", qualifier.as_str()),
            ("lang", "en"), // Default to English
        ];

        self.call_with_params(HttpMethod::Post, TIMELINE_PLURK_ADD, &params)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_qualifier_as_str() {
        assert_eq!(Qualifier::Says.as_str(), "says");
        assert_eq!(Qualifier::Thinks.as_str(), "thinks");
        assert_eq!(Qualifier::Loves.as_str(), "loves");
        assert_eq!(Qualifier::Listens.as_str(), "listens_to");
    }

    #[test]
    fn test_timeline_options() {
        let options = TimelineOptions::new().limit(10).offset("2024-01-01");

        let params = options.to_params();
        assert_eq!(params.len(), 2);
    }

    #[test]
    fn test_deserialize_plurk() {
        let json = r#"{
            "plurk_id": 12345,
            "content": "Test plurk",
            "qualifier": "says",
            "owner_id": 123,
            "response_count": 5,
            "responses_seen": 5,
            "is_unread": 0,
            "no_comments": 0,
            "favorite_count": 2,
            "favorers": [1, 2],
            "replurkable": true,
            "replurked": false,
            "replurkers": [],
            "replurkers_count": 0
        }"#;

        let plurk: Plurk = serde_json::from_str(json).unwrap();
        assert_eq!(plurk.plurk_id, 12345);
        assert_eq!(plurk.content, "Test plurk");
        assert_eq!(plurk.qualifier, "says");
        assert_eq!(plurk.response_count, 5);
    }

    #[test]
    fn test_deserialize_timeline_response() {
        let json = r#"{
            "plurks": [],
            "plurk_users": {}
        }"#;

        let timeline: TimelineResponse = serde_json::from_str(json).unwrap();
        assert_eq!(timeline.plurks.len(), 0);
    }
}
