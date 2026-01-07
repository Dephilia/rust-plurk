//! Response-related API methods and types.
//!
//! This module provides methods for retrieving and posting responses (comments) to plurks.

use crate::client::endpoints::{RESPONSES_ADD, RESPONSES_GET};
use crate::client::PlurkClient;
use crate::error::Result;
use crate::types::HttpMethod;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// A response (comment) to a plurk.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Response {
    /// Response ID
    pub id: i64,

    /// Content of the response
    pub content: String,

    /// Content in raw format
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_raw: Option<String>,

    /// Qualifier (e.g., "says", "thinks")
    pub qualifier: String,

    /// User ID of the responder
    pub user_id: i64,

    /// Posted timestamp
    #[serde(skip_serializing_if = "Option::is_none")]
    pub posted: Option<String>,

    /// Plurk ID this response belongs to
    pub plurk_id: i64,

    /// Language
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lang: Option<String>,

    /// Qualifier translated
    #[serde(skip_serializing_if = "Option::is_none")]
    pub qualifier_translated: Option<String>,
}

/// Container for responses and associated user data.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResponsesData {
    /// List of responses
    #[serde(default)]
    pub responses: Vec<Response>,

    /// User information map (user_id -> user data)
    #[serde(default)]
    pub friends: HashMap<String, serde_json::Value>,

    /// Response count information
    #[serde(default)]
    pub responses_seen: i32,
}

/// Extension trait for response-related API methods on [`PlurkClient`].
///
/// This trait is automatically implemented for all [`PlurkClient`] instances.
pub trait ResponseApi {
    /// Gets responses for a specific plurk.
    ///
    /// # Arguments
    ///
    /// * `plurk_id` - The ID of the plurk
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
    /// use plurrrk::api::ResponseApi;
    ///
    /// # async fn example() -> Result<(), plurrrk::PlurkError> {
    /// let client = PlurkClient::with_token("ck", "cs", "tk", "ts");
    ///
    /// let responses = client.get_responses(12345).await?;
    /// println!("Got {} responses", responses.responses.len());
    /// # Ok(())
    /// # }
    /// ```
    async fn get_responses(&self, plurk_id: i64) -> Result<ResponsesData>;

    /// Adds a response to a plurk.
    ///
    /// # Arguments
    ///
    /// * `plurk_id` - The ID of the plurk to respond to
    /// * `content` - The content of the response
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
    /// use plurrrk::api::{ResponseApi, Qualifier};
    ///
    /// # async fn example() -> Result<(), plurrrk::PlurkError> {
    /// let client = PlurkClient::with_token("ck", "cs", "tk", "ts");
    ///
    /// let response = client.add_response(12345, "Nice plurk!", Qualifier::Says).await?;
    /// println!("Added response with ID: {}", response.id);
    /// # Ok(())
    /// # }
    /// ```
    async fn add_response(
        &self,
        plurk_id: i64,
        content: &str,
        qualifier: crate::api::timeline::Qualifier,
    ) -> Result<Response>;
}

impl ResponseApi for PlurkClient {
    async fn get_responses(&self, plurk_id: i64) -> Result<ResponsesData> {
        let params = [("plurk_id", plurk_id.to_string())];
        let params_ref: Vec<(&str, &str)> = params.iter().map(|(k, v)| (*k, v.as_str())).collect();

        self.call_with_params(HttpMethod::Get, RESPONSES_GET, &params_ref)
            .await
    }

    async fn add_response(
        &self,
        plurk_id: i64,
        content: &str,
        qualifier: crate::api::timeline::Qualifier,
    ) -> Result<Response> {
        let plurk_id_str = plurk_id.to_string();
        let params = [
            ("plurk_id", plurk_id_str.as_str()),
            ("content", content),
            ("qualifier", qualifier.as_str()),
            ("lang", "en"),
        ];

        self.call_with_params(HttpMethod::Post, RESPONSES_ADD, &params)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_deserialize_response() {
        let json = r#"{
            "id": 12345,
            "content": "Test response",
            "qualifier": "says",
            "user_id": 123,
            "plurk_id": 456,
            "posted": "2024-01-01T12:00:00"
        }"#;

        let response: Response = serde_json::from_str(json).unwrap();
        assert_eq!(response.id, 12345);
        assert_eq!(response.content, "Test response");
        assert_eq!(response.qualifier, "says");
        assert_eq!(response.user_id, 123);
        assert_eq!(response.plurk_id, 456);
    }

    #[test]
    fn test_deserialize_responses_data() {
        let json = r#"{
            "responses": [],
            "friends": {},
            "responses_seen": 0
        }"#;

        let data: ResponsesData = serde_json::from_str(json).unwrap();
        assert_eq!(data.responses.len(), 0);
        assert_eq!(data.responses_seen, 0);
    }
}
