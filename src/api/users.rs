//! User-related API methods and types.
//!
//! This module provides methods for retrieving user information from the Plurk API.

use crate::client::endpoints::USERS_ME;
use crate::client::PlurkClient;
use crate::error::Result;
use crate::types::HttpMethod;
use serde::{Deserialize, Serialize};

/// User information from the Plurk API.
///
/// This struct represents a Plurk user's profile information.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserInfo {
    /// User ID
    pub id: i64,

    /// User's nickname
    pub nick_name: String,

    /// User's display name (may be different from nickname)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,

    /// Full name
    #[serde(skip_serializing_if = "Option::is_none")]
    pub full_name: Option<String>,

    /// User's karma score
    pub karma: f64,

    /// Has profile image
    #[serde(default)]
    pub has_profile_image: i32,

    /// Avatar (small)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avatar: Option<i32>,

    /// Avatar (medium)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avatar_medium: Option<String>,

    /// Avatar (big)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avatar_big: Option<String>,

    /// Gender
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gender: Option<i32>,

    /// Name color (hex)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name_color: Option<String>,

    /// Recruited users count
    #[serde(default)]
    pub recruited: i32,

    /// Relationship status
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relationship: Option<String>,

    /// Date of birth
    #[serde(skip_serializing_if = "Option::is_none")]
    pub date_of_birth: Option<String>,

    /// Location
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,

    /// Default language
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_lang: Option<String>,

    /// Timezone
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,

    /// Is premium user
    #[serde(default)]
    pub premium: bool,

    /// Email confirmed
    #[serde(default)]
    pub email_confirmed: bool,

    /// Page title
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page_title: Option<String>,
}

/// Extension trait for user-related API methods on [`PlurkClient`].
///
/// This trait is automatically implemented for all [`PlurkClient`] instances.
pub trait UserApi {
    /// Gets the current authenticated user's profile information.
    ///
    /// # Errors
    ///
    /// Returns [`PlurkError::MissingToken`](crate::error::PlurkError::MissingToken) if not authenticated.
    /// Returns [`PlurkError::Http`](crate::error::PlurkError::Http) if the request fails.
    /// Returns [`PlurkError::Api`](crate::error::PlurkError::Api) if the API returns an error.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use plurrrk::PlurkClient;
    /// use plurrrk::api::UserApi;
    ///
    /// # async fn example() -> Result<(), plurrrk::PlurkError> {
    /// let client = PlurkClient::with_token("ck", "cs", "tk", "ts");
    /// let user = client.get_me().await?;
    ///
    /// println!("User: {} (karma: {})", user.nick_name, user.karma);
    /// # Ok(())
    /// # }
    /// ```
    async fn get_me(&self) -> Result<UserInfo>;
}

impl UserApi for PlurkClient {
    async fn get_me(&self) -> Result<UserInfo> {
        self.call(HttpMethod::Get, USERS_ME).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_deserialize_user_info() {
        let json = r#"{
            "id": 12345,
            "nick_name": "test_user",
            "display_name": "Test User",
            "karma": 98.5,
            "has_profile_image": 1,
            "recruited": 10,
            "premium": true,
            "email_confirmed": true
        }"#;

        let user: UserInfo = serde_json::from_str(json).unwrap();
        assert_eq!(user.id, 12345);
        assert_eq!(user.nick_name, "test_user");
        assert_eq!(user.display_name, Some("Test User".to_string()));
        assert_eq!(user.karma, 98.5);
        assert!(user.premium);
    }

    #[test]
    fn test_deserialize_minimal_user_info() {
        let json = r#"{
            "id": 123,
            "nick_name": "user",
            "karma": 50.0
        }"#;

        let user: UserInfo = serde_json::from_str(json).unwrap();
        assert_eq!(user.id, 123);
        assert_eq!(user.nick_name, "user");
        assert_eq!(user.display_name, None);
    }
}
