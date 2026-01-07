//! Main Plurk API client.
//!
//! This module provides the [`PlurkClient`] struct, which is the primary
//! interface for interacting with the Plurk API.

use super::builder::RequestBuilder;
use super::endpoints::{api_url, OAUTH_ACCESS_TOKEN, OAUTH_AUTHORIZE, OAUTH_REQUEST_TOKEN};
use crate::auth::{Credentials, OAuth1};
use crate::cache::TokenStore;
use crate::error::{PlurkError, Result};
use crate::types::HttpMethod;
use serde::de::DeserializeOwned;
use serde::Deserialize;

/// Main client for the Plurk API.
///
/// This client handles OAuth authentication, request signing, and API calls.
/// It can be created with credentials directly or loaded from the token cache.
///
/// # Examples
///
/// ## Creating a new client
///
/// ```
/// use plurrrk::PlurkClient;
///
/// // Create client without token (for OAuth flow)
/// let client = PlurkClient::new("consumer_key", "consumer_secret");
///
/// // Create client with existing token
/// let client = PlurkClient::with_token(
///     "consumer_key",
///     "consumer_secret",
///     "token_key",
///     "token_secret",
/// );
/// ```
///
/// ## Loading from cache
///
/// ```no_run
/// use plurrrk::PlurkClient;
///
/// # fn main() -> Result<(), plurrrk::PlurkError> {
/// let client = PlurkClient::from_cache("consumer_key", "consumer_secret")?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct PlurkClient {
    credentials: Credentials,
}

/// Helper struct for parsing OAuth token responses.
#[derive(Debug, Deserialize)]
struct OAuthTokenResponse {
    oauth_token: String,
    oauth_token_secret: String,
}

impl PlurkClient {
    /// Creates a new Plurk API client with consumer credentials only.
    ///
    /// This creates an unauthenticated client suitable for starting the
    /// OAuth authentication flow.
    ///
    /// # Arguments
    ///
    /// * `consumer_key` - OAuth consumer key
    /// * `consumer_secret` - OAuth consumer secret
    ///
    /// # Examples
    ///
    /// ```
    /// use plurrrk::PlurkClient;
    ///
    /// let client = PlurkClient::new("my_consumer_key", "my_consumer_secret");
    /// ```
    pub fn new(consumer_key: impl Into<String>, consumer_secret: impl Into<String>) -> Self {
        Self {
            credentials: Credentials::new(consumer_key, consumer_secret),
        }
    }

    /// Creates a new Plurk API client with full credentials (consumer + token).
    ///
    /// Use this when you already have a valid access token and want to skip
    /// the OAuth flow.
    ///
    /// # Arguments
    ///
    /// * `consumer_key` - OAuth consumer key
    /// * `consumer_secret` - OAuth consumer secret
    /// * `token_key` - OAuth access token key
    /// * `token_secret` - OAuth access token secret
    ///
    /// # Examples
    ///
    /// ```
    /// use plurrrk::PlurkClient;
    ///
    /// let client = PlurkClient::with_token(
    ///     "consumer_key",
    ///     "consumer_secret",
    ///     "token_key",
    ///     "token_secret",
    /// );
    /// ```
    pub fn with_token(
        consumer_key: impl Into<String>,
        consumer_secret: impl Into<String>,
        token_key: impl Into<String>,
        token_secret: impl Into<String>,
    ) -> Self {
        Self {
            credentials: Credentials::with_all(
                consumer_key,
                consumer_secret,
                token_key,
                token_secret,
            ),
        }
    }

    /// Creates a client by loading credentials from the token cache.
    ///
    /// This attempts to load a cached access token for the given consumer key.
    /// If no cached token is found, an error is returned.
    ///
    /// # Arguments
    ///
    /// * `consumer_key` - OAuth consumer key
    /// * `consumer_secret` - OAuth consumer secret
    ///
    /// # Errors
    ///
    /// Returns [`PlurkError::Cache`] if no token is cached for this consumer key.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use plurrrk::PlurkClient;
    ///
    /// # fn main() -> Result<(), plurrrk::PlurkError> {
    /// let client = PlurkClient::from_cache("consumer_key", "consumer_secret")?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn from_cache(
        consumer_key: impl Into<String>,
        consumer_secret: impl Into<String>,
    ) -> Result<Self> {
        let consumer_key = consumer_key.into();
        let consumer_secret = consumer_secret.into();

        let store = TokenStore::new()?;
        let (token_key, token_secret) = store.load(&consumer_key)?.ok_or_else(|| {
            PlurkError::Cache(format!(
                "No cached token for consumer key: {}",
                consumer_key
            ))
        })?;

        Ok(Self::with_token(
            consumer_key,
            consumer_secret,
            token_key,
            token_secret,
        ))
    }

    /// Checks if the client has an access token.
    ///
    /// Returns `true` if the client is authenticated and ready to make API calls.
    ///
    /// # Examples
    ///
    /// ```
    /// use plurrrk::PlurkClient;
    ///
    /// let client = PlurkClient::new("ck", "cs");
    /// assert!(!client.is_authenticated());
    ///
    /// let client = PlurkClient::with_token("ck", "cs", "tk", "ts");
    /// assert!(client.is_authenticated());
    /// ```
    pub fn is_authenticated(&self) -> bool {
        self.credentials.has_token()
    }

    /// Saves the current access token to the cache.
    ///
    /// This allows the token to be reused in future sessions without
    /// re-authenticating.
    ///
    /// # Errors
    ///
    /// Returns [`PlurkError::MissingToken`] if the client has no token.
    /// Returns [`PlurkError::Cache`] if the token cannot be saved.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use plurrrk::PlurkClient;
    ///
    /// # async fn example() -> Result<(), plurrrk::PlurkError> {
    /// let mut client = PlurkClient::new("ck", "cs");
    /// // ... perform OAuth flow to get token ...
    /// client.save_to_cache()?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn save_to_cache(&self) -> Result<()> {
        let (token_key, token_secret) = self
            .credentials
            .token_pair()
            .ok_or(PlurkError::MissingToken)?;

        let store = TokenStore::new()?;
        store.save(self.credentials.consumer_key(), token_key, token_secret)?;

        Ok(())
    }

    /// Starts the OAuth authentication flow by requesting a request token.
    ///
    /// This is step 1 of the three-legged OAuth flow. After calling this,
    /// use [`get_auth_url`](Self::get_auth_url) to get the authorization URL
    /// for the user.
    ///
    /// # Errors
    ///
    /// Returns [`PlurkError::Http`] if the request fails.
    /// Returns [`PlurkError::Auth`] if the response is invalid.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use plurrrk::PlurkClient;
    ///
    /// # async fn example() -> Result<(), plurrrk::PlurkError> {
    /// let mut client = PlurkClient::new("consumer_key", "consumer_secret");
    /// client.request_auth().await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn request_auth(&mut self) -> Result<()> {
        let url = api_url(OAUTH_REQUEST_TOKEN);
        let params = [("oauth_callback", "oob")];

        let mut oauth = OAuth1::new(&self.credentials);
        oauth.sign("POST", &url, &params);
        let auth_header = oauth.to_header();

        let response = RequestBuilder::new(HttpMethod::Post, url)
            .execute(auth_header)
            .await?;

        let status = response.status();
        let body = response.text().await?;

        if !status.is_success() {
            return Err(PlurkError::Auth(format!(
                "OAuth request failed with status {}: {}",
                status.as_u16(),
                body
            )));
        }

        let token = Self::parse_oauth_response(&body)?;

        self.credentials
            .update_token(token.oauth_token, token.oauth_token_secret);

        Ok(())
    }

    /// Gets the authorization URL for the user to visit.
    ///
    /// This is step 2 of the OAuth flow. The user must visit this URL,
    /// authorize the application, and receive a verification code.
    ///
    /// # Errors
    ///
    /// Returns [`PlurkError::MissingToken`] if [`request_auth`](Self::request_auth)
    /// hasn't been called yet.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use plurrrk::PlurkClient;
    ///
    /// # async fn example() -> Result<(), plurrrk::PlurkError> {
    /// let mut client = PlurkClient::new("ck", "cs");
    /// client.request_auth().await?;
    ///
    /// let auth_url = client.get_auth_url()?;
    /// println!("Please visit: {}", auth_url);
    /// # Ok(())
    /// # }
    /// ```
    pub fn get_auth_url(&self) -> Result<String> {
        let token_key = self
            .credentials
            .token_key()
            .ok_or(PlurkError::MissingToken)?;

        Ok(format!(
            "{}{}?oauth_token={}",
            crate::types::BASE_URL,
            OAUTH_AUTHORIZE,
            token_key
        ))
    }

    /// Completes the OAuth flow by exchanging the verifier for an access token.
    ///
    /// This is step 3 of the OAuth flow. After the user authorizes the app,
    /// they receive a verification code which should be passed to this method.
    ///
    /// # Arguments
    ///
    /// * `verifier` - The verification code from the user
    ///
    /// # Errors
    ///
    /// Returns [`PlurkError::Http`] if the request fails.
    /// Returns [`PlurkError::Auth`] if the verifier is invalid.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use plurrrk::PlurkClient;
    ///
    /// # async fn example() -> Result<(), plurrrk::PlurkError> {
    /// let mut client = PlurkClient::new("ck", "cs");
    /// client.request_auth().await?;
    ///
    /// let auth_url = client.get_auth_url()?;
    /// // User visits auth_url and gets verifier
    ///
    /// client.verify_auth("123456").await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn verify_auth(&mut self, verifier: impl AsRef<str>) -> Result<()> {
        let url = api_url(OAUTH_ACCESS_TOKEN);
        let params = [("oauth_verifier", verifier.as_ref())];

        let mut oauth = OAuth1::new(&self.credentials);
        oauth.sign("POST", &url, &params);
        let auth_header = oauth.to_header();

        let response = RequestBuilder::new(HttpMethod::Post, url)
            .execute(auth_header)
            .await?;

        let status = response.status();
        let body = response.text().await?;

        if !status.is_success() {
            return Err(PlurkError::Auth(format!(
                "OAuth request failed with status {}: {}",
                status.as_u16(),
                body
            )));
        }

        let token = Self::parse_oauth_response(&body)?;

        self.credentials
            .update_token(token.oauth_token, token.oauth_token_secret);

        Ok(())
    }

    /// Makes a generic API call without parameters.
    ///
    /// This is useful for simple GET or POST requests that don't need
    /// any parameters.
    ///
    /// # Type Parameters
    ///
    /// * `T` - The type to deserialize the response into
    ///
    /// # Arguments
    ///
    /// * `method` - HTTP method (GET or POST)
    /// * `endpoint` - API endpoint path (e.g., "/APP/Users/me")
    ///
    /// # Errors
    ///
    /// Returns [`PlurkError::MissingToken`] if not authenticated.
    /// Returns [`PlurkError::Http`] if the request fails.
    /// Returns [`PlurkError::Serialization`] if response parsing fails.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use plurrrk::PlurkClient;
    /// use plurrrk::types::HttpMethod;
    /// use serde::Deserialize;
    ///
    /// #[derive(Deserialize)]
    /// struct UserInfo {
    ///     id: i64,
    ///     nick_name: String,
    /// }
    ///
    /// # async fn example() -> Result<(), plurrrk::PlurkError> {
    /// let client = PlurkClient::with_token("ck", "cs", "tk", "ts");
    /// let user: UserInfo = client.call(HttpMethod::Get, "/APP/Users/me").await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn call<T>(&self, method: HttpMethod, endpoint: &str) -> Result<T>
    where
        T: DeserializeOwned,
    {
        self.call_with_params(method, endpoint, &[]).await
    }

    /// Makes a generic API call with parameters.
    ///
    /// This is the most flexible API call method, allowing you to call any
    /// endpoint with custom parameters.
    ///
    /// # Type Parameters
    ///
    /// * `T` - The type to deserialize the response into
    ///
    /// # Arguments
    ///
    /// * `method` - HTTP method (GET or POST)
    /// * `endpoint` - API endpoint path
    /// * `params` - Query/form parameters as key-value pairs
    ///
    /// # Errors
    ///
    /// Returns [`PlurkError::MissingToken`] if not authenticated.
    /// Returns [`PlurkError::Http`] if the request fails.
    /// Returns [`PlurkError::Serialization`] if response parsing fails.
    /// Returns [`PlurkError::Api`] if the API returns an error status.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use plurrrk::PlurkClient;
    /// use plurrrk::types::HttpMethod;
    /// use serde::Deserialize;
    ///
    /// #[derive(Deserialize)]
    /// struct Timeline {
    ///     plurks: Vec<serde_json::Value>,
    /// }
    ///
    /// # async fn example() -> Result<(), plurrrk::PlurkError> {
    /// let client = PlurkClient::with_token("ck", "cs", "tk", "ts");
    /// let timeline: Timeline = client.call_with_params(
    ///     HttpMethod::Get,
    ///     "/APP/Timeline/getPlurks",
    ///     &[("limit", "20")],
    /// ).await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn call_with_params<T>(
        &self,
        method: HttpMethod,
        endpoint: &str,
        params: &[(&str, &str)],
    ) -> Result<T>
    where
        T: DeserializeOwned,
    {
        if !self.is_authenticated() {
            return Err(PlurkError::MissingToken);
        }

        let url = api_url(endpoint);

        // Convert params to owned strings for the builder
        let owned_params: Vec<(String, String)> = params
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();

        let builder = RequestBuilder::new(method, &url).params(owned_params.clone());

        // Sign the request
        let mut oauth = OAuth1::new(&self.credentials);
        oauth.sign(method.as_str(), &url, params);
        let auth_header = oauth.to_header();

        // Execute request
        let response = builder.execute(auth_header).await?;

        // Check status
        let status = response.status();
        if !status.is_success() {
            let error_body = response
                .text()
                .await
                .unwrap_or_else(|_| String::from("Unknown error"));
            return Err(PlurkError::Api {
                status: status.as_u16(),
                message: error_body,
            });
        }

        // Parse response
        let body = response.text().await?;
        let result: T = serde_json::from_str(&body)?;

        Ok(result)
    }

    /// Parses an OAuth token response (URL-encoded format).
    fn parse_oauth_response(body: &str) -> Result<OAuthTokenResponse> {
        serde_urlencoded::from_str(body).map_err(|e| {
            PlurkError::Auth(format!(
                "Failed to parse OAuth response: {}\nResponse body: {}",
                e, body
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_new_client() {
        let client = PlurkClient::new("ck", "cs");
        assert!(!client.is_authenticated());
        assert_eq!(client.credentials.consumer_key(), "ck");
    }

    #[test]
    fn test_client_with_token() {
        let client = PlurkClient::with_token("ck", "cs", "tk", "ts");
        assert!(client.is_authenticated());
        assert_eq!(client.credentials.token_key(), Some("tk"));
    }

    #[test]
    fn test_parse_oauth_response() {
        let body = "oauth_token=test_token&oauth_token_secret=test_secret";
        let response = PlurkClient::parse_oauth_response(body).unwrap();

        assert_eq!(response.oauth_token, "test_token");
        assert_eq!(response.oauth_token_secret, "test_secret");
    }

    #[test]
    fn test_parse_oauth_response_invalid() {
        let body = "invalid response";
        let result = PlurkClient::parse_oauth_response(body);
        assert!(result.is_err());
    }

    #[test]
    fn test_get_auth_url_without_token() {
        let client = PlurkClient::new("ck", "cs");
        let result = client.get_auth_url();
        assert!(matches!(result, Err(PlurkError::MissingToken)));
    }

    #[test]
    fn test_save_to_cache_without_token() {
        let client = PlurkClient::new("ck", "cs");
        let result = client.save_to_cache();
        assert!(matches!(result, Err(PlurkError::MissingToken)));
    }

    #[test]
    fn test_clone() {
        let client1 = PlurkClient::with_token("ck", "cs", "tk", "ts");
        let client2 = client1.clone();

        assert!(client2.is_authenticated());
        assert_eq!(client2.credentials.consumer_key(), "ck");
    }
}
