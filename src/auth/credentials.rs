//! OAuth credential management.
//!
//! This module provides the [`Credentials`] type for managing OAuth 1.0a
//! consumer and token credentials. Credentials are stored in memory only
//! and do not provide direct serialization support.

use std::fmt;

/// OAuth 1.0a credentials manager.
///
/// This struct holds both consumer credentials (app credentials) and
/// optional token credentials (user access tokens). It is used throughout
/// the authentication and request signing process.
///
/// # Examples
///
/// ```
/// use plurrrk::auth::Credentials;
///
/// // Create credentials with only consumer keys (not authenticated)
/// let creds = Credentials::new("consumer_key", "consumer_secret");
/// assert!(!creds.has_token());
///
/// // Add token after OAuth flow
/// let creds = creds.with_token("token_key", "token_secret");
/// assert!(creds.has_token());
/// ```
#[derive(Debug, Clone)]
pub struct Credentials {
    consumer_key: String,
    consumer_secret: String,
    token: Option<TokenPair>,
}

/// A pair of OAuth token key and secret.
#[derive(Debug, Clone)]
struct TokenPair {
    key: String,
    secret: String,
}

impl Credentials {
    /// Creates new credentials with consumer keys only.
    ///
    /// This creates an unauthenticated credential set suitable for
    /// starting the OAuth flow.
    ///
    /// # Arguments
    ///
    /// * `consumer_key` - The OAuth consumer key (app key)
    /// * `consumer_secret` - The OAuth consumer secret (app secret)
    ///
    /// # Examples
    ///
    /// ```
    /// use plurrrk::auth::Credentials;
    ///
    /// let creds = Credentials::new("my_consumer_key", "my_consumer_secret");
    /// ```
    pub fn new(consumer_key: impl Into<String>, consumer_secret: impl Into<String>) -> Self {
        Self {
            consumer_key: consumer_key.into(),
            consumer_secret: consumer_secret.into(),
            token: None,
        }
    }

    /// Creates credentials with both consumer and token credentials.
    ///
    /// This is useful when you already have a valid access token and want
    /// to create an authenticated client directly.
    ///
    /// # Arguments
    ///
    /// * `consumer_key` - The OAuth consumer key
    /// * `consumer_secret` - The OAuth consumer secret
    /// * `token_key` - The OAuth access token key
    /// * `token_secret` - The OAuth access token secret
    ///
    /// # Examples
    ///
    /// ```
    /// use plurrrk::auth::Credentials;
    ///
    /// let creds = Credentials::with_all(
    ///     "consumer_key",
    ///     "consumer_secret",
    ///     "token_key",
    ///     "token_secret",
    /// );
    /// assert!(creds.has_token());
    /// ```
    pub fn with_all(
        consumer_key: impl Into<String>,
        consumer_secret: impl Into<String>,
        token_key: impl Into<String>,
        token_secret: impl Into<String>,
    ) -> Self {
        Self {
            consumer_key: consumer_key.into(),
            consumer_secret: consumer_secret.into(),
            token: Some(TokenPair {
                key: token_key.into(),
                secret: token_secret.into(),
            }),
        }
    }

    /// Adds or updates the token credentials (consuming self).
    ///
    /// This method consumes the credentials and returns a new instance
    /// with the token set. This is the primary way to add tokens after
    /// completing the OAuth flow.
    ///
    /// # Arguments
    ///
    /// * `token_key` - The OAuth access token key
    /// * `token_secret` - The OAuth access token secret
    ///
    /// # Examples
    ///
    /// ```
    /// use plurrrk::auth::Credentials;
    ///
    /// let creds = Credentials::new("consumer_key", "consumer_secret");
    /// let creds = creds.with_token("token_key", "token_secret");
    /// assert!(creds.has_token());
    /// ```
    pub fn with_token(
        mut self,
        token_key: impl Into<String>,
        token_secret: impl Into<String>,
    ) -> Self {
        self.token = Some(TokenPair {
            key: token_key.into(),
            secret: token_secret.into(),
        });
        self
    }

    /// Updates the token credentials in place.
    ///
    /// This is a mutable variant of [`with_token`](Self::with_token) that
    /// modifies the credentials in place rather than consuming and returning.
    ///
    /// # Arguments
    ///
    /// * `token_key` - The OAuth access token key
    /// * `token_secret` - The OAuth access token secret
    ///
    /// # Examples
    ///
    /// ```
    /// use plurrrk::auth::Credentials;
    ///
    /// let mut creds = Credentials::new("consumer_key", "consumer_secret");
    /// creds.update_token("token_key", "token_secret");
    /// assert!(creds.has_token());
    /// ```
    pub fn update_token(&mut self, token_key: impl Into<String>, token_secret: impl Into<String>) {
        self.token = Some(TokenPair {
            key: token_key.into(),
            secret: token_secret.into(),
        });
    }

    /// Returns the consumer key.
    ///
    /// # Examples
    ///
    /// ```
    /// use plurrrk::auth::Credentials;
    ///
    /// let creds = Credentials::new("my_key", "my_secret");
    /// assert_eq!(creds.consumer_key(), "my_key");
    /// ```
    pub fn consumer_key(&self) -> &str {
        &self.consumer_key
    }

    /// Returns the consumer secret.
    ///
    /// # Examples
    ///
    /// ```
    /// use plurrrk::auth::Credentials;
    ///
    /// let creds = Credentials::new("my_key", "my_secret");
    /// assert_eq!(creds.consumer_secret(), "my_secret");
    /// ```
    pub fn consumer_secret(&self) -> &str {
        &self.consumer_secret
    }

    /// Returns the token key if available.
    ///
    /// # Examples
    ///
    /// ```
    /// use plurrrk::auth::Credentials;
    ///
    /// let creds = Credentials::new("ck", "cs");
    /// assert_eq!(creds.token_key(), None);
    ///
    /// let creds = creds.with_token("tk", "ts");
    /// assert_eq!(creds.token_key(), Some("tk"));
    /// ```
    pub fn token_key(&self) -> Option<&str> {
        self.token.as_ref().map(|t| t.key.as_str())
    }

    /// Returns the token secret if available.
    ///
    /// # Examples
    ///
    /// ```
    /// use plurrrk::auth::Credentials;
    ///
    /// let creds = Credentials::new("ck", "cs");
    /// assert_eq!(creds.token_secret(), None);
    ///
    /// let creds = creds.with_token("tk", "ts");
    /// assert_eq!(creds.token_secret(), Some("ts"));
    /// ```
    pub fn token_secret(&self) -> Option<&str> {
        self.token.as_ref().map(|t| t.secret.as_str())
    }

    /// Returns the token key and secret as a tuple if available.
    ///
    /// This is useful for operations that need both values at once.
    ///
    /// # Examples
    ///
    /// ```
    /// use plurrrk::auth::Credentials;
    ///
    /// let creds = Credentials::with_all("ck", "cs", "tk", "ts");
    /// assert_eq!(creds.token_pair(), Some(("tk", "ts")));
    /// ```
    pub fn token_pair(&self) -> Option<(&str, &str)> {
        self.token
            .as_ref()
            .map(|t| (t.key.as_str(), t.secret.as_str()))
    }

    /// Checks if credentials include an access token.
    ///
    /// # Examples
    ///
    /// ```
    /// use plurrrk::auth::Credentials;
    ///
    /// let creds = Credentials::new("ck", "cs");
    /// assert!(!creds.has_token());
    ///
    /// let creds = creds.with_token("tk", "ts");
    /// assert!(creds.has_token());
    /// ```
    pub fn has_token(&self) -> bool {
        self.token.is_some()
    }

    /// Generates the OAuth signing key.
    ///
    /// The signing key is used for HMAC-SHA1 signature generation in OAuth 1.0a.
    /// It is constructed as: `consumer_secret&token_secret` (or `consumer_secret&`
    /// if no token is present).
    ///
    /// This method is package-private as it's only used internally for OAuth signing.
    ///
    /// # Examples
    ///
    /// ```
    /// # use plurrrk::auth::Credentials;
    /// // Without token:
    /// // signing_key() returns "consumer_secret&"
    ///
    /// // With token:
    /// // signing_key() returns "consumer_secret&token_secret"
    /// ```
    pub(crate) fn signing_key(&self) -> String {
        if let Some(token) = &self.token {
            format!("{}&{}", self.consumer_secret, token.secret)
        } else {
            format!("{}&", self.consumer_secret)
        }
    }

    /// Clears the token credentials.
    ///
    /// This is useful when logging out or invalidating the current session.
    ///
    /// # Examples
    ///
    /// ```
    /// use plurrrk::auth::Credentials;
    ///
    /// let mut creds = Credentials::with_all("ck", "cs", "tk", "ts");
    /// assert!(creds.has_token());
    ///
    /// creds.clear_token();
    /// assert!(!creds.has_token());
    /// ```
    pub fn clear_token(&mut self) {
        self.token = None;
    }
}

impl fmt::Display for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Credentials(consumer_key: {}, has_token: {})",
            self.consumer_key,
            self.has_token()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_new_credentials() {
        let creds = Credentials::new("test_key", "test_secret");
        assert_eq!(creds.consumer_key(), "test_key");
        assert_eq!(creds.consumer_secret(), "test_secret");
        assert!(!creds.has_token());
        assert_eq!(creds.token_key(), None);
        assert_eq!(creds.token_secret(), None);
    }

    #[test]
    fn test_with_all() {
        let creds = Credentials::with_all("ck", "cs", "tk", "ts");
        assert_eq!(creds.consumer_key(), "ck");
        assert_eq!(creds.consumer_secret(), "cs");
        assert!(creds.has_token());
        assert_eq!(creds.token_key(), Some("tk"));
        assert_eq!(creds.token_secret(), Some("ts"));
        assert_eq!(creds.token_pair(), Some(("tk", "ts")));
    }

    #[test]
    fn test_with_token() {
        let creds = Credentials::new("ck", "cs");
        assert!(!creds.has_token());

        let creds = creds.with_token("tk", "ts");
        assert!(creds.has_token());
        assert_eq!(creds.token_key(), Some("tk"));
        assert_eq!(creds.token_secret(), Some("ts"));
    }

    #[test]
    fn test_update_token() {
        let mut creds = Credentials::new("ck", "cs");
        assert!(!creds.has_token());

        creds.update_token("tk1", "ts1");
        assert!(creds.has_token());
        assert_eq!(creds.token_key(), Some("tk1"));

        creds.update_token("tk2", "ts2");
        assert_eq!(creds.token_key(), Some("tk2"));
    }

    #[test]
    fn test_clear_token() {
        let mut creds = Credentials::with_all("ck", "cs", "tk", "ts");
        assert!(creds.has_token());

        creds.clear_token();
        assert!(!creds.has_token());
        assert_eq!(creds.token_key(), None);
    }

    #[test]
    fn test_signing_key() {
        let creds = Credentials::new("cs1", "cs2");
        assert_eq!(creds.signing_key(), "cs2&");

        let creds = creds.with_token("tk", "ts");
        assert_eq!(creds.signing_key(), "cs2&ts");
    }

    #[test]
    fn test_display() {
        let creds = Credentials::new("my_key", "secret");
        let display = format!("{}", creds);
        assert!(display.contains("my_key"));
        assert!(display.contains("has_token: false"));

        let creds = creds.with_token("tk", "ts");
        let display = format!("{}", creds);
        assert!(display.contains("has_token: true"));
    }

    #[test]
    fn test_clone() {
        let creds1 = Credentials::with_all("ck", "cs", "tk", "ts");
        let creds2 = creds1.clone();

        assert_eq!(creds1.consumer_key(), creds2.consumer_key());
        assert_eq!(creds1.token_key(), creds2.token_key());
    }
}
