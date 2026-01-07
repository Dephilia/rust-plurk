//! OAuth 1.0a signature generation and header formatting.
//!
//! This module implements the OAuth 1.0a protocol with HMAC-SHA1 signatures
//! as required by the Plurk API. It handles all aspects of request signing
//! including parameter normalization, signature base string creation, and
//! authorization header generation.
//!
//! # OAuth 1.0a Flow
//!
//! OAuth 1.0a requires signing each request with a signature generated from:
//! 1. The HTTP method (GET/POST)
//! 2. The request URL
//! 3. All request parameters (query parameters + OAuth parameters)
//! 4. The consumer and token secrets
//!
//! # Examples
//!
//! ```
//! use plurrrk::auth::{Credentials, OAuth1};
//!
//! let creds = Credentials::with_all("ck", "cs", "tk", "ts");
//! let mut oauth = OAuth1::new(&creds);
//!
//! // Sign a request
//! oauth.sign("POST", "https://www.plurk.com/APP/Users/me", &[]);
//!
//! // Generate authorization header
//! let header = oauth.to_header();
//! ```

use super::credentials::Credentials;
use base64::{engine::general_purpose, Engine};
use rand::{distributions::Alphanumeric, thread_rng, Rng};
use ring::hmac;
use std::time::{SystemTime, UNIX_EPOCH};

/// OAuth 1.0a signature generator and authorization header builder.
///
/// This struct manages the OAuth parameters and provides methods for
/// signing requests and generating authorization headers.
///
/// # Note
///
/// Each `OAuth1` instance generates a unique nonce and timestamp when
/// created. For multiple requests, create a new instance for each request
/// to ensure unique signatures.
pub struct OAuth1 {
    consumer_key: String,
    token: Option<String>,
    signature_method: String,
    signature: String,
    timestamp: String,
    nonce: String,
    version: String,
    callback: Option<String>,
    verifier: Option<String>,
    realm: Option<String>,
    signing_key: String,
}

impl OAuth1 {
    /// Creates a new OAuth1 instance with the given credentials.
    ///
    /// This generates a new nonce and timestamp for the request.
    ///
    /// # Arguments
    ///
    /// * `credentials` - The OAuth credentials (consumer + optional token)
    ///
    /// # Examples
    ///
    /// ```
    /// use plurrrk::auth::{Credentials, OAuth1};
    ///
    /// let creds = Credentials::new("consumer_key", "consumer_secret");
    /// let oauth = OAuth1::new(&creds);
    /// ```
    pub fn new(credentials: &Credentials) -> Self {
        Self {
            consumer_key: credentials.consumer_key().to_string(),
            token: credentials.token_key().map(|s| s.to_string()),
            signature_method: "HMAC-SHA1".to_string(),
            signature: String::new(),
            timestamp: Self::generate_timestamp(),
            nonce: Self::generate_nonce(10),
            version: "1.0".to_string(),
            callback: None,
            verifier: None,
            realm: None,
            signing_key: credentials.signing_key(),
        }
    }

    /// Signs the request and generates the OAuth signature.
    ///
    /// This method:
    /// 1. Merges query parameters with OAuth parameters
    /// 2. Sorts all parameters alphabetically
    /// 3. Creates the signature base string
    /// 4. Generates HMAC-SHA1 signature
    /// 5. Extracts OAuth-specific parameters from query
    ///
    /// # Arguments
    ///
    /// * `method` - HTTP method ("GET" or "POST")
    /// * `uri` - The full request URL
    /// * `params` - Query parameters as key-value pairs
    ///
    /// # Returns
    ///
    /// Returns `&mut self` for method chaining.
    ///
    /// # Examples
    ///
    /// ```
    /// use plurrrk::auth::{Credentials, OAuth1};
    ///
    /// let creds = Credentials::new("ck", "cs");
    /// let mut oauth = OAuth1::new(&creds);
    ///
    /// oauth.sign("POST", "https://www.plurk.com/API/test", &[
    ///     ("param1", "value1"),
    ///     ("param2", "value2"),
    /// ]);
    /// ```
    pub fn sign(&mut self, method: &str, uri: &str, params: &[(&str, &str)]) -> &mut Self {
        // Convert params to owned strings for processing
        let params_string = params
            .iter()
            .map(|(k, v)| format!("{}={}", k, v))
            .collect::<Vec<_>>()
            .join("&");

        // Parse query parameters
        let mut query_params: Vec<(String, String)> =
            serde_urlencoded::from_str(&params_string).unwrap_or_default();

        // Add OAuth parameters
        query_params.extend(self.to_query_pairs());

        // Sort alphabetically by key
        query_params.sort_by(|a, b| a.0.cmp(&b.0));

        // URL-encode the URI
        let encoded_uri = url_escape::encode_www_form_urlencoded(uri);

        // Create parameter string and URL-encode it
        let params_str = serde_urlencoded::to_string(&query_params).unwrap_or_default();
        let encoded_params = url_escape::encode_www_form_urlencoded(&params_str);

        // Create signature base string: METHOD&encoded_uri&encoded_params
        let signature_base = format!("{}&{}&{}", method, encoded_uri, encoded_params);

        // Debug logging
        eprintln!("=== OAuth Signature Debug ===");
        eprintln!("Method: {}", method);
        eprintln!("URI: {}", uri);
        eprintln!("Encoded URI: {}", encoded_uri);
        eprintln!("Params: {}", params_str);
        eprintln!("Encoded Params: {}", encoded_params);
        eprintln!("Signature Base: {}", signature_base);
        eprintln!("Signing Key: {}", self.signing_key);

        // Generate HMAC-SHA1 signature
        self.signature = Self::hmac_sha1_sign(&signature_base, &self.signing_key);

        eprintln!("Signature: {}", self.signature);
        eprintln!("============================");

        // Extract OAuth-specific parameters from query
        self.callback = Self::get_param_value("oauth_callback", &query_params);
        self.verifier = Self::get_param_value("oauth_verifier", &query_params);
        self.realm = Some(uri.to_string());

        self
    }

    /// Generates the OAuth Authorization header value.
    ///
    /// Creates a properly formatted OAuth authorization header including
    /// all OAuth parameters, sorted alphabetically.
    ///
    /// # Returns
    ///
    /// The complete authorization header value (including "OAuth " prefix).
    ///
    /// # Examples
    ///
    /// ```
    /// use plurrrk::auth::{Credentials, OAuth1};
    ///
    /// let creds = Credentials::new("ck", "cs");
    /// let mut oauth = OAuth1::new(&creds);
    /// oauth.sign("GET", "https://example.com/api", &[]);
    ///
    /// let header = oauth.to_header();
    /// assert!(header.starts_with("OAuth "));
    /// ```
    pub fn to_header(&self) -> String {
        let mut params = Vec::new();

        // Add realm if present
        if let Some(realm) = &self.realm {
            params.push(format!(
                "realm=\"{}\"",
                url_escape::encode_www_form_urlencoded(realm)
            ));
        }

        // Add OAuth parameters
        params.push(format!(
            "oauth_consumer_key=\"{}\"",
            url_escape::encode_www_form_urlencoded(&self.consumer_key)
        ));
        params.push(format!(
            "oauth_nonce=\"{}\"",
            url_escape::encode_www_form_urlencoded(&self.nonce)
        ));
        params.push(format!(
            "oauth_signature=\"{}\"",
            url_escape::encode_www_form_urlencoded(&self.signature)
        ));
        params.push(format!(
            "oauth_signature_method=\"{}\"",
            url_escape::encode_www_form_urlencoded(&self.signature_method)
        ));
        params.push(format!(
            "oauth_timestamp=\"{}\"",
            url_escape::encode_www_form_urlencoded(&self.timestamp)
        ));
        params.push(format!(
            "oauth_version=\"{}\"",
            url_escape::encode_www_form_urlencoded(&self.version)
        ));

        // Add optional parameters
        if let Some(callback) = &self.callback {
            params.push(format!(
                "oauth_callback=\"{}\"",
                url_escape::encode_www_form_urlencoded(callback)
            ));
        }
        if let Some(token) = &self.token {
            params.push(format!(
                "oauth_token=\"{}\"",
                url_escape::encode_www_form_urlencoded(token)
            ));
        }
        if let Some(verifier) = &self.verifier {
            params.push(format!(
                "oauth_verifier=\"{}\"",
                url_escape::encode_www_form_urlencoded(verifier)
            ));
        }

        // Sort parameters by name
        params.sort_by_key(|s| s.split('=').next().unwrap_or("").to_string());

        format!("OAuth {}", params.join(", "))
    }

    /// Converts OAuth parameters to query parameter pairs.
    fn to_query_pairs(&self) -> Vec<(String, String)> {
        let mut pairs = Vec::new();

        if let Some(callback) = &self.callback {
            pairs.push(("oauth_callback".to_string(), callback.clone()));
        }
        pairs.push(("oauth_consumer_key".to_string(), self.consumer_key.clone()));
        pairs.push(("oauth_nonce".to_string(), self.nonce.clone()));
        pairs.push((
            "oauth_signature_method".to_string(),
            self.signature_method.clone(),
        ));
        pairs.push(("oauth_timestamp".to_string(), self.timestamp.clone()));
        if let Some(token) = &self.token {
            pairs.push(("oauth_token".to_string(), token.clone()));
        }
        if let Some(verifier) = &self.verifier {
            pairs.push(("oauth_verifier".to_string(), verifier.clone()));
        }
        pairs.push(("oauth_version".to_string(), self.version.clone()));

        pairs
    }

    /// Finds a parameter value by key in the parameter list.
    fn get_param_value(key: &str, params: &[(String, String)]) -> Option<String> {
        params
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.clone())
    }

    /// Generates HMAC-SHA1 signature for the given data.
    ///
    /// # Arguments
    ///
    /// * `data` - The signature base string
    /// * `key` - The signing key (consumer_secret&token_secret)
    ///
    /// # Returns
    ///
    /// URL-encoded base64 signature
    fn hmac_sha1_sign(data: &str, key: &str) -> String {
        let hmac_key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key.as_bytes());
        let signature = hmac::sign(&hmac_key, data.as_bytes());
        let base64_sig = general_purpose::STANDARD.encode(signature.as_ref());
        url_escape::encode_www_form_urlencoded(&base64_sig).to_string()
    }

    /// Generates a Unix timestamp.
    fn generate_timestamp() -> String {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("Time went backwards")
            .as_secs()
            .to_string()
    }

    /// Generates a random nonce of the specified length.
    fn generate_nonce(length: usize) -> String {
        thread_rng()
            .sample_iter(&Alphanumeric)
            .take(length)
            .map(char::from)
            .collect()
    }

    /// Sets the OAuth callback (for testing).
    #[cfg(test)]
    pub(crate) fn test_set_callback(&mut self, callback: &str) -> &mut Self {
        self.callback = Some(callback.to_string());
        self
    }

    /// Sets the OAuth verifier (for testing).
    #[cfg(test)]
    pub(crate) fn test_set_verifier(&mut self, verifier: &str) -> &mut Self {
        self.verifier = Some(verifier.to_string());
        self
    }

    /// Sets the nonce (for testing).
    #[cfg(test)]
    pub(crate) fn test_set_nonce(&mut self, nonce: &str) -> &mut Self {
        self.nonce = nonce.to_string();
        self
    }

    /// Sets the timestamp (for testing).
    #[cfg(test)]
    pub(crate) fn test_set_timestamp(&mut self, timestamp: &str) -> &mut Self {
        self.timestamp = timestamp.to_string();
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_credentials() -> Credentials {
        Credentials::new("c1", "c2")
    }

    fn test_credentials_with_token() -> Credentials {
        Credentials::with_all("c1", "c2", "t1", "t2")
    }

    #[test]
    fn test_request_token() {
        let creds = test_credentials();
        let mut oauth = OAuth1::new(&creds);
        oauth
            .test_set_nonce("aabbcc123")
            .test_set_timestamp("1191242096")
            .test_set_callback("oob")
            .sign(
                "POST",
                "https://www.example.com/API/foo",
                &[("a", "1"), ("b", "2"), ("ooo", "345")],
            );

        let header = oauth.to_header();
        assert!(header.contains("oauth_callback=\"oob\""));
        assert!(header.contains("oauth_consumer_key=\"c1\""));
        assert!(header.contains("oauth_nonce=\"aabbcc123\""));
        assert!(header.contains("oauth_signature_method=\"HMAC-SHA1\""));
        assert!(header.contains("oauth_timestamp=\"1191242096\""));
        assert!(header.contains("oauth_version=\"1.0\""));
    }

    #[test]
    fn test_access_token() {
        let creds = test_credentials_with_token();
        let mut oauth = OAuth1::new(&creds);
        oauth
            .test_set_nonce("aabbcc123")
            .test_set_timestamp("1191242096")
            .test_set_verifier("5566")
            .sign(
                "POST",
                "https://www.example.com/API/foo",
                &[("a", "1"), ("b", "2"), ("ooo", "345")],
            );

        let header = oauth.to_header();
        assert!(header.contains("oauth_consumer_key=\"c1\""));
        assert!(header.contains("oauth_token=\"t1\""));
        assert!(header.contains("oauth_verifier=\"5566\""));
    }

    #[test]
    fn test_auto_parse_oauth_param() {
        let creds = test_credentials_with_token();
        let mut oauth = OAuth1::new(&creds);
        oauth
            .test_set_nonce("aabbcc123")
            .test_set_timestamp("1191242096")
            .sign(
                "POST",
                "https://www.example.com/API/foo",
                &[
                    ("a", "1"),
                    ("b", "2"),
                    ("ooo", "345"),
                    ("oauth_verifier", "5566"),
                ],
            );

        let header = oauth.to_header();
        assert!(header.contains("oauth_verifier=\"5566\""));
    }

    #[test]
    fn test_authenticated_request() {
        let creds = Credentials::with_all("c1", "c2", "t3", "t4");
        let mut oauth = OAuth1::new(&creds);
        oauth
            .test_set_nonce("aabbcc123")
            .test_set_timestamp("1191242096")
            .sign(
                "POST",
                "https://www.example.com/API/foo",
                &[("a", "1"), ("b", "2"), ("ooo", "345")],
            );

        let header = oauth.to_header();
        assert!(header.contains("oauth_token=\"t3\""));
        assert!(header.contains("oauth_consumer_key=\"c1\""));
    }

    #[test]
    fn test_no_params() {
        let creds = test_credentials_with_token();
        let mut oauth = OAuth1::new(&creds);
        oauth
            .test_set_nonce("aabbcc123")
            .test_set_timestamp("1191242096")
            .sign("POST", "https://www.example.com/API/foo", &[]);

        let header = oauth.to_header();
        assert!(header.contains("oauth_consumer_key=\"c1\""));
        assert!(header.contains("oauth_signature="));
    }

    #[test]
    fn test_header_format() {
        let creds = test_credentials();
        let mut oauth = OAuth1::new(&creds);
        oauth.sign("GET", "https://example.com/test", &[]);

        let header = oauth.to_header();
        assert!(header.starts_with("OAuth "));
        assert!(header.contains("oauth_consumer_key="));
        assert!(header.contains("oauth_nonce="));
        assert!(header.contains("oauth_signature="));
        assert!(header.contains("oauth_timestamp="));
    }
}
