//! HTTP request builder for API calls.
//!
//! This module provides a builder pattern for constructing and executing
//! HTTP requests to the Plurk API with proper OAuth signing.

use crate::error::{PlurkError, Result};
use crate::types::HttpMethod;
use reqwest::{multipart, Body, Response};
use std::path::Path;
use tokio::fs::File;
use tokio_util::codec::{BytesCodec, FramedRead};

/// HTTP request builder for Plurk API calls.
///
/// This builder provides a fluent interface for constructing API requests
/// with parameters and optional file uploads.
///
/// # Examples
///
/// ```no_run
/// use plurrrk::client::RequestBuilder;
/// use plurrrk::types::HttpMethod;
///
/// # async fn example() -> Result<(), plurrrk::PlurkError> {
/// let builder = RequestBuilder::new(HttpMethod::Post, "https://api.example.com/endpoint")
///     .param("key1", "value1")
///     .param("key2", "value2");
///
/// // Execute with OAuth header
/// let response = builder.execute("OAuth ...").await?;
/// # Ok(())
/// # }
/// ```
pub struct RequestBuilder {
    method: HttpMethod,
    url: String,
    params: Vec<(String, String)>,
    file: Option<(String, String)>,
}

impl RequestBuilder {
    /// Creates a new request builder.
    ///
    /// # Arguments
    ///
    /// * `method` - HTTP method (GET or POST)
    /// * `url` - Full URL for the request
    ///
    /// # Examples
    ///
    /// ```
    /// use plurrrk::client::RequestBuilder;
    /// use plurrrk::types::HttpMethod;
    ///
    /// let builder = RequestBuilder::new(HttpMethod::Get, "https://example.com/api");
    /// ```
    pub fn new(method: HttpMethod, url: impl Into<String>) -> Self {
        Self {
            method,
            url: url.into(),
            params: Vec::new(),
            file: None,
        }
    }

    /// Adds a single parameter to the request.
    ///
    /// # Arguments
    ///
    /// * `key` - Parameter name
    /// * `value` - Parameter value
    ///
    /// # Examples
    ///
    /// ```
    /// use plurrrk::client::RequestBuilder;
    /// use plurrrk::types::HttpMethod;
    ///
    /// let builder = RequestBuilder::new(HttpMethod::Post, "https://example.com")
    ///     .param("user_id", "12345")
    ///     .param("limit", "20");
    /// ```
    pub fn param(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.params.push((key.into(), value.into()));
        self
    }

    /// Adds multiple parameters to the request.
    ///
    /// # Arguments
    ///
    /// * `params` - Iterator of key-value pairs
    ///
    /// # Examples
    ///
    /// ```
    /// use plurrrk::client::RequestBuilder;
    /// use plurrrk::types::HttpMethod;
    ///
    /// let params = vec![
    ///     ("key1".to_string(), "value1".to_string()),
    ///     ("key2".to_string(), "value2".to_string()),
    /// ];
    ///
    /// let builder = RequestBuilder::new(HttpMethod::Post, "https://example.com")
    ///     .params(params);
    /// ```
    pub fn params<I>(mut self, params: I) -> Self
    where
        I: IntoIterator<Item = (String, String)>,
    {
        self.params.extend(params);
        self
    }

    /// Adds a file upload to the request.
    ///
    /// This will change the request to use multipart/form-data encoding.
    ///
    /// # Arguments
    ///
    /// * `field` - Form field name for the file
    /// * `path` - Path to the file to upload
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use plurrrk::client::RequestBuilder;
    /// use plurrrk::types::HttpMethod;
    ///
    /// let builder = RequestBuilder::new(HttpMethod::Post, "https://example.com/upload")
    ///     .file("image", "/path/to/image.jpg");
    /// ```
    pub fn file(mut self, field: impl Into<String>, path: impl AsRef<Path>) -> Self {
        self.file = Some((field.into(), path.as_ref().to_string_lossy().into_owned()));
        self
    }

    /// Executes the request with the provided OAuth authorization header.
    ///
    /// # Arguments
    ///
    /// * `oauth_header` - The OAuth authorization header value
    ///
    /// # Returns
    ///
    /// The HTTP response
    ///
    /// # Errors
    ///
    /// Returns [`PlurkError::Http`] if the request fails.
    /// Returns [`PlurkError::Io`] if file reading fails (for file uploads).
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use plurrrk::client::RequestBuilder;
    /// # use plurrrk::types::HttpMethod;
    /// # async fn example() -> Result<(), plurrrk::PlurkError> {
    /// let builder = RequestBuilder::new(HttpMethod::Get, "https://example.com/api");
    /// let response = builder.execute("OAuth oauth_consumer_key=\"...\"").await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn execute(self, oauth_header: impl Into<String>) -> Result<Response> {
        let client = reqwest::Client::new();
        let mut request = client.request(self.method.into(), &self.url);

        // Add OAuth authorization header
        request = request.header(reqwest::header::AUTHORIZATION, oauth_header.into());

        // Handle file upload vs regular parameters
        if let Some((field_name, file_path)) = self.file {
            // Multipart request with file
            let mut form = Self::create_multipart_form(&field_name, &file_path).await?;

            // Add other parameters to the form
            for (key, value) in self.params {
                form = form.text(key, value);
            }

            request = request.multipart(form);
        } else if !self.params.is_empty() {
            // Regular form-encoded parameters
            request = request.form(&self.params);
        }

        // Execute the request
        request.send().await.map_err(PlurkError::from)
    }

    /// Creates a multipart form with a file.
    async fn create_multipart_form(field_name: &str, file_path: &str) -> Result<multipart::Form> {
        let path = std::path::Path::new(file_path);
        let file = File::open(path).await?;

        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file")
            .to_string();

        let stream = FramedRead::new(file, BytesCodec::new());
        let file_body = Body::wrap_stream(stream);

        let part = multipart::Part::stream(file_body)
            .file_name(file_name)
            .mime_str("multipart/form-data")
            .map_err(|e| PlurkError::InvalidConfig(format!("Invalid MIME type: {}", e)))?;

        Ok(multipart::Form::new().part(field_name.to_string(), part))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_builder_creation() {
        let builder = RequestBuilder::new(HttpMethod::Get, "https://example.com");
        assert_eq!(builder.url, "https://example.com");
        assert!(builder.params.is_empty());
        assert!(builder.file.is_none());
    }

    #[test]
    fn test_builder_single_param() {
        let builder =
            RequestBuilder::new(HttpMethod::Post, "https://example.com").param("key1", "value1");

        assert_eq!(builder.params.len(), 1);
        assert_eq!(
            builder.params[0],
            ("key1".to_string(), "value1".to_string())
        );
    }

    #[test]
    fn test_builder_multiple_params() {
        let builder = RequestBuilder::new(HttpMethod::Post, "https://example.com")
            .param("key1", "value1")
            .param("key2", "value2");

        assert_eq!(builder.params.len(), 2);
    }

    #[test]
    fn test_builder_params_batch() {
        let params = vec![
            ("key1".to_string(), "value1".to_string()),
            ("key2".to_string(), "value2".to_string()),
        ];

        let builder = RequestBuilder::new(HttpMethod::Post, "https://example.com").params(params);

        assert_eq!(builder.params.len(), 2);
    }

    #[test]
    fn test_builder_file() {
        let builder = RequestBuilder::new(HttpMethod::Post, "https://example.com/upload")
            .file("image", "/path/to/file.jpg");

        assert!(builder.file.is_some());
        let (field, path) = builder.file.unwrap();
        assert_eq!(field, "image");
        assert_eq!(path, "/path/to/file.jpg");
    }

    #[test]
    fn test_params_for_signing() {
        let builder = RequestBuilder::new(HttpMethod::Post, "https://example.com")
            .param("key1", "value1")
            .param("key2", "value2");

        let params = builder.params_for_signing();
        assert_eq!(params.len(), 2);
        assert_eq!(params[0], ("key1", "value1"));
        assert_eq!(params[1], ("key2", "value2"));
    }
}
