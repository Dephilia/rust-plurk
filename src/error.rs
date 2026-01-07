//! Error types for the plurrrk library.
//!
//! This module provides a unified error handling system using the [`PlurkError`] enum.
//! All error types from external dependencies and internal operations are converted
//! into this single error type for consistent error handling across the library.

/// The main error type for all plurrrk operations.
///
/// This enum covers all possible error conditions that can occur when using
/// the plurrrk library, including HTTP errors, authentication failures,
/// cache operations, API errors, and more.
///
/// # Examples
///
/// ```
/// use plurrrk::{PlurkError, Result};
///
/// fn example() -> Result<()> {
///     // Operations that might fail
///     Err(PlurkError::Auth("Invalid credentials".to_string()))
/// }
/// ```
#[derive(Debug, thiserror::Error)]
pub enum PlurkError {
    /// HTTP request failed.
    ///
    /// This error occurs when the underlying HTTP client encounters an error,
    /// such as network connectivity issues, timeout, or invalid URLs.
    #[error("HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),

    /// OAuth authentication failed.
    ///
    /// This error occurs during the OAuth flow, such as when requesting tokens,
    /// verifying credentials, or signing requests.
    #[error("OAuth authentication failed: {0}")]
    Auth(String),

    /// Cache operation failed.
    ///
    /// This error occurs when reading from or writing to the token cache,
    /// including XDG directory resolution failures.
    #[error("Cache operation failed: {0}")]
    Cache(String),

    /// API error response from Plurk.
    ///
    /// This error occurs when the Plurk API returns an error response,
    /// including the HTTP status code and error message.
    #[error("API error {status}: {message}")]
    Api {
        /// HTTP status code
        status: u16,
        /// Error message from the API
        message: String,
    },

    /// JSON serialization or deserialization failed.
    ///
    /// This error occurs when parsing API responses or serializing request data.
    #[error("Serialization failed: {0}")]
    Serialization(#[from] serde_json::Error),

    /// URL encoding/decoding failed.
    ///
    /// This error occurs when URL-encoding query parameters fails.
    #[error("URL encoding failed: {0}")]
    UrlEncoding(#[from] serde_urlencoded::ser::Error),

    /// I/O operation failed.
    ///
    /// This error occurs during file operations, such as reading or writing
    /// to the token cache.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Invalid configuration or parameters.
    ///
    /// This error occurs when the user provides invalid configuration,
    /// such as missing required fields or invalid parameter values.
    #[error("Invalid configuration: {0}")]
    InvalidConfig(String),

    /// Missing required token.
    ///
    /// This error occurs when attempting an operation that requires
    /// authentication without having a valid access token.
    #[error("Missing access token. Please authenticate first.")]
    MissingToken,
}

/// A specialized Result type for plurrrk operations.
///
/// This is a convenience type alias that uses [`PlurkError`] as the error type.
///
/// # Examples
///
/// ```
/// use plurrrk::Result;
///
/// fn example() -> Result<String> {
///     Ok("success".to_string())
/// }
/// ```
pub type Result<T> = std::result::Result<T, PlurkError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_error_display() {
        let err = PlurkError::Auth("test error".to_string());
        assert_eq!(err.to_string(), "OAuth authentication failed: test error");

        let err = PlurkError::Api {
            status: 400,
            message: "Bad Request".to_string(),
        };
        assert_eq!(err.to_string(), "API error 400: Bad Request");

        let err = PlurkError::MissingToken;
        assert_eq!(
            err.to_string(),
            "Missing access token. Please authenticate first."
        );
    }

    #[test]
    fn test_error_conversion() {
        // Test that std::io::Error converts to PlurkError
        let io_err = std::io::Error::new(std::io::ErrorKind::NotFound, "file not found");
        let plurk_err: PlurkError = io_err.into();
        assert!(matches!(plurk_err, PlurkError::Io(_)));

        // Test that serde_json::Error converts to PlurkError
        let json_err: serde_json::Error =
            serde_json::from_str::<serde_json::Value>("invalid json").unwrap_err();
        let plurk_err: PlurkError = json_err.into();
        assert!(matches!(plurk_err, PlurkError::Serialization(_)));
    }
}
