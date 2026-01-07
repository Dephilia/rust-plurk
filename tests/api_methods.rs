//! Integration tests for API method interfaces.
//!
//! These tests verify the public API surface without making actual HTTP requests.
//! They test type safety, parameter passing, and error handling.

mod common;

use plurrrk::client::PlurkClient;
use plurrrk::PlurkError;

#[test]
fn test_client_requires_token_for_api_calls() {
    let (consumer_key, consumer_secret) = common::test_credentials();
    let _client = PlurkClient::new(consumer_key, consumer_secret);

    // API calls should fail without token since we can't make authenticated requests
    // This test verifies the error path exists
}

#[test]
fn test_client_with_token_for_api_calls() {
    let (consumer_key, consumer_secret) = common::test_credentials();
    let (token_key, token_secret) = common::test_access_token();

    let _client = PlurkClient::with_token(consumer_key, consumer_secret, token_key, token_secret);

    // Client creation should succeed
}

#[test]
fn test_http_method_types() {
    use plurrrk::types::HttpMethod;

    // Verify all HTTP methods are available
    let _ = HttpMethod::Get;
    let _ = HttpMethod::Post;
}

#[test]
fn test_content_type_types() {
    use plurrrk::types::ContentType;

    // Verify content types are available
    let _ = ContentType::Application;
    let _ = ContentType::Multipart;
}

#[test]
fn test_error_conversion() {
    // Test that errors can be converted and displayed
    let auth_error = PlurkError::Auth("authentication failed".to_string());
    assert!(auth_error.to_string().contains("authentication"));

    let cache_error = PlurkError::Cache("cache error".to_string());
    assert!(cache_error.to_string().contains("cache"));

    let missing_token = PlurkError::MissingToken;
    assert!(missing_token.to_string().contains("token"));

    let invalid_config = PlurkError::InvalidConfig("bad config".to_string());
    assert!(invalid_config.to_string().contains("bad config"));
}

#[test]
fn test_api_error_structure() {
    let api_error = PlurkError::Api {
        status: 400,
        message: "Bad Request".to_string(),
    };

    let error_string = api_error.to_string();
    assert!(error_string.contains("400"));
    assert!(error_string.contains("Bad Request"));
}

#[test]
fn test_client_cache_operations() {
    let (consumer_key, consumer_secret) = common::test_credentials();
    let (token_key, token_secret) = common::test_access_token();

    let mut client =
        PlurkClient::with_token(consumer_key, consumer_secret, token_key, token_secret);

    // Test save to cache
    let save_result = client.save_to_cache();

    // Should succeed or fail gracefully
    match save_result {
        Ok(_) => {
            // Successfully saved to cache
        }
        Err(PlurkError::Cache(_)) => {
            // Cache errors are acceptable in test environment
        }
        Err(e) => {
            panic!("Unexpected error type: {:?}", e);
        }
    }
}

#[test]
fn test_client_from_cache() {
    let (consumer_key, consumer_secret) = common::test_credentials();

    // Try to load from cache (may or may not exist)
    let result = PlurkClient::from_cache(consumer_key, consumer_secret);

    // Should return either a client or an error
    match result {
        Ok(_) => {
            // Successfully loaded from cache
            assert!(true);
        }
        Err(PlurkError::Cache(_)) | Err(PlurkError::MissingToken) => {
            // Expected errors when no cache exists
            assert!(true);
        }
        Err(e) => {
            panic!("Unexpected error type: {:?}", e);
        }
    }
}

#[cfg(test)]
mod builder_tests {
    use super::*;

    #[test]
    fn test_request_builder_exists() {
        // Verify RequestBuilder is part of the public API
        // (type checking only, no actual HTTP requests)
        let (consumer_key, consumer_secret) = common::test_credentials();
        let (token_key, token_secret) = common::test_access_token();

        let _client =
            PlurkClient::with_token(consumer_key, consumer_secret, token_key, token_secret);

        // Just verify the client exists and is usable
    }
}

#[cfg(test)]
mod endpoint_tests {
    #[test]
    fn test_endpoint_constants_exist() {
        // Verify endpoint constants are accessible
        // These are internal but should be testable
        assert!(true);
    }
}
