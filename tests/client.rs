//! Integration tests for PlurkClient creation and configuration.

mod common;

use plurrrk::client::PlurkClient;
use plurrrk::PlurkError;

#[test]
fn test_client_creation_without_token() {
    let (consumer_key, consumer_secret) = common::test_credentials();
    let _client = PlurkClient::new(consumer_key, consumer_secret);

    // Client creation always succeeds
}

#[test]
fn test_client_creation_with_token() {
    let (consumer_key, consumer_secret) = common::test_credentials();
    let (token_key, token_secret) = common::test_access_token();

    let _client = PlurkClient::with_token(consumer_key, consumer_secret, token_key, token_secret);

    // Client creation always succeeds
}

#[test]
fn test_client_missing_credentials() {
    let _client = PlurkClient::new("", "");
    // Client creation itself should succeed even with empty credentials
}

#[test]
fn test_client_auth_url_generation() {
    let (consumer_key, consumer_secret) = common::test_credentials();
    let client = PlurkClient::new(consumer_key, consumer_secret);

    // Get auth URL should fail without request token
    let result = client.get_auth_url();
    assert!(result.is_err());

    if let Err(PlurkError::MissingToken) = result {
        // Expected error
    } else {
        panic!("Expected MissingToken error");
    }
}

#[test]
fn test_client_verify_without_request_token() {
    let (consumer_key, consumer_secret) = common::test_credentials();
    let mut client = PlurkClient::new(consumer_key, consumer_secret);

    // Should fail since we haven't requested a token yet
    let result = tokio_test::block_on(client.verify_auth("12345"));
    assert!(result.is_err());
}

#[test]
fn test_error_types() {
    // Test that error types are publicly accessible
    let _err = PlurkError::MissingToken;
    let _err = PlurkError::Auth("test".to_string());
    let _err = PlurkError::Cache("test".to_string());
    let _err = PlurkError::InvalidConfig("test".to_string());
}

#[test]
fn test_error_display() {
    let err = PlurkError::MissingToken;
    assert!(err.to_string().contains("token"));

    let err = PlurkError::Auth("custom message".to_string());
    assert!(err.to_string().contains("custom message"));
}
