//! Integration tests for OAuth 1.0a authentication flow.

mod common;

use plurrrk::auth::{Credentials, OAuth1};

#[test]
fn test_oauth_signature_generation() {
    let creds = Credentials::new("consumer_key", "consumer_secret");
    let mut oauth = OAuth1::new(&creds);

    oauth.sign("GET", "https://www.plurk.com/APP/Users/me", &[]);

    let header = oauth.to_header();
    assert!(header.starts_with("OAuth "));
    assert!(header.contains("oauth_consumer_key="));
    assert!(header.contains("oauth_signature="));
    assert!(header.contains("oauth_timestamp="));
    assert!(header.contains("oauth_nonce="));
}

#[test]
fn test_oauth_with_parameters() {
    let creds = Credentials::with_all(
        "consumer_key",
        "consumer_secret",
        "token_key",
        "token_secret",
    );
    let mut oauth = OAuth1::new(&creds);

    oauth.sign(
        "POST",
        "https://www.plurk.com/APP/Timeline/plurkAdd",
        &[("content", "Hello World"), ("qualifier", "says")],
    );

    let header = oauth.to_header();
    assert!(header.contains("oauth_token="));
    assert!(header.contains("oauth_consumer_key="));
}

#[test]
fn test_oauth_header_format() {
    let creds = Credentials::new("key", "secret");
    let mut oauth = OAuth1::new(&creds);

    oauth.sign("GET", "https://example.com/api", &[]);

    let header = oauth.to_header();

    // Verify OAuth prefix
    assert!(header.starts_with("OAuth "));

    // Verify required parameters are present
    let required_params = [
        "oauth_consumer_key",
        "oauth_nonce",
        "oauth_signature",
        "oauth_signature_method",
        "oauth_timestamp",
        "oauth_version",
    ];

    for param in &required_params {
        assert!(
            header.contains(param),
            "Header missing required parameter: {}",
            param
        );
    }
}

#[test]
fn test_credentials_without_token() {
    let creds = Credentials::new("consumer_key", "consumer_secret");

    assert!(!creds.has_token());
    assert_eq!(creds.consumer_key(), "consumer_key");
}

#[test]
fn test_credentials_with_token() {
    let creds = Credentials::with_all("ck", "cs", "tk", "ts");

    assert!(creds.has_token());
    assert_eq!(creds.consumer_key(), "ck");
    assert_eq!(creds.token_key(), Some("tk"));
}

#[test]
fn test_credentials_add_token() {
    let creds = Credentials::new("ck", "cs");
    assert!(!creds.has_token());

    let creds = creds.with_token("tk", "ts");
    assert!(creds.has_token());
    assert_eq!(creds.token_key(), Some("tk"));
}
