//! Common test utilities for integration tests.

use std::env;
use std::fs;
use std::path::PathBuf;

/// Creates a temporary directory for testing.
#[allow(dead_code)]
pub fn temp_dir() -> PathBuf {
    let dir = env::temp_dir().join(format!("plurrrk_test_{}", rand::random::<u64>()));
    fs::create_dir_all(&dir).expect("Failed to create temp dir");
    dir
}

/// Test credentials for OAuth testing.
#[allow(dead_code)]
pub fn test_credentials() -> (&'static str, &'static str) {
    ("test_consumer_key", "test_consumer_secret")
}

/// Test access token for OAuth testing.
#[allow(dead_code)]
pub fn test_access_token() -> (&'static str, &'static str) {
    ("test_token_key", "test_token_secret")
}

/// Cleans up a temporary directory.
#[allow(dead_code)]
pub fn cleanup_dir(dir: &PathBuf) {
    let _ = fs::remove_dir_all(dir);
}
