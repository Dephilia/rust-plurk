//! Token caching using XDG Base Directory specification.
//!
//! This module provides functionality to cache OAuth access tokens on disk
//! following the XDG Base Directory specification. Tokens are stored in
//! `$XDG_CACHE_HOME/plurrrk/tokens.json` (or platform equivalent).

use crate::error::{PlurkError, Result};
use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

/// Token cache manager using XDG Base Directory specification.
///
/// This struct manages persistent storage of OAuth access tokens on disk.
/// Tokens are stored as JSON in the XDG cache directory, typically:
/// - Linux: `~/.cache/plurrrk/tokens.json`
/// - macOS: `~/Library/Caches/plurrrk/tokens.json`
/// - Windows: `%LOCALAPPDATA%\plurrrk\cache\tokens.json`
///
/// # Security
///
/// Tokens are stored in plain text JSON format. The cache directory is
/// created with user-only permissions (0700 on Unix systems) to provide
/// basic protection.
///
/// # Examples
///
/// ```no_run
/// use plurrrk::cache::TokenStore;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let store = TokenStore::new()?;
///
/// // Save a token
/// store.save("my_consumer_key", "token_key", "token_secret")?;
///
/// // Load a token
/// if let Some((token_key, token_secret)) = store.load("my_consumer_key")? {
///     println!("Found cached token: {}", token_key);
/// }
///
/// // Clear a token
/// store.clear("my_consumer_key")?;
/// # Ok(())
/// # }
/// ```
pub struct TokenStore {
    cache_file: PathBuf,
}

/// Internal structure for storing cached tokens.
#[derive(Debug, Serialize, Deserialize)]
struct CachedToken {
    token_key: String,
    token_secret: String,
    cached_at: u64,
}

/// Container for all cached tokens (keyed by consumer key).
#[derive(Debug, Serialize, Deserialize, Default)]
struct TokenCache {
    tokens: HashMap<String, CachedToken>,
}

impl TokenStore {
    /// Creates a new token store using the XDG cache directory.
    ///
    /// This method resolves the appropriate cache directory for the current
    /// platform and ensures it exists. If the directory cannot be created or
    /// determined, an error is returned.
    ///
    /// # Errors
    ///
    /// Returns [`PlurkError::Cache`] if:
    /// - The XDG cache directory cannot be determined
    /// - The cache directory cannot be created
    /// - Directory permissions cannot be set
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use plurrrk::cache::TokenStore;
    ///
    /// let store = TokenStore::new()?;
    /// # Ok::<(), plurrrk::PlurkError>(())
    /// ```
    pub fn new() -> Result<Self> {
        let proj_dirs = ProjectDirs::from("", "", "plurrrk")
            .ok_or_else(|| PlurkError::Cache("Could not determine cache directory".to_string()))?;

        let cache_dir = proj_dirs.cache_dir();

        // Ensure cache directory exists
        fs::create_dir_all(cache_dir)
            .map_err(|e| PlurkError::Cache(format!("Failed to create cache directory: {}", e)))?;

        // Set directory permissions on Unix systems (user-only)
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let permissions = fs::Permissions::from_mode(0o700);
            fs::set_permissions(cache_dir, permissions).map_err(|e| {
                PlurkError::Cache(format!("Failed to set cache directory permissions: {}", e))
            })?;
        }

        let cache_file = cache_dir.join("tokens.json");

        Ok(Self { cache_file })
    }

    /// Saves an access token to the cache.
    ///
    /// The token is associated with the provided consumer key, allowing multiple
    /// applications (with different consumer keys) to cache their tokens
    /// separately.
    ///
    /// # Arguments
    ///
    /// * `consumer_key` - The OAuth consumer key to associate with this token
    /// * `token_key` - The OAuth access token key
    /// * `token_secret` - The OAuth access token secret
    ///
    /// # Errors
    ///
    /// Returns [`PlurkError::Cache`] if the token cannot be written to disk.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use plurrrk::cache::TokenStore;
    /// # fn main() -> Result<(), plurrrk::PlurkError> {
    /// let store = TokenStore::new()?;
    /// store.save("my_app_key", "user_token_key", "user_token_secret")?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn save(&self, consumer_key: &str, token_key: &str, token_secret: &str) -> Result<()> {
        let mut cache = self.load_cache()?;

        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| PlurkError::Cache(format!("Failed to get current time: {}", e)))?
            .as_secs();

        cache.tokens.insert(
            consumer_key.to_string(),
            CachedToken {
                token_key: token_key.to_string(),
                token_secret: token_secret.to_string(),
                cached_at: timestamp,
            },
        );

        self.write_cache(&cache)?;

        Ok(())
    }

    /// Loads an access token from the cache.
    ///
    /// Returns `None` if no token is cached for the given consumer key.
    ///
    /// # Arguments
    ///
    /// * `consumer_key` - The OAuth consumer key to look up
    ///
    /// # Returns
    ///
    /// Returns `Some((token_key, token_secret))` if a cached token is found,
    /// or `None` if no token exists for this consumer key.
    ///
    /// # Errors
    ///
    /// Returns [`PlurkError::Cache`] if the cache file cannot be read or parsed.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use plurrrk::cache::TokenStore;
    /// # fn main() -> Result<(), plurrrk::PlurkError> {
    /// let store = TokenStore::new()?;
    ///
    /// match store.load("my_app_key")? {
    ///     Some((token_key, token_secret)) => {
    ///         println!("Found cached token");
    ///     }
    ///     None => {
    ///         println!("No cached token found");
    ///     }
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn load(&self, consumer_key: &str) -> Result<Option<(String, String)>> {
        let cache = self.load_cache()?;

        Ok(cache
            .tokens
            .get(consumer_key)
            .map(|token| (token.token_key.clone(), token.token_secret.clone())))
    }

    /// Clears a cached token.
    ///
    /// Removes the token associated with the given consumer key from the cache.
    /// Does nothing if no token exists for this consumer key.
    ///
    /// # Arguments
    ///
    /// * `consumer_key` - The OAuth consumer key whose token should be cleared
    ///
    /// # Errors
    ///
    /// Returns [`PlurkError::Cache`] if the cache cannot be updated.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use plurrrk::cache::TokenStore;
    /// # fn main() -> Result<(), plurrrk::PlurkError> {
    /// let store = TokenStore::new()?;
    /// store.clear("my_app_key")?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn clear(&self, consumer_key: &str) -> Result<()> {
        let mut cache = self.load_cache()?;
        cache.tokens.remove(consumer_key);
        self.write_cache(&cache)?;
        Ok(())
    }

    /// Clears all cached tokens.
    ///
    /// Removes the entire cache file, clearing all tokens for all consumer keys.
    ///
    /// # Errors
    ///
    /// Returns [`PlurkError::Cache`] if the cache file cannot be deleted.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use plurrrk::cache::TokenStore;
    /// # fn main() -> Result<(), plurrrk::PlurkError> {
    /// let store = TokenStore::new()?;
    /// store.clear_all()?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn clear_all(&self) -> Result<()> {
        if self.cache_file.exists() {
            fs::remove_file(&self.cache_file)
                .map_err(|e| PlurkError::Cache(format!("Failed to remove cache file: {}", e)))?;
        }
        Ok(())
    }

    /// Returns the path to the cache file.
    ///
    /// This is useful for debugging or displaying the cache location to users.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use plurrrk::cache::TokenStore;
    /// # fn main() -> Result<(), plurrrk::PlurkError> {
    /// let store = TokenStore::new()?;
    /// println!("Cache file: {}", store.cache_path().display());
    /// # Ok(())
    /// # }
    /// ```
    pub fn cache_path(&self) -> &PathBuf {
        &self.cache_file
    }

    /// Loads the cache from disk.
    fn load_cache(&self) -> Result<TokenCache> {
        if !self.cache_file.exists() {
            return Ok(TokenCache::default());
        }

        let contents = fs::read_to_string(&self.cache_file)
            .map_err(|e| PlurkError::Cache(format!("Failed to read cache file: {}", e)))?;

        let cache: TokenCache = serde_json::from_str(&contents)
            .map_err(|e| PlurkError::Cache(format!("Failed to parse cache file: {}", e)))?;

        Ok(cache)
    }

    /// Writes the cache to disk.
    fn write_cache(&self, cache: &TokenCache) -> Result<()> {
        let contents = serde_json::to_string_pretty(cache)
            .map_err(|e| PlurkError::Cache(format!("Failed to serialize cache: {}", e)))?;

        fs::write(&self.cache_file, contents)
            .map_err(|e| PlurkError::Cache(format!("Failed to write cache file: {}", e)))?;

        // Set file permissions on Unix systems (user-only)
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let permissions = fs::Permissions::from_mode(0o600);
            fs::set_permissions(&self.cache_file, permissions).map_err(|e| {
                PlurkError::Cache(format!("Failed to set cache file permissions: {}", e))
            })?;
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;

    // Helper to create a test token store with a temporary cache directory
    fn test_token_store() -> Result<TokenStore> {
        let temp_dir = env::temp_dir().join(format!("plurrrk_test_{}", rand::random::<u64>()));
        fs::create_dir_all(&temp_dir)?;

        Ok(TokenStore {
            cache_file: temp_dir.join("tokens.json"),
        })
    }

    #[test]
    fn test_save_and_load() -> Result<()> {
        let store = test_token_store()?;

        // Save a token
        store.save("test_consumer", "test_token_key", "test_token_secret")?;

        // Load the token
        let loaded = store.load("test_consumer")?;
        assert_eq!(
            loaded,
            Some((
                "test_token_key".to_string(),
                "test_token_secret".to_string()
            ))
        );

        // Clean up
        store.clear_all()?;
        Ok(())
    }

    #[test]
    fn test_load_nonexistent() -> Result<()> {
        let store = test_token_store()?;

        let loaded = store.load("nonexistent_consumer")?;
        assert_eq!(loaded, None);

        Ok(())
    }

    #[test]
    fn test_clear() -> Result<()> {
        let store = test_token_store()?;

        // Save a token
        store.save("test_consumer", "tk", "ts")?;
        assert!(store.load("test_consumer")?.is_some());

        // Clear it
        store.clear("test_consumer")?;
        assert!(store.load("test_consumer")?.is_none());

        // Clean up
        store.clear_all()?;
        Ok(())
    }

    #[test]
    fn test_multiple_consumers() -> Result<()> {
        let store = test_token_store()?;

        // Save tokens for multiple consumers
        store.save("consumer1", "tk1", "ts1")?;
        store.save("consumer2", "tk2", "ts2")?;

        // Load them separately
        let loaded1 = store.load("consumer1")?;
        let loaded2 = store.load("consumer2")?;

        assert_eq!(loaded1, Some(("tk1".to_string(), "ts1".to_string())));
        assert_eq!(loaded2, Some(("tk2".to_string(), "ts2".to_string())));

        // Clean up
        store.clear_all()?;
        Ok(())
    }

    #[test]
    fn test_clear_all() -> Result<()> {
        let store = test_token_store()?;

        // Save multiple tokens
        store.save("consumer1", "tk1", "ts1")?;
        store.save("consumer2", "tk2", "ts2")?;

        // Clear all
        store.clear_all()?;

        // Verify all are gone
        assert!(store.load("consumer1")?.is_none());
        assert!(store.load("consumer2")?.is_none());

        Ok(())
    }

    #[test]
    fn test_update_token() -> Result<()> {
        let store = test_token_store()?;

        // Save initial token
        store.save("consumer", "tk1", "ts1")?;

        // Update with new token
        store.save("consumer", "tk2", "ts2")?;

        // Verify updated
        let loaded = store.load("consumer")?;
        assert_eq!(loaded, Some(("tk2".to_string(), "ts2".to_string())));

        // Clean up
        store.clear_all()?;
        Ok(())
    }
}
