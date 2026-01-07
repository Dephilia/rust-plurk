//! Token caching functionality.
//!
//! This module provides persistent storage for OAuth access tokens using
//! the XDG Base Directory specification. This allows tokens to be cached
//! across sessions, eliminating the need to re-authenticate every time.
//!
//! # Examples
//!
//! ```no_run
//! use plurrrk::cache::TokenStore;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let store = TokenStore::new()?;
//!
//! // Save a token after authentication
//! store.save("my_consumer_key", "access_token_key", "access_token_secret")?;
//!
//! // Later, load the cached token
//! if let Some((token_key, token_secret)) = store.load("my_consumer_key")? {
//!     println!("Using cached token");
//! }
//! # Ok(())
//! # }
//! ```

mod token_store;

pub use token_store::TokenStore;
