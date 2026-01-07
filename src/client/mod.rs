//! Plurk API client implementation.
//!
//! This module provides the main [`PlurkClient`] for interacting with the Plurk API,
//! along with supporting types for building and executing HTTP requests.
//!
//! # Examples
//!
//! ## Basic Usage
//!
//! ```no_run
//! use plurrrk::PlurkClient;
//!
//! # async fn example() -> Result<(), plurrrk::PlurkError> {
//! // Create a client
//! let mut client = PlurkClient::new("consumer_key", "consumer_secret");
//!
//! // Perform OAuth flow
//! client.request_auth().await?;
//! let auth_url = client.get_auth_url()?;
//! println!("Visit: {}", auth_url);
//!
//! // After user authorizes, exchange verifier for access token
//! client.verify_auth("verifier_code").await?;
//!
//! // Save token for future use
//! client.save_to_cache()?;
//! # Ok(())
//! # }
//! ```
//!
//! ## Using Cached Tokens
//!
//! ```no_run
//! use plurrrk::PlurkClient;
//!
//! # async fn example() -> Result<(), plurrrk::PlurkError> {
//! // Load client with cached token
//! let client = PlurkClient::from_cache("consumer_key", "consumer_secret")?;
//!
//! // Make API calls
//! // (see the api module for high-level methods)
//! # Ok(())
//! # }
//! ```

pub mod builder;
pub mod endpoints;
mod plurk;

pub use builder::RequestBuilder;
pub use plurk::PlurkClient;
