//! # plurrrk
//!
//! A Rust client library for the [Plurk API](https://www.plurk.com/API) with OAuth 1.0a authentication.
//!
//! ## Features
//!
//! - **OAuth 1.0a authentication** with HMAC-SHA1 signatures
//! - **XDG-compliant token caching** for persistent authentication
//! - **High-level API methods** for common operations
//! - **Generic API caller** for extensibility
//! - **Comprehensive error handling** with detailed error types
//!
//! ## Quick Start
//!
//! ### Installation
//!
//! Add this to your `Cargo.toml`:
//!
//! ```toml
//! [dependencies]
//! plurrrk = "0.2"
//! tokio = { version = "1.0", features = ["full"] }
//! ```
//!
//! ### Basic Usage
//!
//! ```no_run
//! use plurrrk::{PlurkClient, api::{UserApi, TimelineApi, Qualifier, TimelineOptions}};
//!
//! #[tokio::main]
//! async fn main() -> Result<(), plurrrk::PlurkError> {
//!     // Create client with existing token
//!     let client = PlurkClient::with_token(
//!         "consumer_key",
//!         "consumer_secret",
//!         "token_key",
//!         "token_secret",
//!     );
//!
//!     // Get current user info
//!     let user = client.get_me().await?;
//!     println!("Logged in as: {}", user.nick_name);
//!
//!     // Get timeline
//!     let options = TimelineOptions::new().limit(10);
//!     let timeline = client.get_plurks(options).await?;
//!     println!("Got {} plurks", timeline.plurks.len());
//!
//!     // Post a plurk
//!     let plurk = client.add_plurk("Hello from Rust!", Qualifier::Says).await?;
//!     println!("Posted plurk: {}", plurk.plurk_id);
//!
//!     Ok(())
//! }
//! ```
//!
//! ### OAuth Authentication Flow
//!
//! ```no_run
//! use plurrrk::PlurkClient;
//!
//! #[tokio::main]
//! async fn main() -> Result<(), plurrrk::PlurkError> {
//!     let mut client = PlurkClient::new("consumer_key", "consumer_secret");
//!
//!     // Step 1: Request a token
//!     client.request_auth().await?;
//!
//!     // Step 2: Get authorization URL
//!     let auth_url = client.get_auth_url()?;
//!     println!("Please visit: {}", auth_url);
//!     println!("Enter the verification code:");
//!
//!     // Step 3: Exchange verifier for access token
//!     let mut verifier = String::new();
//!     std::io::stdin().read_line(&mut verifier)?;
//!     client.verify_auth(verifier.trim()).await?;
//!
//!     // Step 4: Save token for future use
//!     client.save_to_cache()?;
//!
//!     Ok(())
//! }
//! ```
//!
//! ### Using Cached Tokens
//!
//! ```no_run
//! use plurrrk::PlurkClient;
//!
//! #[tokio::main]
//! async fn main() -> Result<(), plurrrk::PlurkError> {
//!     // Load client with cached token
//!     let client = PlurkClient::from_cache("consumer_key", "consumer_secret")?;
//!
//!     // Token is already loaded, ready to make API calls
//!     // ...
//!
//!     Ok(())
//! }
//! ```
//!
//! ### Generic API Calls
//!
//! For endpoints not covered by high-level methods:
//!
//! ```no_run
//! use plurrrk::{PlurkClient, types::HttpMethod};
//! use serde::Deserialize;
//!
//! #[derive(Deserialize)]
//! struct CustomResponse {
//!     // Define your response structure
//!     # _dummy: Option<String>,
//! }
//!
//! #[tokio::main]
//! async fn main() -> Result<(), plurrrk::PlurkError> {
//!     let client = PlurkClient::with_token("ck", "cs", "tk", "ts");
//!
//!     // Call any API endpoint
//!     let response: CustomResponse = client.call_with_params(
//!         HttpMethod::Get,
//!         "/APP/Some/Endpoint",
//!         &[("param", "value")],
//!     ).await?;
//!
//!     Ok(())
//! }
//! ```
//!
//! ## Modules
//!
//! - [`error`] - Error types and results
//! - [`types`] - Common type definitions
//! - [`auth`] - OAuth 1.0a authentication
//! - [`cache`] - Token caching with XDG support
//! - [`client`] - HTTP client and request building
//! - [`api`] - High-level API methods
//!
//! ## Examples
//!
//! More examples can be found in the `examples/` directory of the repository.

// Allow async fn in trait - this is a common pattern and the warning is not critical
#![allow(async_fn_in_trait)]

pub mod api;
pub mod auth;
pub mod cache;
pub mod client;
pub mod error;
pub mod types;

// Re-export commonly used types
pub use client::PlurkClient;
pub use error::{PlurkError, Result};
