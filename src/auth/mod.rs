//! OAuth 1.0a authentication for the Plurk API.
//!
//! This module provides types and functions for authenticating with the Plurk API
//! using OAuth 1.0a protocol with HMAC-SHA1 signatures.
//!
//! # Overview
//!
//! The authentication process follows the standard OAuth 1.0a three-legged flow:
//!
//! 1. **Request Token**: Obtain a temporary request token
//! 2. **User Authorization**: Direct the user to authorize your application
//! 3. **Access Token**: Exchange the authorized request token for an access token
//!
//! # Examples
//!
//! ## Creating Credentials
//!
//! ```
//! use plurrrk::auth::Credentials;
//!
//! // Create credentials without a token (for starting OAuth flow)
//! let creds = Credentials::new("consumer_key", "consumer_secret");
//!
//! // Create credentials with an existing token
//! let creds = Credentials::with_all(
//!     "consumer_key",
//!     "consumer_secret",
//!     "token_key",
//!     "token_secret",
//! );
//! ```
//!
//! ## Signing Requests
//!
//! ```
//! use plurrrk::auth::{Credentials, OAuth1};
//!
//! let creds = Credentials::with_all("ck", "cs", "tk", "ts");
//! let mut oauth = OAuth1::new(&creds);
//!
//! // Sign a request
//! oauth.sign("POST", "https://www.plurk.com/APP/Users/me", &[
//!     ("param", "value"),
//! ]);
//!
//! // Get the authorization header
//! let auth_header = oauth.to_header();
//! ```

mod credentials;
mod oauth1;

// Re-export public types
pub use credentials::Credentials;
pub use oauth1::OAuth1;
