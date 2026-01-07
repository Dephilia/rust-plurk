//! High-level API methods for common Plurk operations.
//!
//! This module provides extension traits that add high-level API methods
//! to the [`PlurkClient`](crate::client::PlurkClient). These methods handle
//! the common use cases for interacting with the Plurk API.
//!
//! # Overview
//!
//! The API is organized into three main categories:
//!
//! - **Users** ([`UserApi`]) - User profile information
//! - **Timeline** ([`TimelineApi`]) - Plurk timeline operations
//! - **Responses** ([`ResponseApi`]) - Comments on plurks
//!
//! # Examples
//!
//! ```no_run
//! use plurrrk::PlurkClient;
//! use plurrrk::api::{UserApi, TimelineApi, Qualifier, TimelineOptions};
//!
//! # async fn example() -> Result<(), plurrrk::PlurkError> {
//! let client = PlurkClient::with_token("ck", "cs", "tk", "ts");
//!
//! // Get current user info
//! let user = client.get_me().await?;
//! println!("User: {}", user.nick_name);
//!
//! // Get timeline
//! let options = TimelineOptions::new().limit(10);
//! let timeline = client.get_plurks(options).await?;
//!
//! // Post a plurk
//! let plurk = client.add_plurk("Hello, Plurk!", Qualifier::Says).await?;
//! # Ok(())
//! # }
//! ```

pub mod responses;
pub mod timeline;
pub mod users;

// Re-export types and traits for convenience
pub use responses::{Response, ResponseApi, ResponsesData};
pub use timeline::{Plurk, Qualifier, TimelineApi, TimelineOptions, TimelineResponse};
pub use users::{UserApi, UserInfo};
