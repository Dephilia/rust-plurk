//! Common types and constants used throughout the library.
//!
//! This module provides shared type definitions, constants, and utilities
//! that are used across multiple modules in the plurrrk library.

/// HTTP methods supported by the Plurk API.
///
/// The Plurk API primarily uses POST requests, but some endpoints
/// support GET requests as well.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    /// HTTP GET request
    Get,
    /// HTTP POST request
    Post,
}

impl HttpMethod {
    /// Returns the HTTP method as a string.
    ///
    /// # Examples
    ///
    /// ```
    /// use plurrrk::types::HttpMethod;
    ///
    /// assert_eq!(HttpMethod::Get.as_str(), "GET");
    /// assert_eq!(HttpMethod::Post.as_str(), "POST");
    /// ```
    pub fn as_str(&self) -> &'static str {
        match self {
            HttpMethod::Get => "GET",
            HttpMethod::Post => "POST",
        }
    }
}

impl From<HttpMethod> for reqwest::Method {
    fn from(method: HttpMethod) -> Self {
        match method {
            HttpMethod::Get => reqwest::Method::GET,
            HttpMethod::Post => reqwest::Method::POST,
        }
    }
}

/// Content type for HTTP requests.
///
/// This determines how request body data is encoded and sent to the API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentType {
    /// Application/x-www-form-urlencoded (standard form data)
    Application,
    /// Multipart/form-data (for file uploads)
    Multipart,
}

/// Base URL for the Plurk API.
pub const BASE_URL: &str = "https://www.plurk.com";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_http_method_as_str() {
        assert_eq!(HttpMethod::Get.as_str(), "GET");
        assert_eq!(HttpMethod::Post.as_str(), "POST");
    }

    #[test]
    fn test_http_method_conversion() {
        let method: reqwest::Method = HttpMethod::Get.into();
        assert_eq!(method, reqwest::Method::GET);

        let method: reqwest::Method = HttpMethod::Post.into();
        assert_eq!(method, reqwest::Method::POST);
    }

    #[test]
    fn test_base_url() {
        assert_eq!(BASE_URL, "https://www.plurk.com");
    }
}
