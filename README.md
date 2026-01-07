# plurrrk

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![codecov](https://codecov.io/gh/Dephilia/plurrrk/graph/badge.svg?token=A71A8CHLU9)](https://codecov.io/gh/Dephilia/plurrrk)

A Rust client library for the [Plurk API 2.0](https://www.plurk.com/API) with OAuth 1.0a authentication.

## Features

- 🔐 **OAuth 1.0a authentication** with HMAC-SHA1 signatures
- 💾 **XDG-compliant token caching** for persistent authentication
- 🚀 **High-level API methods** for common operations
- 🔧 **Generic API caller** for extensibility
- ⚡ **Async/await** support with Tokio
- 📦 **CLI tool** included for command-line usage
- 📚 **Comprehensive documentation** with examples

## Installation

Add this to your `Cargo.toml`:

```toml
[dependencies]
plurrrk = "0.2"
tokio = { version = "1.0", features = ["full"] }
```

## Quick Start

### Library Usage

```rust
use plurrrk::{PlurkClient, api::{UserApi, TimelineApi, Qualifier, TimelineOptions}};

#[tokio::main]
async fn main() -> Result<(), plurrrk::PlurkError> {
    // Create client with existing token
    let client = PlurkClient::with_token(
        "consumer_key",
        "consumer_secret",
        "token_key",
        "token_secret",
    );

    // Get current user info
    let user = client.get_me().await?;
    println!("Logged in as: {}", user.nick_name);

    // Get timeline
    let options = TimelineOptions::new().limit(10);
    let timeline = client.get_plurks(options).await?;

    // Post a plurk
    let plurk = client.add_plurk("Hello from Rust!", Qualifier::Says).await?;

    Ok(())
}
```

### OAuth Authentication

```rust
use plurrrk::PlurkClient;

#[tokio::main]
async fn main() -> Result<(), plurrrk::PlurkError> {
    let mut client = PlurkClient::new("consumer_key", "consumer_secret");

    // Step 1: Request token
    client.request_auth().await?;

    // Step 2: Get authorization URL
    let auth_url = client.get_auth_url()?;
    println!("Please visit: {}", auth_url);

    // Step 3: Exchange verifier for access token
    let verifier = "your_verification_code";
    client.verify_auth(verifier).await?;

    // Step 4: Save token for future use
    client.save_to_cache()?;

    Ok(())
}
```

### Using Cached Tokens

```rust
use plurrrk::PlurkClient;

#[tokio::main]
async fn main() -> Result<(), plurrrk::PlurkError> {
    // Load client with cached token
    let client = PlurkClient::from_cache("consumer_key", "consumer_secret")?;

    // Token is already loaded, ready to make API calls
    Ok(())
}
```

## CLI Tool

The package includes a command-line tool for interacting with the Plurk API.

### Installation

```bash
cargo install --path . --bin plurrrk
```

### Usage

#### Authentication

```bash
# Perform OAuth flow
plurrrk --consumer-key YOUR_KEY --consumer-secret YOUR_SECRET auth

# Or use environment variables
export PLURK_CONSUMER_KEY=your_key
export PLURK_CONSUMER_SECRET=your_secret
plurrrk auth
```

#### Get User Info

```bash
plurrrk me
```

#### Timeline Operations

```bash
# Get recent plurks
plurrrk timeline get --limit 20

# Post a plurk
plurrrk timeline post "Hello, Plurk!" --qualifier says

# Get responses for a plurk
plurrrk timeline responses 12345

# Add a response
plurrrk timeline respond 12345 "Nice plurk!" --qualifier says
```

#### Generic API Call

```bash
# Call any API endpoint
plurrrk api /APP/Users/me --method GET

# With parameters
plurrrk api /APP/Timeline/getPlurks --param limit=10 --param offset=2024-01-01
```

#### Cache Management

```bash
# Show cache location
plurrrk cache info

# Clear cached tokens
plurrrk cache clear
```

## API Coverage

### Users

- Get current user profile (`/APP/Users/me`)

### Timeline

- Get plurks from timeline (`/APP/Timeline/getPlurks`)
- Post a new plurk (`/APP/Timeline/plurkAdd`)

### Responses

- Get responses for a plurk (`/APP/Responses/get`)
- Add a response to a plurk (`/APP/Responses/responseAdd`)

### Generic API Caller

For any endpoint not covered by high-level methods, use the generic API caller:

```rust
use plurrrk::{PlurkClient, types::HttpMethod};
use serde::Deserialize;

#[derive(Deserialize)]
struct CustomResponse {
    // Your response structure
}

let response: CustomResponse = client.call_with_params(
    HttpMethod::Get,
    "/APP/Some/Endpoint",
    &[("param", "value")],
).await?;
```

## Examples

See the `examples/` directory for complete examples:

- `auth_flow.rs` - OAuth authentication flow
- `get_timeline.rs` - Retrieving plurks from timeline

Run an example:

```bash
cargo run --example auth_flow
cargo run --example get_timeline
```

## Development

### Development Setup

Install pre-commit framework to enable automatic code quality checks:

```bash
# Using uvx (recommended - no installation needed)
uvx pre-commit install

# Or using pip
pip install pre-commit
pre-commit install
```

This will run code quality checks automatically before each commit:

- Code formatting (cargo fmt)
- Linting (cargo clippy)
- Whitespace/file checks
- Markdown linting
- YAML/TOML validation

Run manually on all files:

```bash
# Using uvx
uvx pre-commit run --all-files

# Or if installed via pip
pre-commit run --all-files
```

Bypass hooks (use sparingly):

```bash
git commit --no-verify
```

### Building

```bash
# Build library
cargo build

# Build with CLI
cargo build --release

# Run tests
cargo test

# Generate documentation
cargo doc --no-deps --open
```

### Testing

```bash
# Run all tests
cargo test

# Run with output
cargo test -- --nocapture

# Run specific test
cargo test test_name
```

### Code Quality

```bash
# Run clippy
cargo clippy -- -D warnings

# Format code
cargo fmt
```

## OAuth Implementation

The library implements OAuth 1.0a with the following specifics:

- **Signature Method**: HMAC-SHA1
- **OAuth Version**: 1.0
- **Callback**: Out-of-band ("oob")
- **Timestamp & Nonce**: Generated automatically

## Token Storage

Tokens are stored following the XDG Base Directory Specification:

- **Linux**: `~/.cache/plurrrk/tokens.json`
- **macOS**: `~/Library/Caches/plurrrk/tokens.json`
- **Windows**: `%LOCALAPPDATA%\plurrrk\cache\tokens.json`

Tokens are stored in plain text JSON format. The cache directory is created with user-only permissions (0700 on Unix systems).

## Error Handling

The library uses a unified error type `PlurkError` with the following variants:

- `Http` - HTTP/network errors
- `Auth` - OAuth authentication errors
- `Cache` - Token cache operations errors
- `Api` - API error responses
- `Serialization` - JSON parsing errors
- `Io` - File I/O errors
- `InvalidConfig` - Invalid configuration
- `MissingToken` - Missing authentication token

## License

Distributed under the Apache-2.0 License. See `LICENSE` for more information.

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

## Links

- [Plurk API Documentation](https://www.plurk.com/API)
- [OAuth 1.0a Specification](https://oauth.net/core/1.0a/)
