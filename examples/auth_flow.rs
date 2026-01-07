//! Example: OAuth authentication flow
//!
//! This example demonstrates the complete OAuth 1.0a authentication flow
//! for obtaining access tokens.
//!
//! Run with:
//! ```bash
//! cargo run --example auth_flow
//! ```

use plurrrk::PlurkClient;
use std::io::{self, Write};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("Plurk OAuth Authentication Example\n");

    // Get consumer credentials from environment or user input
    let consumer_key = std::env::var("PLURK_CONSUMER_KEY").unwrap_or_else(|_| {
        print!("Enter consumer key: ");
        io::stdout().flush().unwrap();
        let mut input = String::new();
        io::stdin().read_line(&mut input).unwrap();
        input.trim().to_string()
    });

    let consumer_secret = std::env::var("PLURK_CONSUMER_SECRET").unwrap_or_else(|_| {
        print!("Enter consumer secret: ");
        io::stdout().flush().unwrap();
        let mut input = String::new();
        io::stdin().read_line(&mut input).unwrap();
        input.trim().to_string()
    });

    println!("\nStarting OAuth flow...\n");

    // Create client
    let mut client = PlurkClient::new(consumer_key, consumer_secret);

    // Step 1: Request a temporary token
    println!("Step 1: Requesting temporary token...");
    client.request_auth().await?;
    println!("✓ Temporary token obtained\n");

    // Step 2: Get authorization URL
    println!("Step 2: Get authorization URL");
    let auth_url = client.get_auth_url()?;
    println!("\nPlease visit this URL in your browser:");
    println!("{}\n", auth_url);
    println!("After authorizing, you will receive a verification code.\n");

    // Step 3: Get verifier from user
    print!("Enter the verification code: ");
    io::stdout().flush()?;
    let mut verifier = String::new();
    io::stdin().read_line(&mut verifier)?;
    let verifier = verifier.trim();

    // Step 4: Exchange verifier for access token
    println!("\nStep 3: Exchanging verifier for access token...");
    client.verify_auth(verifier).await?;
    println!("✓ Access token obtained\n");

    // Step 5: Save to cache
    println!("Step 4: Saving token to cache...");
    client.save_to_cache()?;
    println!("✓ Token saved\n");

    println!("Authentication successful!");
    println!("\nYou can now use the cached token in future sessions.");
    println!("The token is stored in your XDG cache directory.");

    Ok(())
}
