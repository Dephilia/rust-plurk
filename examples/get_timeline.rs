//! Example: Getting plurks from timeline
//!
//! This example demonstrates how to retrieve plurks from your timeline.
//!
//! Run with:
//! ```bash
//! cargo run --example get_timeline
//! ```

use plurrrk::api::{TimelineApi, TimelineOptions};
use plurrrk::PlurkClient;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("Plurk Timeline Example\n");

    // Get consumer credentials from environment
    let consumer_key = std::env::var("PLURK_CONSUMER_KEY")
        .expect("PLURK_CONSUMER_KEY environment variable not set");
    let consumer_secret = std::env::var("PLURK_CONSUMER_SECRET")
        .expect("PLURK_CONSUMER_SECRET environment variable not set");

    // Load client from cache (assumes you've run auth_flow.rs first)
    println!("Loading client from cache...");
    let client = PlurkClient::from_cache(consumer_key, consumer_secret)?;
    println!("✓ Client loaded\n");

    // Get timeline with options
    let options = TimelineOptions::new().limit(10);

    println!("Fetching timeline (limit: 10)...");
    let timeline = client.get_plurks(options).await?;
    println!("✓ Got {} plurks\n", timeline.plurks.len());

    // Display plurks
    println!("{}", "=".repeat(70));
    for (i, plurk) in timeline.plurks.iter().enumerate() {
        println!("\n[{}] Plurk ID: {}", i + 1, plurk.plurk_id);
        println!("Owner: {}", plurk.owner_id);
        println!("{}: {}", plurk.qualifier, plurk.content);
        println!("Responses: {}", plurk.response_count);

        if let Some(posted) = &plurk.posted {
            println!("Posted: {}", posted);
        }

        if !plurk.favorers.is_empty() {
            println!("Favorers: {}", plurk.favorers.len());
        }

        if plurk.replurked {
            println!("Replurked: {} times", plurk.replurkers_count);
        }

        println!("{}", "-".repeat(70));
    }

    Ok(())
}
