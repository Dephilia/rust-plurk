//! Plurk API command-line client.
//!
//! This binary provides a command-line interface for interacting with the Plurk API.

use clap::{Parser, Subcommand};
use plurrrk::api::{Qualifier, ResponseApi, TimelineApi, TimelineOptions, UserApi};
use plurrrk::{PlurkClient, PlurkError};
use serde_json::Value;
use std::io::{self, Write};

#[derive(Parser)]
#[command(name = "plurrrk")]
#[command(about = "Plurk API command-line client", long_about = None)]
#[command(version)]
struct Cli {
    /// Consumer key (can also be set via PLURK_CONSUMER_KEY env var)
    #[arg(long, global = true, env = "PLURK_CONSUMER_KEY")]
    consumer_key: Option<String>,

    /// Consumer secret (can also be set via PLURK_CONSUMER_SECRET env var)
    #[arg(long, global = true, env = "PLURK_CONSUMER_SECRET")]
    consumer_secret: Option<String>,

    /// Token key (overrides cached token, can be set via PLURK_TOKEN_KEY env var)
    #[arg(long, global = true, env = "PLURK_TOKEN_KEY")]
    token_key: Option<String>,

    /// Token secret (overrides cached token, can be set via PLURK_TOKEN_SECRET env var)
    #[arg(long, global = true, env = "PLURK_TOKEN_SECRET")]
    token_secret: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Perform OAuth authentication flow
    Auth,

    /// Show current user information
    Me,

    /// Timeline operations
    Timeline {
        #[command(subcommand)]
        action: TimelineAction,
    },

    /// Generic API call
    Api {
        /// API endpoint path (e.g., /APP/Users/me)
        endpoint: String,

        /// Query parameters in key=value format
        #[arg(short, long)]
        param: Vec<String>,

        /// HTTP method (GET or POST)
        #[arg(short, long, default_value = "GET")]
        method: String,
    },

    /// Cache management
    Cache {
        #[command(subcommand)]
        action: CacheAction,
    },
}

#[derive(Subcommand, Clone)]
enum TimelineAction {
    /// Get recent plurks
    Get {
        /// Maximum number of plurks to retrieve
        #[arg(short, long, default_value = "20")]
        limit: u32,

        /// Offset for pagination
        #[arg(short, long)]
        offset: Option<String>,
    },

    /// Post a new plurk
    Post {
        /// Plurk content
        content: String,

        /// Qualifier (says, thinks, loves, etc.)
        #[arg(short, long, default_value = "says")]
        qualifier: String,
    },

    /// Get responses for a plurk
    Responses {
        /// Plurk ID
        plurk_id: i64,
    },

    /// Add a response to a plurk
    Respond {
        /// Plurk ID
        plurk_id: i64,

        /// Response content
        content: String,

        /// Qualifier
        #[arg(short, long, default_value = "says")]
        qualifier: String,
    },
}

#[derive(Subcommand, Clone)]
enum CacheAction {
    /// Clear cached tokens
    Clear,

    /// Show cache information
    Info,
}

#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        eprintln!("Error: {}", e);
        std::process::exit(1);
    }
}

async fn run() -> Result<(), PlurkError> {
    let cli = Cli::parse();

    match &cli.command {
        Commands::Auth => handle_auth(&cli).await,
        Commands::Me => handle_me(&cli).await,
        Commands::Timeline { action } => handle_timeline(&cli, action.clone()).await,
        Commands::Api {
            endpoint,
            param,
            method,
        } => handle_api(&cli, endpoint.clone(), param.clone(), method.clone()).await,
        Commands::Cache { action } => handle_cache(&cli, action.clone()).await,
    }
}

async fn handle_auth(cli: &Cli) -> Result<(), PlurkError> {
    let (consumer_key, consumer_secret) = get_consumer_credentials(cli)?;

    let mut client = PlurkClient::new(&consumer_key, &consumer_secret);

    println!("Starting OAuth authentication...");

    // Step 1: Request token
    client.request_auth().await?;
    println!("✓ Request token obtained");

    // Step 2: Get authorization URL
    let auth_url = client.get_auth_url()?;
    println!("\nPlease visit this URL to authorize the application:");
    println!("{}", auth_url);

    // Step 3: Get verifier from user
    print!("\nEnter the verification code: ");
    io::stdout().flush()?;

    let mut verifier = String::new();
    io::stdin().read_line(&mut verifier)?;
    let verifier = verifier.trim();

    // Step 4: Exchange for access token
    client.verify_auth(verifier).await?;
    println!("✓ Access token obtained");

    // Step 5: Save to cache
    client.save_to_cache()?;
    println!("✓ Token saved to cache");

    println!("\nAuthentication successful!");

    Ok(())
}

async fn handle_me(cli: &Cli) -> Result<(), PlurkError> {
    let client = get_authenticated_client(cli)?;

    println!("Fetching user information...");
    let user = client.get_me().await?;

    println!("\n{}", "=".repeat(50));
    println!("User Profile");
    println!("{}", "=".repeat(50));
    println!("ID:           {}", user.id);
    println!("Nick name:    {}", user.nick_name);
    if let Some(display_name) = &user.display_name {
        println!("Display name: {}", display_name);
    }
    if let Some(full_name) = &user.full_name {
        println!("Full name:    {}", full_name);
    }
    println!("Karma:        {:.2}", user.karma);
    println!("Premium:      {}", if user.premium { "Yes" } else { "No" });
    if let Some(location) = &user.location {
        println!("Location:     {}", location);
    }
    println!("{}", "=".repeat(50));

    Ok(())
}

async fn handle_timeline(cli: &Cli, action: TimelineAction) -> Result<(), PlurkError> {
    let client = get_authenticated_client(cli)?;

    match action {
        TimelineAction::Get { limit, offset } => {
            let mut options = TimelineOptions::new().limit(limit);
            if let Some(off) = offset {
                options = options.offset(off);
            }

            println!("Fetching timeline (limit: {})...", limit);
            let timeline = client.get_plurks(options).await?;

            println!("\n{}", "=".repeat(70));
            println!("Timeline ({} plurks)", timeline.plurks.len());
            println!("{}", "=".repeat(70));

            for plurk in &timeline.plurks {
                println!(
                    "\nID: {} | User: {} | Responses: {}",
                    plurk.plurk_id, plurk.owner_id, plurk.response_count
                );
                println!("{}: {}", plurk.qualifier, plurk.content);
                if let Some(posted) = &plurk.posted {
                    println!("Posted: {}", posted);
                }
                println!("{}", "-".repeat(70));
            }

            Ok(())
        }

        TimelineAction::Post { content, qualifier } => {
            let qual = parse_qualifier(&qualifier)?;

            println!("Posting plurk...");
            let plurk = client.add_plurk(&content, qual).await?;

            println!("\n✓ Plurk posted successfully!");
            println!("ID: {}", plurk.plurk_id);
            println!("{}: {}", plurk.qualifier, plurk.content);

            Ok(())
        }

        TimelineAction::Responses { plurk_id } => {
            println!("Fetching responses for plurk {}...", plurk_id);
            let responses_data = client.get_responses(plurk_id).await?;

            println!("\n{}", "=".repeat(70));
            println!(
                "Responses ({} total, {} seen)",
                responses_data.responses.len(),
                responses_data.responses_seen
            );
            println!("{}", "=".repeat(70));

            for response in &responses_data.responses {
                println!("\nID: {} | User: {}", response.id, response.user_id);
                println!("{}: {}", response.qualifier, response.content);
                if let Some(posted) = &response.posted {
                    println!("Posted: {}", posted);
                }
                println!("{}", "-".repeat(70));
            }

            Ok(())
        }

        TimelineAction::Respond {
            plurk_id,
            content,
            qualifier,
        } => {
            let qual = parse_qualifier(&qualifier)?;

            println!("Adding response to plurk {}...", plurk_id);
            let response = client.add_response(plurk_id, &content, qual).await?;

            println!("\n✓ Response added successfully!");
            println!("ID: {}", response.id);
            println!("{}: {}", response.qualifier, response.content);

            Ok(())
        }
    }
}

async fn handle_api(
    cli: &Cli,
    endpoint: String,
    params: Vec<String>,
    method: String,
) -> Result<(), PlurkError> {
    let client = get_authenticated_client(cli)?;

    // Parse parameters
    let parsed_params: Result<Vec<(String, String)>, _> = params
        .iter()
        .map(|p| {
            let parts: Vec<&str> = p.splitn(2, '=').collect();
            if parts.len() == 2 {
                Ok((parts[0].to_string(), parts[1].to_string()))
            } else {
                Err(PlurkError::InvalidConfig(format!(
                    "Invalid parameter format: {}. Use key=value",
                    p
                )))
            }
        })
        .collect();

    let parsed_params = parsed_params?;

    let http_method = match method.to_uppercase().as_str() {
        "GET" => plurrrk::types::HttpMethod::Get,
        "POST" => plurrrk::types::HttpMethod::Post,
        _ => {
            return Err(PlurkError::InvalidConfig(format!(
                "Invalid HTTP method: {}. Use GET or POST",
                method
            )))
        }
    };

    println!("Calling API: {} {}", method, endpoint);
    if !parsed_params.is_empty() {
        println!("Parameters:");
        for (k, v) in &parsed_params {
            println!("  {} = {}", k, v);
        }
    }

    let params_ref: Vec<(&str, &str)> = parsed_params
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();

    let response: Value = client
        .call_with_params(http_method, &endpoint, &params_ref)
        .await?;

    println!("\n{}", "=".repeat(70));
    println!("Response:");
    println!("{}", "=".repeat(70));
    println!("{}", serde_json::to_string_pretty(&response)?);

    Ok(())
}

async fn handle_cache(_cli: &Cli, action: CacheAction) -> Result<(), PlurkError> {
    match action {
        CacheAction::Clear => {
            use plurrrk::cache::TokenStore;

            let store = TokenStore::new()?;
            store.clear_all()?;

            println!("✓ Cache cleared successfully");
            Ok(())
        }

        CacheAction::Info => {
            use plurrrk::cache::TokenStore;

            let store = TokenStore::new()?;
            let cache_path = store.cache_path();

            println!("\n{}", "=".repeat(50));
            println!("Cache Information");
            println!("{}", "=".repeat(50));
            println!("Location: {}", cache_path.display());
            println!("Exists:   {}", cache_path.exists());
            println!("{}", "=".repeat(50));

            Ok(())
        }
    }
}

/// Gets consumer credentials from CLI args or returns an error.
fn get_consumer_credentials(cli: &Cli) -> Result<(String, String), PlurkError> {
    let consumer_key = cli.consumer_key.clone().ok_or_else(|| {
        PlurkError::InvalidConfig(
            "Consumer key is required. Use --consumer-key or set PLURK_CONSUMER_KEY".to_string(),
        )
    })?;

    let consumer_secret = cli.consumer_secret.clone().ok_or_else(|| {
        PlurkError::InvalidConfig(
            "Consumer secret is required. Use --consumer-secret or set PLURK_CONSUMER_SECRET"
                .to_string(),
        )
    })?;

    Ok((consumer_key, consumer_secret))
}

/// Gets an authenticated client from CLI args or cache.
fn get_authenticated_client(cli: &Cli) -> Result<PlurkClient, PlurkError> {
    let (consumer_key, consumer_secret) = get_consumer_credentials(cli)?;

    // Check if explicit token is provided
    if let (Some(token_key), Some(token_secret)) = (&cli.token_key, &cli.token_secret) {
        Ok(PlurkClient::with_token(
            consumer_key,
            consumer_secret,
            token_key,
            token_secret,
        ))
    } else {
        // Try to load from cache
        PlurkClient::from_cache(consumer_key, consumer_secret).map_err(|e| {
            PlurkError::Cache(format!(
                "No cached token found. Please run 'plurrrk auth' first. Error: {}",
                e
            ))
        })
    }
}

/// Parses a qualifier string into a Qualifier enum.
fn parse_qualifier(s: &str) -> Result<Qualifier, PlurkError> {
    match s.to_lowercase().as_str() {
        "says" => Ok(Qualifier::Says),
        "thinks" => Ok(Qualifier::Thinks),
        "loves" => Ok(Qualifier::Loves),
        "hates" => Ok(Qualifier::Hates),
        "wants" => Ok(Qualifier::Wants),
        "wishes" => Ok(Qualifier::Wishes),
        "asks" => Ok(Qualifier::Asks),
        "has" => Ok(Qualifier::Has),
        "will" => Ok(Qualifier::Will),
        "gives" => Ok(Qualifier::Gives),
        "feels" => Ok(Qualifier::Feels),
        "is" => Ok(Qualifier::Is),
        "was" => Ok(Qualifier::Was),
        "shares" => Ok(Qualifier::Shares),
        "draws" => Ok(Qualifier::Draws),
        "buys" => Ok(Qualifier::Buys),
        "sells" => Ok(Qualifier::Sells),
        "reads" => Ok(Qualifier::Reads),
        "watches" => Ok(Qualifier::Watches),
        "plays" => Ok(Qualifier::Plays),
        "listens" | "listens_to" => Ok(Qualifier::Listens),
        "eats" => Ok(Qualifier::Eats),
        "drinks" => Ok(Qualifier::Drinks),
        "wonders" => Ok(Qualifier::Wonders),
        "needs" => Ok(Qualifier::Needs),
        "works_on" => Ok(Qualifier::WorksOn),
        _ => Err(PlurkError::InvalidConfig(format!(
            "Invalid qualifier: {}",
            s
        ))),
    }
}
