//! CricDesk backend.
//!
//! Commands exposed to the frontend:
//! - `get_matches` / `get_channels`: sample fixtures and demo channels.
//! - `fetch_playlist`: download a user-supplied M3U playlist (in Rust, so
//!   the webview never hits CORS) and return the parsed channels.
//! - `load_*` / `save_*`: favourites, settings and user channels persisted
//!   as JSON in the OS app-data directory.
//!
//! The app ships no third-party streams: playback is limited to the
//! clearly-labelled demo test streams and URLs the user adds themselves.

mod m3u;
mod models;
mod sample;
mod store;

use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use models::{Channel, Favourites, Match, Settings};
use sample::{ChannelProvider, DemoChannelProvider, MatchProvider, SampleMatchProvider};
use tauri::Manager;

/// When the app process started; drives the sample live-score simulation.
static SESSION_START: OnceLock<Instant> = OnceLock::new();

fn session_elapsed_minutes() -> u64 {
    SESSION_START.get_or_init(Instant::now).elapsed().as_secs() / 60
}

#[tauri::command]
fn get_matches() -> Vec<Match> {
    SampleMatchProvider.matches(session_elapsed_minutes())
}

#[tauri::command]
fn get_channels() -> Vec<Channel> {
    DemoChannelProvider.channels()
}

/// Download and parse a user-supplied M3U playlist URL.
#[tauri::command]
async fn fetch_playlist(url: String) -> Result<Vec<Channel>, String> {
    let url = url.trim().to_string();
    let parsed = reqwest::Url::parse(&url)
        .map_err(|error| format!("that does not look like a valid URL: {error}"))?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err("only http:// and https:// playlist URLs are supported".to_string());
    }

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .user_agent("CricDesk/0.1.0")
        .build()
        .map_err(|error| format!("could not create HTTP client: {error}"))?;

    let response = tokio::time::timeout(Duration::from_secs(25), client.get(parsed).send())
        .await
        .map_err(|_| "the playlist request timed out".to_string())?
        .map_err(|error| format!("could not download the playlist: {error}"))?
        .error_for_status()
        .map_err(|error| format!("the playlist server returned an error: {error}"))?;

    let body = response
        .text()
        .await
        .map_err(|error| format!("could not read the playlist: {error}"))?;
    if body.len() > 5_000_000 {
        return Err("that playlist is too large (over 5 MB)".to_string());
    }

    let channels = m3u::parse_m3u(&body, &url);
    if channels.is_empty() {
        return Err("no playable http(s) channels were found in that playlist".to_string());
    }
    Ok(channels)
}

fn data_file(app: &tauri::AppHandle, name: &str) -> Result<PathBuf, String> {
    app.path()
        .app_data_dir()
        .map(|dir| dir.join(name))
        .map_err(|error| format!("could not resolve the app data directory: {error}"))
}

#[tauri::command]
fn load_favourites(app: tauri::AppHandle) -> Favourites {
    match data_file(&app, "favourites.json") {
        Ok(path) => store::load_json(&path),
        Err(_) => Favourites::default(),
    }
}

#[tauri::command]
fn save_favourites(app: tauri::AppHandle, favourites: Favourites) -> Result<(), String> {
    let path = data_file(&app, "favourites.json")?;
    store::save_json(&path, &favourites)
}

#[tauri::command]
fn load_settings(app: tauri::AppHandle) -> Settings {
    let settings: Settings = match data_file(&app, "settings.json") {
        Ok(path) => store::load_json(&path),
        Err(_) => Settings::default(),
    };
    settings.sanitized()
}

#[tauri::command]
fn save_settings(app: tauri::AppHandle, settings: Settings) -> Result<Settings, String> {
    let settings = settings.sanitized();
    let path = data_file(&app, "settings.json")?;
    store::save_json(&path, &settings)?;
    Ok(settings)
}

#[tauri::command]
fn load_user_channels(app: tauri::AppHandle) -> Vec<Channel> {
    match data_file(&app, "user-channels.json") {
        Ok(path) => store::load_json(&path),
        Err(_) => Vec::new(),
    }
}

#[tauri::command]
fn save_user_channels(app: tauri::AppHandle, channels: Vec<Channel>) -> Result<(), String> {
    // Only http(s) streams are ever persisted, whatever the frontend sends.
    let channels: Vec<Channel> = channels
        .into_iter()
        .filter(|channel| {
            channel.stream_url.starts_with("http://")
                || channel.stream_url.starts_with("https://")
        })
        .collect();
    let path = data_file(&app, "user-channels.json")?;
    store::save_json(&path, &channels)
}

pub fn run() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            get_matches,
            get_channels,
            fetch_playlist,
            load_favourites,
            save_favourites,
            load_settings,
            save_settings,
            load_user_channels,
            save_user_channels,
        ])
        .run(tauri::generate_context!())
        .expect("error while running CricDesk");
}
