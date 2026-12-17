//! CricDesk backend.
//!
//! Commands exposed to the frontend:
//! - `get_matches` / `get_channels`: sample fixtures and demo channels.
//! - `fetch_playlist`: download a user-supplied M3U playlist (in Rust, so
//!   the webview never hits CORS) and return the parsed channels.
//! - `fetch_xtream_playlist`: same, for a user-supplied Xtream Codes login
//!   to the user's own provider. The credentials are used for that one
//!   request only: never persisted and never logged.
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
    download_playlist(url.trim()).await
}

/// Log in to the user's own Xtream Codes provider and import its playlist.
///
/// The server, username and password come from the user and are used for
/// this single request only. Nothing is persisted or logged here; the
/// returned channels are stored by the frontend like any imported playlist
/// (note that some providers embed the credentials in the stream URLs
/// themselves, which the Channels screen warns about).
#[tauri::command]
async fn fetch_xtream_playlist(
    server: String,
    username: String,
    password: String,
) -> Result<Vec<Channel>, String> {
    let url = xtream_playlist_url(&server, &username, &password)?;
    download_playlist(&url).await
}

/// Percent-encode one URL query component (RFC 3986 unreserved set passes
/// through, everything else becomes `%XX`). Hand-rolled so no extra crate
/// is needed for two query values.
fn percent_encode(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                encoded.push(char::from(byte));
            }
            _ => encoded.push_str(&format!("%{byte:02X}")),
        }
    }
    encoded
}

/// Build the standard Xtream Codes M3U endpoint for a user-supplied login:
/// `{server}/get.php?username=..&password=..&type=m3u_plus&output=m3u8`.
fn xtream_playlist_url(server: &str, username: &str, password: &str) -> Result<String, String> {
    // Tolerate users pasting the full get.php endpoint they were given
    // instead of just the server base URL.
    let server = server.trim().trim_end_matches('/');
    let server = server.strip_suffix("/get.php").unwrap_or(server);
    let username = username.trim();
    if username.is_empty() || password.is_empty() {
        return Err("enter both a username and a password".to_string());
    }
    let parsed = reqwest::Url::parse(server)
        .map_err(|_| "enter a valid server URL, for example http://example.com:8080".to_string())?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err("the server URL must start with http:// or https://".to_string());
    }
    if parsed.host_str().is_none() {
        return Err("the server URL has no host".to_string());
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("the server URL should not contain ? or #".to_string());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(
            "put the username and password in their own fields, not in the server URL".to_string(),
        );
    }
    Ok(format!(
        "{server}/get.php?username={}&password={}&type=m3u_plus&output=m3u8",
        percent_encode(username),
        percent_encode(password)
    ))
}

/// Format a download error without its request URL (see below).
fn playlist_error(context: &str, error: reqwest::Error) -> String {
    if error.is_timeout() {
        return format!("{context}: the server took too long to respond");
    }
    if error.is_connect() {
        return format!(
            "{context}: could not connect — check the address and your internet connection"
        );
    }
    format!("{context}: {}", error.without_url())
}

/// Friendly message for a non-success HTTP status. Never includes the
/// request URL, which may carry a token or the Xtream password.
fn status_error(status: reqwest::StatusCode) -> String {
    let code = status.as_u16();
    if code == 401 || code == 403 {
        return "the server refused the request (HTTP 401/403) — for Xtream, check \
                your username and password; for a playlist URL, it may need a token \
                or may block apps"
            .to_string();
    }
    if code == 404 {
        return "the server returned HTTP 404 — that playlist address was not found".to_string();
    }
    if code == 429 {
        return "the server is rate-limiting requests (HTTP 429) — wait a minute and retry"
            .to_string();
    }
    if code >= 500 {
        return format!("the playlist server had an error (HTTP {code}) — try again later");
    }
    format!("the playlist server returned HTTP {code}")
}

/// Shared download + parse path for playlist URLs and Xtream logins.
///
/// Error strings strip the request URL (`without_url`): playlist URLs can
/// carry tokens, and the Xtream URL carries the user's password, so neither
/// may end up in an error shown in the UI or written to a log.
async fn download_playlist(url: &str) -> Result<Vec<Channel>, String> {
    let parsed = reqwest::Url::parse(url)
        .map_err(|error| format!("that does not look like a valid URL: {error}"))?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err("only http:// and https:// playlist URLs are supported".to_string());
    }

    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .user_agent("CricDesk/1.0.0")
        .build()
        .map_err(|error| format!("could not create HTTP client: {error}"))?;

    let mut response = tokio::time::timeout(Duration::from_secs(35), client.get(parsed).send())
        .await
        .map_err(|_| "the playlist request timed out — check your connection".to_string())?
        .map_err(|error| playlist_error("could not download the playlist", error))?;

    if !response.status().is_success() {
        return Err(status_error(response.status()));
    }

    // Stream the body with a hard size cap instead of buffering an
    // unbounded download into memory first.
    const MAX_PLAYLIST_BYTES: usize = 5_000_000;
    let mut bytes: Vec<u8> = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| playlist_error("could not read the playlist", error))?
    {
        if bytes.len() + chunk.len() > MAX_PLAYLIST_BYTES {
            return Err("that playlist is too large (over 5 MB)".to_string());
        }
        bytes.extend_from_slice(&chunk);
    }
    let body = String::from_utf8_lossy(&bytes);

    let channels = m3u::parse_m3u(&body, url);
    if channels.is_empty() {
        // A very common failure: the URL serves an HTML login/error page
        // with HTTP 200 instead of a playlist.
        let head = body.trim_start().to_lowercase();
        if head.starts_with("<!doctype html") || head.starts_with("<html") {
            return Err(
                "that address returned a web page, not a playlist — check the URL, \
                 or sign in on the provider's site first"
                    .to_string(),
            );
        }
        return Err(
            "no playable http(s) channels were found in that playlist — it may be \
             empty, in an unsupported format, or use non-http stream schemes"
                .to_string(),
        );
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
    let favourites: Favourites = match data_file(&app, "favourites.json") {
        Ok(path) => store::load_json(&path),
        Err(_) => Favourites::default(),
    };
    favourites.sanitized()
}

#[tauri::command]
fn save_favourites(app: tauri::AppHandle, favourites: Favourites) -> Result<(), String> {
    let path = data_file(&app, "favourites.json")?;
    store::save_json(&path, &favourites.sanitized())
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
    let channels: Vec<Channel> = match data_file(&app, "user-channels.json") {
        Ok(path) => store::load_json(&path),
        Err(_) => Vec::new(),
    };
    sanitize_user_channels(channels)
}

#[tauri::command]
fn save_user_channels(app: tauri::AppHandle, channels: Vec<Channel>) -> Result<(), String> {
    let channels = sanitize_user_channels(channels);
    let path = data_file(&app, "user-channels.json")?;
    store::save_json(&path, &channels)
}

/// Normalise user channels coming from disk or the frontend: only
/// http(s) streams are ever kept, duplicates by stream URL are dropped,
/// blank names/categories get defaults, and the list is capped.
fn sanitize_user_channels(channels: Vec<Channel>) -> Vec<Channel> {
    use models::ChannelSource;
    use std::collections::HashSet;

    let mut seen_urls: HashSet<String> = HashSet::new();
    channels
        .into_iter()
        .filter_map(|mut channel| {
            channel.stream_url = channel.stream_url.trim().to_string();
            if !channel.stream_url.starts_with("http://")
                && !channel.stream_url.starts_with("https://")
            {
                return None;
            }
            if !seen_urls.insert(channel.stream_url.clone()) {
                return None;
            }
            if channel.name.trim().is_empty() {
                channel.name = "Untitled channel".to_string();
            }
            if channel.category.trim().is_empty() {
                channel.category = "My Streams".to_string();
            }
            let logo_ok = match &channel.logo_url {
                None => true,
                Some(logo) => logo.starts_with("http://") || logo.starts_with("https://"),
            };
            if !logo_ok {
                channel.logo_url = None;
            }
            // Anything persisted here is by definition a user channel,
            // whatever source label the frontend attached.
            channel.source = ChannelSource::User;
            Some(channel)
        })
        .take(10_000)
        .collect()
}

pub fn run() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            get_matches,
            get_channels,
            fetch_playlist,
            fetch_xtream_playlist,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_encode_keeps_unreserved_and_escapes_the_rest() {
        assert_eq!(percent_encode("user.name-1_~"), "user.name-1_~");
        assert_eq!(percent_encode("p@ss w&rd=+"), "p%40ss%20w%26rd%3D%2B");
        // Non-ASCII is encoded byte by byte as UTF-8.
        assert_eq!(percent_encode("é"), "%C3%A9");
    }

    #[test]
    fn xtream_url_builds_get_php_endpoint() {
        let url = xtream_playlist_url("http://example.com:8080", "alice", "secret")
            .expect("valid login builds a URL");
        assert_eq!(
            url,
            "http://example.com:8080/get.php?username=alice&password=secret\
             &type=m3u_plus&output=m3u8"
        );
    }

    #[test]
    fn xtream_url_trims_trailing_slashes_and_encodes_credentials() {
        let url = xtream_playlist_url("https://example.com/panel///", "a b", "p&ss")
            .expect("valid login builds a URL");
        assert_eq!(
            url,
            "https://example.com/panel/get.php?username=a%20b&password=p%26ss\
             &type=m3u_plus&output=m3u8"
        );
    }

    #[test]
    fn xtream_url_requests_m3u8_output_and_encodes_specials() {
        // Every character that could break out of its query value (or
        // into a fragment) must be percent-encoded, so the password can
        // never leak into a URL fragment or a second parameter.
        let url = xtream_playlist_url("http://example.com:8080", "a+b", "p/#=?&")
            .expect("valid login builds a URL");
        assert!(url.contains("username=a%2Bb"));
        assert!(url.contains("password=p%2F%23%3D%3F%26"));
        assert!(url.ends_with("&type=m3u_plus&output=m3u8"));
        assert!(!url.contains('#'));
    }

    #[test]
    fn xtream_url_tolerates_pasted_get_php_endpoint() {
        let url = xtream_playlist_url("http://example.com:8080/get.php", "alice", "secret")
            .expect("pasted endpoint builds a URL");
        assert_eq!(
            url,
            "http://example.com:8080/get.php?username=alice&password=secret\
             &type=m3u_plus&output=m3u8"
        );
        let url = xtream_playlist_url(" http://example.com:8080/ ", " alice ", "secret")
            .expect("whitespace is trimmed");
        assert!(url.starts_with("http://example.com:8080/get.php?username=alice&"));
    }

    #[test]
    fn status_errors_are_friendly_and_url_free() {
        for (code, needle) in [
            (401, "username and password"),
            (403, "refused"),
            (404, "not found"),
            (429, "rate-limiting"),
            (500, "try again later"),
            (418, "HTTP 418"),
        ] {
            let status = reqwest::StatusCode::from_u16(code).expect("valid status");
            let message = status_error(status);
            assert!(message.contains(needle), "{code}: {message}");
            assert!(!message.contains("http://"));
            assert!(!message.contains("https://"));
        }
    }

    #[test]
    fn sanitize_user_channels_filters_dedupes_and_defaults() {
        use models::ChannelSource;

        let channel = |id: &str, name: &str, url: &str| Channel {
            id: id.to_string(),
            name: name.to_string(),
            category: String::new(),
            stream_url: url.to_string(),
            source: ChannelSource::Demo,
            description: String::new(),
            logo_url: Some("javascript:alert(1)".to_string()),
        };
        let cleaned = sanitize_user_channels(vec![
            channel("a", "One", "https://example.com/a.m3u8"),
            channel("b", "Dupe", "https://example.com/a.m3u8"),
            channel("c", "RTMP", "rtmp://example.com/live"),
            channel("d", "  ", " http://example.com/b.m3u8 "),
        ]);
        assert_eq!(cleaned.len(), 2);
        assert_eq!(cleaned[0].name, "One");
        assert_eq!(cleaned[0].category, "My Streams");
        assert_eq!(cleaned[0].source, ChannelSource::User);
        assert!(cleaned[0].logo_url.is_none());
        assert_eq!(cleaned[1].name, "Untitled channel");
        assert_eq!(cleaned[1].stream_url, "http://example.com/b.m3u8");
    }

    #[test]
    fn xtream_url_rejects_bad_server_and_empty_credentials() {
        assert!(xtream_playlist_url("ftp://example.com", "alice", "secret").is_err());
        assert!(xtream_playlist_url("example.com:8080", "alice", "secret").is_err());
        assert!(xtream_playlist_url("", "alice", "secret").is_err());
        assert!(xtream_playlist_url("http://example.com", "", "secret").is_err());
        assert!(xtream_playlist_url("http://example.com", "alice", "").is_err());
        assert!(xtream_playlist_url("http://example.com/?x=1", "alice", "secret").is_err());
        assert!(xtream_playlist_url("http://a:b@example.com", "alice", "secret").is_err());
    }
}
