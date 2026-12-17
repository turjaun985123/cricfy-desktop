//! Tiny JSON file store for favourites, settings and user channels.
//!
//! Files live in the OS app-data directory (resolved in `lib.rs` via
//! Tauri's path API). A missing or corrupt file yields the default value
//! instead of an error, so a damaged file can never brick the app.

use std::fs;
use std::path::Path;

use serde::de::DeserializeOwned;
use serde::Serialize;

pub fn load_json<T: DeserializeOwned + Default>(path: &Path) -> T {
    let Ok(contents) = fs::read_to_string(path) else {
        return T::default();
    };
    serde_json::from_str(&contents).unwrap_or_default()
}

pub fn save_json<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|error| format!("could not create data directory: {error}"))?;
    }
    let contents = serde_json::to_string_pretty(value)
        .map_err(|error| format!("could not serialize data: {error}"))?;
    // Write to a sibling temp file, then rename over the target so a crash
    // mid-write cannot leave a half-written JSON file behind.
    let temp_path = path.with_extension("json.tmp");
    fs::write(&temp_path, contents)
        .map_err(|error| format!("could not write data file: {error}"))?;
    fs::rename(&temp_path, path).map_err(|error| format!("could not save data file: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Favourites, Settings};
    use std::path::PathBuf;

    fn temp_file(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("cricdesk-test-{}", std::process::id()));
        dir.join(name)
    }

    #[test]
    fn round_trips_favourites() {
        let path = temp_file("favourites.json");
        let favourites = Favourites {
            channel_ids: vec!["demo-1".to_string()],
            match_ids: vec!["sample-1".to_string()],
        };
        save_json(&path, &favourites).expect("save works");
        let loaded: Favourites = load_json(&path);
        assert_eq!(loaded.channel_ids, favourites.channel_ids);
        assert_eq!(loaded.match_ids, favourites.match_ids);
    }

    #[test]
    fn missing_file_yields_default() {
        let path = temp_file("does-not-exist.json");
        let settings: Settings = load_json(&path);
        assert_eq!(
            settings.refresh_seconds,
            Settings::default().refresh_seconds
        );
    }

    #[test]
    fn corrupt_file_yields_default() {
        let path = temp_file("corrupt.json");
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create temp dir");
        }
        fs::write(&path, "{not json").expect("write corrupt file");
        let favourites: Favourites = load_json(&path);
        assert!(favourites.channel_ids.is_empty());
        assert!(favourites.match_ids.is_empty());
    }
}
