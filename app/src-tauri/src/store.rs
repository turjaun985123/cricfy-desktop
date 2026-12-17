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
    if contents.trim().is_empty() {
        return T::default();
    }
    match serde_json::from_str(&contents) {
        Ok(value) => value,
        Err(_) => {
            // Keep the unreadable file for manual recovery instead of
            // silently overwriting it on the next save.
            let backup = path.with_extension("json.corrupt");
            let _ = fs::rename(path, &backup);
            T::default()
        }
    }
}

pub fn save_json<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|error| format!("could not create data directory: {error}"))?;
    }
    let contents = serde_json::to_string_pretty(value)
        .map_err(|error| format!("could not serialize data: {error}"))?;
    // Write to a sibling temp file, then rename over the target so a crash
    // mid-write cannot leave a half-written JSON file behind. The pid in
    // the temp name keeps concurrent saves from clobbering each other.
    let temp_path = path.with_extension(format!("json.tmp-{}", std::process::id()));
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
        // The unreadable file is preserved as a .corrupt backup.
        assert!(path.with_extension("json.corrupt").exists());
        assert!(!path.exists());
    }

    #[test]
    fn round_trips_settings_and_user_channels() {
        use crate::models::{Channel, ChannelSource};

        let settings_path = temp_file("settings-roundtrip.json");
        let settings = Settings {
            autoplay: false,
            max_height: 720,
            ..Settings::default()
        };
        save_json(&settings_path, &settings).expect("save settings");
        let loaded: Settings = load_json(&settings_path);
        assert!(!loaded.autoplay);
        assert_eq!(loaded.max_height, 720);

        let channels_path = temp_file("channels-roundtrip.json");
        let channels = vec![Channel {
            id: "user-1".to_string(),
            name: "Mine".to_string(),
            category: "My Streams".to_string(),
            stream_url: "https://example.com/a.m3u8".to_string(),
            source: ChannelSource::User,
            description: "Stream added by you.".to_string(),
            logo_url: Some("https://example.com/logo.png".to_string()),
        }];
        save_json(&channels_path, &channels).expect("save channels");
        let loaded: Vec<Channel> = load_json(&channels_path);
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].name, "Mine");
        assert_eq!(
            loaded[0].logo_url.as_deref(),
            Some("https://example.com/logo.png")
        );
    }

    #[test]
    fn save_creates_parent_dirs_and_overwrites() {
        let path = temp_file("nested/deeper/data.json");
        let first = Favourites {
            channel_ids: vec!["a".to_string()],
            match_ids: Vec::new(),
        };
        save_json(&path, &first).expect("save into new dirs");
        let second = Favourites {
            channel_ids: vec!["b".to_string()],
            match_ids: Vec::new(),
        };
        save_json(&path, &second).expect("overwrite save");
        let loaded: Favourites = load_json(&path);
        assert_eq!(loaded.channel_ids, ["b"]);
        // No temp file is left behind after a successful save.
        let leftovers: Vec<_> = fs::read_dir(path.parent().expect("parent dir"))
            .expect("list dir")
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.file_name().to_string_lossy().contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty());
    }

    #[test]
    fn empty_file_yields_default_without_backup() {
        let path = temp_file("empty.json");
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create temp dir");
        }
        fs::write(&path, "  \n").expect("write empty file");
        let settings: Settings = load_json(&path);
        assert_eq!(settings.refresh_seconds, 30);
        assert!(path.exists());
    }
}
