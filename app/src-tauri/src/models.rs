//! Data model shared between the Rust backend and the TypeScript frontend.
//!
//! Everything serializes as camelCase JSON so the frontend types in
//! `src/main.ts` mirror these structs field for field.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MatchStatus {
    Live,
    Upcoming,
    Finished,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Match {
    pub id: String,
    pub sport: String,
    pub league: String,
    pub home_team: String,
    pub away_team: String,
    pub home_short: String,
    pub away_short: String,
    pub status: MatchStatus,
    /// Day relative to today: 0 = today, 1 = tomorrow, -1 = yesterday.
    /// Drives the Today / Finished / Tomorrow event filters.
    pub day_offset: i32,
    /// Human label such as "Today 19:30" or "Tomorrow 15:00".
    pub start_label: String,
    /// Live clock label such as "63'" or "18.2 overs"; empty when not live.
    pub clock_label: String,
    pub home_score: String,
    pub away_score: String,
    pub venue: String,
    /// Demo channel ids that can be opened from this match card.
    pub channel_ids: Vec<String>,
    /// True for the built-in dataset, so the UI can label it as sample data.
    pub sample: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChannelSource {
    /// Built-in, clearly legal public test/demo stream.
    Demo,
    /// Added by the user (playlist import or a direct stream URL).
    User,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Channel {
    pub id: String,
    pub name: String,
    pub category: String,
    pub stream_url: String,
    pub source: ChannelSource,
    pub description: String,
    pub logo_url: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Favourites {
    pub channel_ids: Vec<String>,
    pub match_ids: Vec<String>,
}

impl Favourites {
    /// Drop blank/duplicate ids (keeping first-seen order) and cap the
    /// lists, so a hand-edited or corrupted favourites file cannot grow
    /// without bound or confuse the UI with repeated entries.
    pub fn sanitized(mut self) -> Self {
        self.channel_ids = dedupe_ids(self.channel_ids);
        self.match_ids = dedupe_ids(self.match_ids);
        self
    }
}

fn dedupe_ids(ids: Vec<String>) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    ids.into_iter()
        .map(|id| id.trim().to_string())
        .filter(|id| !id.is_empty() && seen.insert(id.clone()))
        .take(1_000)
        .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    pub autoplay: bool,
    pub start_muted: bool,
    pub compact_cards: bool,
    /// How often the frontend re-fetches matches, in seconds.
    pub refresh_seconds: u32,
    /// Channel category selected when the app opens ("All" for everything).
    pub default_category: String,
    /// Cap on automatic playback quality, as a rendition height in pixels.
    /// 0 = no cap (auto); otherwise one of 360 / 480 / 720 / 1080.
    pub max_height: u32,
    /// Playback speed; one of 0.5 / 0.75 / 1 / 1.25 / 1.5 / 2.
    pub playback_rate: f64,
    /// How video fills the player box: "fit" | "stretch" | "zoom".
    pub resize_mode: String,
    /// Preferred audio-track language/name; empty = stream default.
    pub preferred_audio_lang: String,
    /// Preferred subtitle language/name; empty = stream default,
    /// "off" = subtitles hidden.
    pub preferred_subtitle_lang: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            autoplay: true,
            start_muted: true,
            compact_cards: false,
            refresh_seconds: 30,
            default_category: "All".to_string(),
            max_height: 0,
            playback_rate: 1.0,
            resize_mode: "fit".to_string(),
            preferred_audio_lang: String::new(),
            preferred_subtitle_lang: String::new(),
        }
    }
}

impl Settings {
    /// Clamp values coming from disk or the frontend into sane ranges.
    pub fn sanitized(mut self) -> Self {
        self.refresh_seconds = self.refresh_seconds.clamp(10, 300);
        self.default_category = self.default_category.trim().chars().take(64).collect();
        if self.default_category.is_empty() {
            self.default_category = "All".to_string();
        }
        if !matches!(self.max_height, 0 | 360 | 480 | 720 | 1080) {
            self.max_height = 0;
        }
        if ![0.5, 0.75, 1.0, 1.25, 1.5, 2.0]
            .iter()
            .any(|allowed| (self.playback_rate - allowed).abs() < f64::EPSILON)
        {
            self.playback_rate = 1.0;
        }
        self.resize_mode = match self.resize_mode.trim() {
            "stretch" => "stretch".to_string(),
            "zoom" => "zoom".to_string(),
            _ => "fit".to_string(),
        };
        self.preferred_audio_lang = self.preferred_audio_lang.trim().chars().take(32).collect();
        self.preferred_subtitle_lang = self
            .preferred_subtitle_lang
            .trim()
            .chars()
            .take(32)
            .collect();
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn match_serializes_as_camel_case() {
        let m = Match {
            id: "m1".to_string(),
            sport: "Cricket".to_string(),
            league: "Sample League".to_string(),
            home_team: "India".to_string(),
            away_team: "Australia".to_string(),
            home_short: "IND".to_string(),
            away_short: "AUS".to_string(),
            status: MatchStatus::Live,
            day_offset: 0,
            start_label: "Today 19:30".to_string(),
            clock_label: "18.2 overs".to_string(),
            home_score: "186/4".to_string(),
            away_score: "Yet to bat".to_string(),
            venue: "Sample Arena".to_string(),
            channel_ids: vec!["demo-1".to_string()],
            sample: true,
        };
        let json = serde_json::to_value(&m).expect("match serializes");
        assert_eq!(json["homeTeam"], "India");
        assert_eq!(json["clockLabel"], "18.2 overs");
        assert_eq!(json["status"], "live");
        assert_eq!(json["dayOffset"], 0);
        assert_eq!(json["sample"], true);
    }

    #[test]
    fn settings_defaults_are_sane() {
        let settings = Settings::default();
        assert!(settings.autoplay);
        assert_eq!(settings.refresh_seconds, 30);
        assert_eq!(settings.default_category, "All");
        assert_eq!(settings.max_height, 0);
    }

    #[test]
    fn settings_without_max_height_still_load() {
        // Settings JSON written before maxHeight existed must keep loading.
        let json = r#"{"autoplay":false,"startMuted":true,"compactCards":true,
            "refreshSeconds":60,"defaultCategory":"Sports"}"#;
        let settings: Settings = serde_json::from_str(json).expect("old settings load");
        assert!(!settings.autoplay);
        assert_eq!(settings.refresh_seconds, 60);
        assert_eq!(settings.max_height, 0);
    }

    #[test]
    fn settings_sanitized_restricts_max_height() {
        for allowed in [0, 360, 480, 720, 1080] {
            let settings = Settings {
                max_height: allowed,
                ..Settings::default()
            }
            .sanitized();
            assert_eq!(settings.max_height, allowed);
        }
        let settings = Settings {
            max_height: 999,
            ..Settings::default()
        }
        .sanitized();
        assert_eq!(settings.max_height, 0);
    }

    #[test]
    fn settings_sanitized_clamps_refresh_and_category() {
        let settings = Settings {
            refresh_seconds: 1,
            default_category: "  ".to_string(),
            ..Settings::default()
        }
        .sanitized();
        assert_eq!(settings.refresh_seconds, 10);
        assert_eq!(settings.default_category, "All");

        let settings = Settings {
            refresh_seconds: 99_999,
            ..Settings::default()
        }
        .sanitized();
        assert_eq!(settings.refresh_seconds, 300);
    }

    #[test]
    fn settings_sanitized_trims_and_caps_category() {
        let settings = Settings {
            default_category: format!("  {}  ", "x".repeat(200)),
            ..Settings::default()
        }
        .sanitized();
        assert_eq!(settings.default_category.chars().count(), 64);
    }

    #[test]
    fn settings_defaults_include_player_preferences() {
        let settings = Settings::default();
        assert_eq!(settings.playback_rate, 1.0);
        assert_eq!(settings.resize_mode, "fit");
        assert!(settings.preferred_audio_lang.is_empty());
        assert!(settings.preferred_subtitle_lang.is_empty());
    }

    #[test]
    fn settings_without_player_preferences_still_load() {
        // Settings JSON written before 1.0.1 must keep loading, with the
        // new player preferences at their defaults.
        let json = r#"{"autoplay":true,"maxHeight":720}"#;
        let settings: Settings = serde_json::from_str(json).expect("old settings load");
        assert_eq!(settings.max_height, 720);
        assert_eq!(settings.playback_rate, 1.0);
        assert_eq!(settings.resize_mode, "fit");
    }

    #[test]
    fn settings_sanitized_restricts_player_preferences() {
        for allowed in [0.5, 0.75, 1.0, 1.25, 1.5, 2.0] {
            let settings = Settings {
                playback_rate: allowed,
                ..Settings::default()
            }
            .sanitized();
            assert_eq!(settings.playback_rate, allowed);
        }
        let settings = Settings {
            playback_rate: 3.0,
            resize_mode: "bogus".to_string(),
            preferred_audio_lang: format!("  {}  ", "x".repeat(100)),
            preferred_subtitle_lang: " off ".to_string(),
            ..Settings::default()
        }
        .sanitized();
        assert_eq!(settings.playback_rate, 1.0);
        assert_eq!(settings.resize_mode, "fit");
        assert_eq!(settings.preferred_audio_lang.chars().count(), 32);
        assert_eq!(settings.preferred_subtitle_lang, "off");

        for mode in ["fit", "stretch", "zoom"] {
            let settings = Settings {
                resize_mode: mode.to_string(),
                ..Settings::default()
            }
            .sanitized();
            assert_eq!(settings.resize_mode, mode);
        }
    }

    #[test]
    fn settings_serialize_player_preferences_as_camel_case() {
        let json = serde_json::to_value(Settings::default()).expect("settings serialize");
        assert_eq!(json["playbackRate"], 1.0);
        assert_eq!(json["resizeMode"], "fit");
        assert_eq!(json["preferredAudioLang"], "");
        assert_eq!(json["preferredSubtitleLang"], "");
    }

    #[test]
    fn settings_ignore_unknown_fields() {
        // Forward compatibility: fields written by a newer version must
        // not stop an older build from loading the file.
        let json = r#"{"autoplay":true,"futureField":{"nested":1}}"#;
        let settings: Settings = serde_json::from_str(json).expect("unknown fields ignored");
        assert!(settings.autoplay);
        assert_eq!(settings.refresh_seconds, 30);
    }

    #[test]
    fn favourites_sanitized_dedupes_and_drops_blanks() {
        let favourites = Favourites {
            channel_ids: vec![
                "demo-1".to_string(),
                " demo-1 ".to_string(),
                "".to_string(),
                "demo-2".to_string(),
            ],
            match_ids: vec!["m1".to_string(), "m1".to_string()],
        }
        .sanitized();
        assert_eq!(favourites.channel_ids, ["demo-1", "demo-2"]);
        assert_eq!(favourites.match_ids, ["m1"]);
    }

    #[test]
    fn channel_serializes_as_camel_case_with_lowercase_source() {
        let channel = Channel {
            id: "user-1".to_string(),
            name: "Mine".to_string(),
            category: "My Streams".to_string(),
            stream_url: "https://example.com/a.m3u8".to_string(),
            source: ChannelSource::User,
            description: "Stream added by you.".to_string(),
            logo_url: None,
        };
        let json = serde_json::to_value(&channel).expect("channel serializes");
        assert_eq!(json["streamUrl"], "https://example.com/a.m3u8");
        assert_eq!(json["source"], "user");
        assert!(json["logoUrl"].is_null());

        let round_tripped: Channel =
            serde_json::from_value(json).expect("channel deserializes back");
        assert_eq!(round_tripped.id, "user-1");
        assert_eq!(round_tripped.source, ChannelSource::User);
    }
}
