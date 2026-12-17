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
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            autoplay: true,
            start_muted: true,
            compact_cards: false,
            refresh_seconds: 30,
            default_category: "All".to_string(),
        }
    }
}

impl Settings {
    /// Clamp values coming from disk or the frontend into sane ranges.
    pub fn sanitized(mut self) -> Self {
        self.refresh_seconds = self.refresh_seconds.clamp(10, 300);
        if self.default_category.trim().is_empty() {
            self.default_category = "All".to_string();
        }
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
        assert_eq!(json["sample"], true);
    }

    #[test]
    fn settings_defaults_are_sane() {
        let settings = Settings::default();
        assert!(settings.autoplay);
        assert_eq!(settings.refresh_seconds, 30);
        assert_eq!(settings.default_category, "All");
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
}
