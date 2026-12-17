//! Built-in sample data and the provider traits it sits behind.
//!
//! Scores/fixtures are a realistic but fictional sample dataset, labelled
//! as sample data in the UI. To plug in a real scores API later, implement
//! [`MatchProvider`] with an HTTP client and swap the provider used in
//! `lib.rs`; the frontend contract (the `Match` model) does not change.
//!
//! Demo channels are public test streams published by Apple, Mux, Akamai,
//! Unified Streaming and Bitmovin for player testing. No third-party
//! channel streams ship with the app.

use crate::models::{Channel, ChannelSource, Match, MatchStatus};

/// Source of matches. `session_elapsed_minutes` lets the sample provider
/// simulate live clocks/scores ticking while the app is open; a real API
/// provider would ignore it.
pub trait MatchProvider {
    fn matches(&self, session_elapsed_minutes: u64) -> Vec<Match>;
}

/// Source of built-in channels.
pub trait ChannelProvider {
    fn channels(&self) -> Vec<Channel>;
}

pub struct SampleMatchProvider;

impl MatchProvider for SampleMatchProvider {
    fn matches(&self, session_elapsed_minutes: u64) -> Vec<Match> {
        TEMPLATES
            .iter()
            .map(|template| build_match(template, session_elapsed_minutes))
            .collect()
    }
}

pub struct DemoChannelProvider;

impl ChannelProvider for DemoChannelProvider {
    fn channels(&self) -> Vec<Channel> {
        demo_channels()
    }
}

enum Sim {
    None,
    Cricket {
        home_runs: u32,
        home_wickets: u32,
        home_balls: u32,
    },
    Football {
        home_goals: u32,
        away_goals: u32,
        minute: u32,
    },
    Tennis {
        home_sets: u32,
        away_sets: u32,
        home_games: u32,
        away_games: u32,
        set_number: u32,
    },
}

struct Template {
    id: &'static str,
    sport: &'static str,
    league: &'static str,
    home_team: &'static str,
    away_team: &'static str,
    home_short: &'static str,
    away_short: &'static str,
    status: MatchStatus,
    day_offset: i32,
    start_label: &'static str,
    clock_label: &'static str,
    home_score: &'static str,
    away_score: &'static str,
    venue: &'static str,
    channel_ids: &'static [&'static str],
    sim: Sim,
}

const TEMPLATES: &[Template] = &[
    Template {
        id: "sample-cricket-ind-aus",
        sport: "Cricket",
        league: "International T20 (sample)",
        home_team: "India",
        away_team: "Australia",
        home_short: "IND",
        away_short: "AUS",
        status: MatchStatus::Live,
        day_offset: 0,
        start_label: "Today 19:00",
        clock_label: "",
        home_score: "",
        away_score: "Yet to bat",
        venue: "Sample Stadium, Mumbai",
        channel_ids: &["demo-apple-bipbop", "demo-mux-bunny"],
        sim: Sim::Cricket {
            home_runs: 164,
            home_wickets: 4,
            home_balls: 98,
        },
    },
    Template {
        id: "sample-football-eng-bra",
        sport: "Football",
        league: "International Friendly (sample)",
        home_team: "England",
        away_team: "Brazil",
        home_short: "ENG",
        away_short: "BRA",
        status: MatchStatus::Live,
        day_offset: 0,
        start_label: "Today 20:45",
        clock_label: "",
        home_score: "",
        away_score: "",
        venue: "Sample Arena, London",
        channel_ids: &["demo-akamai-live", "demo-mux-live"],
        sim: Sim::Football {
            home_goals: 2,
            away_goals: 1,
            minute: 63,
        },
    },
    Template {
        id: "sample-tennis-alc-sin",
        sport: "Tennis",
        league: "Grand Slam (sample)",
        home_team: "Carlos Alcaraz",
        away_team: "Jannik Sinner",
        home_short: "ALC",
        away_short: "SIN",
        status: MatchStatus::Live,
        day_offset: 0,
        start_label: "Today 18:30",
        clock_label: "",
        home_score: "",
        away_score: "",
        venue: "Centre Court (sample)",
        channel_ids: &["demo-unified-tears"],
        sim: Sim::Tennis {
            home_sets: 1,
            away_sets: 1,
            home_games: 4,
            away_games: 3,
            set_number: 3,
        },
    },
    Template {
        id: "sample-cricket-mum-che",
        sport: "Cricket",
        league: "T20 League (sample)",
        home_team: "Mumbai",
        away_team: "Chennai",
        home_short: "MUM",
        away_short: "CHE",
        status: MatchStatus::Upcoming,
        day_offset: 0,
        start_label: "Today 19:30",
        clock_label: "",
        home_score: "-",
        away_score: "-",
        venue: "Sample Stadium, Mumbai",
        channel_ids: &["demo-apple-bipbop"],
        sim: Sim::None,
    },
    Template {
        id: "sample-football-mad-bar",
        sport: "Football",
        league: "La Liga (sample)",
        home_team: "Real Madrid",
        away_team: "Barcelona",
        home_short: "RMA",
        away_short: "BAR",
        status: MatchStatus::Upcoming,
        day_offset: 0,
        start_label: "Today 22:00",
        clock_label: "",
        home_score: "-",
        away_score: "-",
        venue: "Sample Bernabeu, Madrid",
        channel_ids: &["demo-akamai-live"],
        sim: Sim::None,
    },
    Template {
        id: "sample-cricket-pak-nzl",
        sport: "Cricket",
        league: "ODI Series (sample)",
        home_team: "Pakistan",
        away_team: "New Zealand",
        home_short: "PAK",
        away_short: "NZL",
        status: MatchStatus::Upcoming,
        day_offset: 1,
        start_label: "Tomorrow 14:00",
        clock_label: "",
        home_score: "-",
        away_score: "-",
        venue: "Sample Stadium, Lahore",
        channel_ids: &["demo-mux-bunny"],
        sim: Sim::None,
    },
    Template {
        id: "sample-basketball-lal-bos",
        sport: "Basketball",
        league: "NBA (sample)",
        home_team: "Los Angeles Lakers",
        away_team: "Boston Celtics",
        home_short: "LAL",
        away_short: "BOS",
        status: MatchStatus::Upcoming,
        day_offset: 1,
        start_label: "Tomorrow 06:30",
        clock_label: "",
        home_score: "-",
        away_score: "-",
        venue: "Sample Arena, Los Angeles",
        channel_ids: &["demo-bitmovin-sintel"],
        sim: Sim::None,
    },
    Template {
        id: "sample-hockey-ind-ger",
        sport: "Hockey",
        league: "Pro League (sample)",
        home_team: "India",
        away_team: "Germany",
        home_short: "IND",
        away_short: "GER",
        status: MatchStatus::Upcoming,
        day_offset: 1,
        start_label: "Tomorrow 17:00",
        clock_label: "",
        home_score: "-",
        away_score: "-",
        venue: "Sample Turf, Bhubaneswar",
        channel_ids: &["demo-unified-tears"],
        sim: Sim::None,
    },
    Template {
        id: "sample-cricket-ban-srl",
        sport: "Cricket",
        league: "ODI Series (sample)",
        home_team: "Bangladesh",
        away_team: "Sri Lanka",
        home_short: "BAN",
        away_short: "SRL",
        status: MatchStatus::Finished,
        day_offset: -1,
        start_label: "Yesterday 14:00",
        clock_label: "Result",
        home_score: "287/8 (50 ov)",
        away_score: "254 (47.3 ov)",
        venue: "Sample Stadium, Dhaka",
        channel_ids: &[],
        sim: Sim::None,
    },
    Template {
        id: "sample-football-ars-mci",
        sport: "Football",
        league: "Premier League (sample)",
        home_team: "Arsenal",
        away_team: "Manchester City",
        home_short: "ARS",
        away_short: "MCI",
        status: MatchStatus::Finished,
        day_offset: -1,
        start_label: "Yesterday 21:00",
        clock_label: "Full time",
        home_score: "1",
        away_score: "1",
        venue: "Sample Stadium, London",
        channel_ids: &[],
        sim: Sim::None,
    },
];

fn build_match(template: &Template, session_elapsed_minutes: u64) -> Match {
    let elapsed = u32::try_from(session_elapsed_minutes.min(10_000)).unwrap_or(10_000);
    let (status, clock_label, home_score, away_score) = match &template.sim {
        Sim::None => (
            template.status,
            template.clock_label.to_string(),
            template.home_score.to_string(),
            template.away_score.to_string(),
        ),
        Sim::Cricket {
            home_runs,
            home_wickets,
            home_balls,
        } => {
            // One simulated ball (and roughly two runs) per real minute.
            let balls = (home_balls + elapsed).min(120);
            let steps = balls - home_balls;
            let runs = home_runs + steps * 2;
            let wickets = (home_wickets + steps / 15).min(10);
            if balls >= 120 || wickets >= 10 {
                (
                    MatchStatus::Finished,
                    "Innings complete".to_string(),
                    format!("{runs}/{wickets} (20 ov)"),
                    template.away_score.to_string(),
                )
            } else {
                (
                    MatchStatus::Live,
                    format!("{}.{} overs", balls / 6, balls % 6),
                    format!("{runs}/{wickets}"),
                    template.away_score.to_string(),
                )
            }
        }
        Sim::Football {
            home_goals,
            away_goals,
            minute,
        } => {
            let current_minute = minute + elapsed;
            let home = home_goals + u32::from(elapsed >= 18);
            let away = away_goals + u32::from(elapsed >= 41);
            if current_minute >= 90 {
                (
                    MatchStatus::Finished,
                    "Full time".to_string(),
                    home.to_string(),
                    away.to_string(),
                )
            } else {
                (
                    MatchStatus::Live,
                    format!("{current_minute}'"),
                    home.to_string(),
                    away.to_string(),
                )
            }
        }
        Sim::Tennis {
            home_sets,
            away_sets,
            home_games,
            away_games,
            set_number,
        } => {
            let home = (home_games + elapsed / 6).min(6);
            let away = (away_games + elapsed / 9).min(6);
            (
                MatchStatus::Live,
                format!("Set {set_number}"),
                format!("{home_sets} sets, {home} games"),
                format!("{away_sets} sets, {away} games"),
            )
        }
    };

    Match {
        id: template.id.to_string(),
        sport: template.sport.to_string(),
        league: template.league.to_string(),
        home_team: template.home_team.to_string(),
        away_team: template.away_team.to_string(),
        home_short: template.home_short.to_string(),
        away_short: template.away_short.to_string(),
        status,
        day_offset: template.day_offset,
        start_label: template.start_label.to_string(),
        clock_label,
        home_score,
        away_score,
        venue: template.venue.to_string(),
        channel_ids: template
            .channel_ids
            .iter()
            .map(|&id| id.to_string())
            .collect(),
        sample: true,
    }
}

fn demo_channel(
    id: &str,
    name: &str,
    category: &str,
    stream_url: &str,
    description: &str,
) -> Channel {
    Channel {
        id: id.to_string(),
        name: name.to_string(),
        category: category.to_string(),
        stream_url: stream_url.to_string(),
        source: ChannelSource::Demo,
        description: description.to_string(),
        logo_url: None,
    }
}

fn demo_channels() -> Vec<Channel> {
    vec![
        demo_channel(
            "demo-apple-bipbop",
            "Demo · Apple BipBop Advanced",
            "Test Streams",
            "https://devstreaming-cdn.apple.com/videos/streaming/examples/\
             img_bipbop_adv_example_fmp4/master.m3u8",
            "Public HLS test stream published by Apple for player testing.",
        ),
        demo_channel(
            "demo-apple-bipbop-169",
            "Demo · Apple BipBop 16:9",
            "Test Streams",
            "https://devstreaming-cdn.apple.com/videos/streaming/examples/\
             bipbop_16x9/bipbop_16x9_variant.m3u8",
            "Public HLS test stream published by Apple for player testing.",
        ),
        demo_channel(
            "demo-mux-bunny",
            "Demo · Mux Big Buck Bunny",
            "Demo VOD",
            "https://test-streams.mux.dev/x36xhzz/x36xhzz.m3u8",
            "Public HLS test stream published by Mux for player testing.",
        ),
        demo_channel(
            "demo-mux-live",
            "Demo · Mux Live Test",
            "Demo Live",
            "https://test-streams.mux.dev/pts_shift/master.m3u8",
            "Public live-style HLS test stream published by Mux.",
        ),
        demo_channel(
            "demo-akamai-live",
            "Demo · Akamai Live Test",
            "Demo Live",
            "https://cph-p2p-msl.akamaized.net/hls/live/2000341/test/master.m3u8",
            "Public live HLS test stream published by Akamai.",
        ),
        demo_channel(
            "demo-unified-tears",
            "Demo · Tears of Steel",
            "Demo VOD",
            "https://demo.unified-streaming.com/k8s/features/stable/video/\
             tears-of-steel/tears-of-steel.ism/.m3u8",
            "Public HLS demo stream published by Unified Streaming.",
        ),
        demo_channel(
            "demo-bitmovin-sintel",
            "Demo · Sintel",
            "Demo VOD",
            "https://bitmovin-a.akamaihd.net/content/sintel/hls/playlist.m3u8",
            "Public HLS demo stream published by Bitmovin.",
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn match_by_id(matches: &[Match], id: &str) -> Match {
        matches
            .iter()
            .find(|m| m.id == id)
            .expect("sample match exists")
            .clone()
    }

    #[test]
    fn sample_matches_are_labelled_and_mixed_status() {
        let matches = SampleMatchProvider.matches(0);
        assert!(matches.len() >= 8);
        assert!(matches.iter().all(|m| m.sample));
        assert!(matches.iter().any(|m| m.status == MatchStatus::Live));
        assert!(matches.iter().any(|m| m.status == MatchStatus::Upcoming));
        assert!(matches.iter().any(|m| m.status == MatchStatus::Finished));
    }

    #[test]
    fn sample_day_offsets_cover_today_tomorrow_and_recent() {
        let matches = SampleMatchProvider.matches(0);
        let count = |offset: i32| matches.iter().filter(|m| m.day_offset == offset).count();
        assert_eq!(count(0), 5);
        assert_eq!(count(1), 3);
        assert_eq!(count(-1), 2);
        // Recent (finished) matches are yesterday's; tomorrow's are upcoming.
        assert!(matches
            .iter()
            .filter(|m| m.day_offset == -1)
            .all(|m| m.status == MatchStatus::Finished));
        assert!(matches
            .iter()
            .filter(|m| m.day_offset == 1)
            .all(|m| m.status == MatchStatus::Upcoming));
    }

    #[test]
    fn football_clock_and_score_tick_with_session_time() {
        let start = match_by_id(&SampleMatchProvider.matches(0), "sample-football-eng-bra");
        assert_eq!(start.clock_label, "63'");
        assert_eq!(start.home_score, "2");

        let later = match_by_id(&SampleMatchProvider.matches(20), "sample-football-eng-bra");
        assert_eq!(later.clock_label, "83'");
        assert_eq!(later.home_score, "3");

        let done = match_by_id(&SampleMatchProvider.matches(60), "sample-football-eng-bra");
        assert_eq!(done.status, MatchStatus::Finished);
        assert_eq!(done.clock_label, "Full time");
    }

    #[test]
    fn cricket_overs_progress_and_innings_completes() {
        let start = match_by_id(&SampleMatchProvider.matches(0), "sample-cricket-ind-aus");
        assert_eq!(start.clock_label, "16.2 overs");
        assert_eq!(start.home_score, "164/4");

        let later = match_by_id(&SampleMatchProvider.matches(4), "sample-cricket-ind-aus");
        assert_eq!(later.clock_label, "17.0 overs");
        assert_eq!(later.home_score, "172/4");

        let done = match_by_id(&SampleMatchProvider.matches(30), "sample-cricket-ind-aus");
        assert_eq!(done.status, MatchStatus::Finished);
    }

    #[test]
    fn upcoming_matches_do_not_change() {
        let start = match_by_id(&SampleMatchProvider.matches(0), "sample-cricket-mum-che");
        let later = match_by_id(&SampleMatchProvider.matches(120), "sample-cricket-mum-che");
        assert_eq!(start.status, later.status);
        assert_eq!(start.home_score, later.home_score);
    }

    #[test]
    fn demo_channels_are_https_and_labelled_demo() {
        let channels = DemoChannelProvider.channels();
        assert!(channels.len() >= 5);
        for channel in &channels {
            assert_eq!(channel.source, ChannelSource::Demo);
            assert!(channel.stream_url.starts_with("https://"));
            assert!(channel.name.contains("Demo"));
        }
    }

    #[test]
    fn sample_ids_and_stream_urls_are_unique() {
        let mut match_ids: Vec<String> = SampleMatchProvider
            .matches(0)
            .into_iter()
            .map(|m| m.id)
            .collect();
        match_ids.sort();
        match_ids.dedup();
        assert_eq!(match_ids.len(), SampleMatchProvider.matches(0).len());

        let channels = DemoChannelProvider.channels();
        let mut urls: Vec<&str> = channels.iter().map(|c| c.stream_url.as_str()).collect();
        urls.sort_unstable();
        urls.dedup();
        assert_eq!(urls.len(), channels.len());
    }

    #[test]
    fn sample_matches_have_displayable_fields() {
        for m in SampleMatchProvider.matches(0) {
            assert!(
                !m.home_team.is_empty() && !m.away_team.is_empty(),
                "{}",
                m.id
            );
            assert!(
                !m.home_short.is_empty() && !m.away_short.is_empty(),
                "{}",
                m.id
            );
            assert!(!m.start_label.is_empty(), "{}", m.id);
            assert!(!m.venue.is_empty(), "{}", m.id);
            assert!((-1..=1).contains(&m.day_offset), "{}", m.id);
            if m.status == MatchStatus::Live {
                assert!(!m.clock_label.is_empty(), "{}", m.id);
                assert!(!m.channel_ids.is_empty(), "{}", m.id);
            }
        }
    }

    #[test]
    fn demo_channels_cover_live_and_vod_categories() {
        let channels = DemoChannelProvider.channels();
        assert!(channels.iter().any(|c| c.category == "Demo Live"));
        assert!(channels.iter().any(|c| c.category == "Demo VOD"));
        for channel in &channels {
            assert!(channel.stream_url.ends_with(".m3u8"), "{}", channel.id);
            assert!(!channel.description.is_empty(), "{}", channel.id);
        }
    }

    #[test]
    fn match_channel_ids_reference_demo_channels() {
        let channel_ids: Vec<String> = DemoChannelProvider
            .channels()
            .into_iter()
            .map(|channel| channel.id)
            .collect();
        for m in SampleMatchProvider.matches(0) {
            for id in &m.channel_ids {
                assert!(channel_ids.contains(id), "unknown channel id {id}");
            }
        }
    }
}
