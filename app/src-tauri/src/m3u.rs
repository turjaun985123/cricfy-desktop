//! Minimal M3U / M3U8 playlist parser.
//!
//! Understands the subset of extended M3U that channel playlists use:
//! `#EXTINF` lines with `tvg-name`, `tvg-logo` and `group-title`
//! attributes, `#EXTGRP` group lines, and one stream URL per entry.
//! Only http(s) streams are kept, because that is what the HLS player
//! can play; other schemes (rtmp, udp, ...) are skipped.

use std::collections::HashSet;

use crate::models::{Channel, ChannelSource};

#[derive(Default)]
struct Pending {
    name: Option<String>,
    category: Option<String>,
    logo_url: Option<String>,
}

/// Parse playlist text into channels. `source_url` is the URL the playlist
/// was fetched from and is used to resolve relative stream URLs.
pub fn parse_m3u(content: &str, source_url: &str) -> Vec<Channel> {
    let mut channels = Vec::new();
    let mut seen_urls: HashSet<String> = HashSet::new();
    let mut pending = Pending::default();
    let mut current_group: Option<String> = None;

    for raw_line in content.lines() {
        let line = raw_line.trim().trim_start_matches('\u{feff}');
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("#EXTINF:") {
            pending = parse_extinf(rest);
        } else if let Some(rest) = line.strip_prefix("#EXTGRP:") {
            let group = rest.trim();
            if !group.is_empty() {
                current_group = Some(group.to_string());
            }
        } else if line.starts_with('#') {
            // #EXTM3U header and any other directives are ignored.
            continue;
        } else {
            // Some playlists append player headers after a pipe
            // (`url|User-Agent=...`). This player cannot send custom
            // headers, so keep just the URL part.
            let entry = line.split('|').next().unwrap_or(line).trim();
            let Some(stream_url) = resolve_url(entry, source_url) else {
                pending = Pending::default();
                continue;
            };
            if seen_urls.insert(stream_url.clone()) {
                let name = pending
                    .name
                    .take()
                    .filter(|value| !value.trim().is_empty())
                    .unwrap_or_else(|| "Untitled channel".to_string());
                let category = pending
                    .category
                    .take()
                    .filter(|value| !value.trim().is_empty())
                    .or_else(|| current_group.clone())
                    .unwrap_or_else(|| "My Playlist".to_string());
                channels.push(Channel {
                    id: channel_id(&name, &stream_url),
                    name,
                    category,
                    stream_url,
                    source: ChannelSource::User,
                    description: "Imported from your playlist".to_string(),
                    logo_url: pending.logo_url.take(),
                });
                // Bound the work a hostile/huge playlist can cause; real
                // channel lists are far below this.
                if channels.len() >= 10_000 {
                    break;
                }
            }
            pending = Pending::default();
        }
    }

    channels
}

fn parse_extinf(rest: &str) -> Pending {
    let (attrs, name) = split_extinf(rest);
    let name = name.trim();
    let fallback_name = attr_value(attrs, "tvg-name");
    Pending {
        name: if name.is_empty() {
            fallback_name
        } else {
            Some(name.to_string())
        },
        category: attr_value(attrs, "group-title"),
        logo_url: attr_value(attrs, "tvg-logo")
            .filter(|url| url.starts_with("http://") || url.starts_with("https://")),
    }
}

/// Split `#EXTINF` payload at the first comma that is not inside quotes:
/// everything before it is attributes, everything after is the display name.
fn split_extinf(rest: &str) -> (&str, &str) {
    let mut in_quotes = false;
    for (index, ch) in rest.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => return (&rest[..index], &rest[index + 1..]),
            _ => {}
        }
    }
    (rest, "")
}

fn attr_value(attrs: &str, key: &str) -> Option<String> {
    // Double-quoted values are the norm; single-quoted ones appear in
    // some hand-written playlists, so accept both.
    for quote in ['"', '\''] {
        let pattern = format!("{key}={quote}");
        let mut search_from = 0;
        while let Some(found) = attrs[search_from..].find(&pattern) {
            let start = search_from + found;
            // Require a boundary before the key so a longer attribute
            // name ending in the key (e.g. `xtvg-name=`) cannot match.
            let boundary = start == 0
                || attrs[..start].ends_with(|ch: char| ch.is_whitespace() || ch == ',');
            if boundary {
                let tail = &attrs[start + pattern.len()..];
                if let Some(end) = tail.find(quote) {
                    let value = tail[..end].trim();
                    if !value.is_empty() {
                        return Some(value.to_string());
                    }
                }
            }
            search_from = start + pattern.len();
        }
    }
    None
}

/// Resolve a playlist entry against the playlist URL. Returns `None` for
/// schemes the player cannot use.
fn resolve_url(entry: &str, source_url: &str) -> Option<String> {
    if entry.starts_with("http://") || entry.starts_with("https://") {
        return Some(entry.to_string());
    }
    if entry.contains("://") {
        return None;
    }
    let (scheme, rest) = source_url.split_once("://")?;
    if let Some(path) = entry.strip_prefix("//") {
        return Some(format!("{scheme}://{path}"));
    }
    if entry.starts_with('/') {
        let host = rest.split('/').next()?;
        return Some(format!("{scheme}://{host}{entry}"));
    }
    // Relative to the playlist's directory (query string stripped first).
    let clean = rest.split(['?', '#']).next().unwrap_or(rest);
    let directory = match clean.rfind('/') {
        Some(index) => &clean[..=index],
        None => return Some(format!("{scheme}://{clean}/{entry}")),
    };
    Some(format!("{scheme}://{directory}{entry}"))
}

/// Stable id for a user channel, derived from its name and URL (FNV-1a).
fn channel_id(name: &str, stream_url: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in name.bytes().chain(stream_url.bytes()) {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("user-{hash:016x}")
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLAYLIST: &str = "\
#EXTM3U
#EXTINF:-1 tvg-id=\"demo1\" tvg-name=\"Demo One\" tvg-logo=\"https://example.com/logo.png\" group-title=\"Sports\",Demo One HD
https://example.com/streams/one.m3u8
#EXTINF:-1 group-title=\"News\",News Channel
https://example.com/streams/news.m3u8
#EXTGRP:Movies
#EXTINF:-1,Movie Channel
https://example.com/streams/movie.m3u8
";

    #[test]
    fn parses_names_categories_and_logos() {
        let channels = parse_m3u(PLAYLIST, "https://example.com/list.m3u");
        assert_eq!(channels.len(), 3);

        assert_eq!(channels[0].name, "Demo One HD");
        assert_eq!(channels[0].category, "Sports");
        assert_eq!(
            channels[0].logo_url.as_deref(),
            Some("https://example.com/logo.png")
        );
        assert_eq!(channels[0].source, ChannelSource::User);
        assert!(channels[0].id.starts_with("user-"));

        assert_eq!(channels[1].category, "News");
        // #EXTGRP applies when the entry has no group-title.
        assert_eq!(channels[2].category, "Movies");
    }

    #[test]
    fn falls_back_to_tvg_name_and_default_category() {
        let text = "#EXTM3U\n#EXTINF:-1 tvg-name=\"Only Name\",\nhttps://example.com/a.m3u8\n";
        let channels = parse_m3u(text, "https://example.com/list.m3u");
        assert_eq!(channels.len(), 1);
        assert_eq!(channels[0].name, "Only Name");
        assert_eq!(channels[0].category, "My Playlist");
    }

    #[test]
    fn keeps_commas_inside_quoted_attributes() {
        let text = "#EXTINF:-1 group-title=\"Sports, Live\",Channel, With Comma\n\
                    https://example.com/a.m3u8\n";
        let channels = parse_m3u(text, "https://example.com/list.m3u");
        assert_eq!(channels.len(), 1);
        assert_eq!(channels[0].category, "Sports, Live");
        assert_eq!(channels[0].name, "Channel, With Comma");
    }

    #[test]
    fn deduplicates_by_stream_url() {
        let text = "#EXTINF:-1,One\nhttps://example.com/a.m3u8\n\
                    #EXTINF:-1,One Again\nhttps://example.com/a.m3u8\n";
        let channels = parse_m3u(text, "https://example.com/list.m3u");
        assert_eq!(channels.len(), 1);
        assert_eq!(channels[0].name, "One");
    }

    #[test]
    fn skips_unsupported_schemes_and_junk() {
        let text = "#EXTM3U\n#EXTINF:-1,RTMP\nrtmp://example.com/live\n\
                    #EXTINF:-1,Good\nhttps://example.com/good.m3u8\n";
        let channels = parse_m3u(text, "https://example.com/list.m3u");
        assert_eq!(channels.len(), 1);
        assert_eq!(channels[0].name, "Good");
    }

    #[test]
    fn resolves_relative_stream_urls() {
        let text = "#EXTINF:-1,Relative\nstreams/rel.m3u8\n\
                    #EXTINF:-1,Rooted\n/rooted.m3u8\n";
        let channels = parse_m3u(text, "https://example.com/playlists/list.m3u?token=abc");
        assert_eq!(channels.len(), 2);
        assert_eq!(
            channels[0].stream_url,
            "https://example.com/playlists/streams/rel.m3u8"
        );
        assert_eq!(channels[1].stream_url, "https://example.com/rooted.m3u8");
    }

    #[test]
    fn empty_playlist_yields_no_channels() {
        assert!(parse_m3u("", "https://example.com/list.m3u").is_empty());
        assert!(parse_m3u("#EXTM3U\n", "https://example.com/list.m3u").is_empty());
    }

    #[test]
    fn handles_crlf_bom_and_blank_lines() {
        let text = "\u{feff}#EXTM3U\r\n\r\n#EXTINF:-1 group-title=\"Sports\",CRLF One\r\n\
                    https://example.com/one.m3u8\r\n\r\n\
                    #EXTINF:-1,CRLF Two\r\nhttps://example.com/two.m3u8\r\n";
        let channels = parse_m3u(text, "https://example.com/list.m3u");
        assert_eq!(channels.len(), 2);
        assert_eq!(channels[0].name, "CRLF One");
        assert_eq!(channels[0].category, "Sports");
        assert_eq!(channels[0].stream_url, "https://example.com/one.m3u8");
        assert_eq!(channels[1].name, "CRLF Two");
    }

    #[test]
    fn malformed_entries_are_skipped_not_fatal() {
        let text = "#EXTM3U\n\
                    #EXTINF:-1 tvg-logo=\"not-a-url\" group-title=\"\",Broken Logo\n\
                    https://example.com/broken.m3u8\n\
                    #EXTINF\n\
                    https://example.com/no-colon.m3u8\n\
                    #EXTINF:-1,No URL Follows\n\
                    #EXTINF:-1,Good\n\
                    https://example.com/good.m3u8\n\
                    udp://239.0.0.1:1234\n";
        let channels = parse_m3u(text, "https://example.com/list.m3u");
        // Broken-logo entry keeps the channel but drops the bad logo;
        // the entry after the colon-less #EXTINF still gets its URL.
        assert_eq!(channels.len(), 3);
        assert_eq!(channels[0].name, "Broken Logo");
        assert!(channels[0].logo_url.is_none());
        assert_eq!(channels[0].category, "My Playlist");
        assert_eq!(channels[2].name, "Good");
    }

    #[test]
    fn accepts_single_quoted_attributes() {
        let text = "#EXTINF:-1 group-title='Sports' tvg-logo='https://example.com/l.png',One\n\
                    https://example.com/a.m3u8\n";
        let channels = parse_m3u(text, "https://example.com/list.m3u");
        assert_eq!(channels.len(), 1);
        assert_eq!(channels[0].category, "Sports");
        assert_eq!(
            channels[0].logo_url.as_deref(),
            Some("https://example.com/l.png")
        );
    }

    #[test]
    fn attribute_keys_must_match_on_a_boundary() {
        // `xgroup-title` must not satisfy a lookup for `group-title`.
        let text = "#EXTINF:-1 xgroup-title=\"Wrong\",One\nhttps://example.com/a.m3u8\n";
        let channels = parse_m3u(text, "https://example.com/list.m3u");
        assert_eq!(channels.len(), 1);
        assert_eq!(channels[0].category, "My Playlist");
    }

    #[test]
    fn strips_pipe_header_suffix_from_stream_urls() {
        let text = "#EXTINF:-1,One\n\
                    https://example.com/a.m3u8|User-Agent=SomePlayer/1.0\n";
        let channels = parse_m3u(text, "https://example.com/list.m3u");
        assert_eq!(channels.len(), 1);
        assert_eq!(channels[0].stream_url, "https://example.com/a.m3u8");
    }

    #[test]
    fn unnamed_entries_and_protocol_relative_urls() {
        let text = "https://example.com/bare.m3u8\n\
                    #EXTINF:-1,Protocol Relative\n//cdn.example.com/live.m3u8\n";
        let channels = parse_m3u(text, "https://example.com/list.m3u");
        assert_eq!(channels.len(), 2);
        assert_eq!(channels[0].name, "Untitled channel");
        assert_eq!(channels[1].stream_url, "https://cdn.example.com/live.m3u8");
    }

    #[test]
    fn channel_ids_are_stable_and_distinct() {
        let text = "#EXTINF:-1,One\nhttps://example.com/a.m3u8\n\
                    #EXTINF:-1,Two\nhttps://example.com/b.m3u8\n";
        let first = parse_m3u(text, "https://example.com/list.m3u");
        let second = parse_m3u(text, "https://example.com/other.m3u");
        assert_eq!(first[0].id, second[0].id);
        assert_ne!(first[0].id, first[1].id);
    }
}
