# Changelog

All notable changes to CricDesk are documented here. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.0] - 2026-12-17

First public release: a cross-platform desktop app (Windows, macOS,
Linux) built with Rust + Tauri 2 and vanilla TypeScript.

### Added

- Home and Live views: featured live match, live now, coming up,
  channels.
- Fixtures with All / Live / Today / Tomorrow / Upcoming / Recent
  filters (with counts) over a clearly labelled sample dataset, with
  simulated live clocks/scores and a configurable auto-refresh.
- Channels browser by category, with clearly labelled public demo
  HLS streams.
- Import your own content: M3U playlist URL (parsed in Rust),
  Xtream Codes login to your own provider, or a single HLS stream;
  remove your channels anytime.
- HLS player (hls.js, native HLS on macOS) with multi-source
  Link 1..N switching, automatic failover to the next link on a fatal
  error, quality selector, maximum-quality cap, fullscreen, error
  recovery with retry, and related channels.
- Favourites for matches and channels, persisted between launches.
- Search across teams, leagues, sports, venues, channels, and
  categories.
- Settings: autoplay, start muted, quality cap, compact cards,
  default channel category, refresh interval, clear local data.
- Keyboard shortcuts: `/` or `Ctrl/Cmd+K` search, `Space`/`K`
  play-pause, `F` fullscreen, `M` mute, arrows for seek/volume,
  `Esc` back.
- Local JSON storage for favourites, settings, and user channels in
  the OS app-data directory; Xtream logins are never stored.
- CI on GitHub Actions: check job (tsc, vite build, rustfmt, clippy,
  cargo test) plus Windows/macOS/Linux builds; unsigned installers
  (Windows setup `.exe`/`.msi`, macOS `.dmg`, Linux
  `.AppImage`/`.deb`) published with `SHA256SUMS.txt`.
- Reverse-engineering report (`docs/RE-REPORT.md`) from a static,
  CI-only study of Cricfy TV v7.5, with the feature matrix this app
  follows and the parts deliberately not cloned.
