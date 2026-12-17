# Changelog

All notable changes to CricDesk are documented here. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.2] - 2026-12-17

### Changed

- Fixtures event filters aligned with the original app's
  runtime-verified order (CI emulator): All / Live / Today /
  Finished / Tomorrow, with counts. The former Recent filter is
  renamed to Finished (it already matched finished matches), and
  Upcoming is kept as an extra filter after Tomorrow.

## [1.0.1] - 2026-12-17

### Added

- Playback speed control (0.5×–2×) in the player bar, with
  `<` / `>` shortcuts; the choice is remembered.
- Resize modes — fit / stretch / zoom (`R` key or player-bar button);
  the choice is remembered.
- Audio and subtitle track selection when the stream offers them
  (hls.js track lists; controls stay hidden otherwise). The preferred
  language — including subtitles off — is remembered and re-applied
  to later streams that offer it.
- Mini-player toggle (`T` key or player-bar button): keeps the app
  window always on top of other windows.
- Quick-open a stream URL: the single-stream form can now play a
  pasted HLS URL immediately, with saving as a channel optional
  (unsaved streams can still be saved from the player).
  `Ctrl/Cmd+O` jumps to the form. Channel name is now optional and
  defaults to the stream host.
- Channels "All" view groups channels under their category, with
  sport-like categories (cricket, football, sports, …) first.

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
