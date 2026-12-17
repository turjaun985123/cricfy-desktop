# CricDesk

A cross-platform desktop sports app for Windows, macOS and Linux, built with
**Rust + Tauri 2** and a vanilla **TypeScript + Vite** frontend. It is an
original, clean-room app in the feature shape of mobile sports-streaming apps:
home with live/upcoming matches, fixtures and scores, a channel/category
browser, an HLS player, favourites, search and settings.

## What it plays (and what it does not)

CricDesk ships **no third-party channel streams, no API keys and no DRM
circumvention**. Playback is limited to:

1. **Built-in demo streams** — public HLS test streams published by Apple
   (BipBop), Mux, Akamai, Unified Streaming and Bitmovin for player testing.
   Every one is labelled “Demo” in the UI.
2. **Streams you add yourself** — an M3U playlist URL, a direct `.m3u8`
   URL, or an Xtream Codes login to your own provider, stored only on your
   device. Only add content you have the rights to use. Xtream credentials
   are sent only to the server you enter, for that one import request; the
   login itself is never stored (imported channel URLs are saved like any
   playlist, and some providers embed credentials in those URLs).

Scores and fixtures are a **built-in sample dataset**, labelled “Sample” in
the UI. Live clocks/scores are simulated locally (they tick while the app is
open) so every screen works end to end without a backend.

## Features

- **Home** — featured live match hero, stats, live now, coming up, channels.
- **Live** — live sample matches plus demo live test streams and your channels.
- **Fixtures (Events)** — filter by All / Live / Today / Tomorrow /
  Upcoming / Recent, with counts on each chip; scores auto-refresh
  (interval configurable in Settings).
- **Channels** — category browser over demo + your channels; import an M3U
  playlist (downloaded and parsed in Rust, so browser CORS does not apply),
  sign in to your own Xtream Codes provider, or add a single HLS stream;
  remove your channels any time.
- **Player** — hls.js with native-HLS fallback (macOS), quality selector from
  the stream's renditions, autoplay/mute preferences, fullscreen, error
  recovery with retry, related channels from the same category. Matches with
  several sources show **Link 1..N** chips to switch source, and a fatal
  playback error automatically fails over to the next link (each link tried
  once until you pick one manually). Switching favourites while watching
  does not restart the stream.
- **Favourites** — star matches and channels; persisted between launches.
- **Search** — teams, leagues, sports, venues, channel names and categories
  (press `/` to jump to the search box).
- **Settings** — autoplay, start-muted, maximum quality cap (auto / 360p /
  480p / 720p / 1080p, applied to automatic rendition selection), compact
  cards, default channel category, refresh interval, and clearing your
  local data.

This feature shape follows the reverse-engineering feature matrix in
[`../docs/RE-REPORT.md`](../docs/RE-REPORT.md): event day filters,
sports/categories browsing, favourites, user-supplied playlists (M3U and
Xtream Codes), search, multi-source "Link N" playback with auto-failover, a
quality-cap setting and related content under the player are cloned or
adapted in legal, user-supplied form; ads, bundled accounts/endpoints,
remote config and tracking are deliberately not cloned.

Favourites, settings and your channels are stored as JSON in the OS app-data
directory for `app.cricdesk.desktop`:

| OS      | Location                                                        |
| ------- | --------------------------------------------------------------- |
| Linux   | `~/.local/share/app.cricdesk.desktop/`                          |
| macOS   | `~/Library/Application Support/app.cricdesk.desktop/`           |
| Windows | `%APPDATA%\app.cricdesk.desktop\`                               |

## Adding your own playlist

1. Open **Channels**.
2. Paste your playlist URL under **Import your M3U playlist** and choose
   **Import playlist**. Entries with `group-title`, `tvg-name` and `tvg-logo`
   are understood; categories come from `group-title`/`#EXTGRP`. Only
   http(s) entries are kept (that is what the HLS player can play), duplicates
   are skipped, and relative stream URLs are resolved against the playlist URL.
3. Or use **Add a single stream** for one `.m3u8` URL with your own name and
   category.
4. Or use **Xtream Codes login**: enter your own provider's server URL
   (for example `http://example.com:8080`), username and password. CricDesk
   requests the standard `get.php?type=m3u_plus` playlist from that server
   and imports it like an M3U playlist. The credentials go only to the
   server you entered and the login is not stored; re-enter it to refresh
   the import. Note that some providers embed the username/password in the
   imported stream URLs themselves, which are saved with your channels.

Note: importing happens in Rust, but *playback* happens in the webview, so a
stream host that blocks cross-origin playback (CORS/hotlink protection) or
requires special headers/DRM will not play. That is by design.

## Architecture

```
app/
  index.html              Vite entry
  icon.svg                Original app icon; CI generates the icon set from it
  src/
    main.ts               Vanilla TS UI: views, state, hls.js player
    styles.css            Dark premium sports theme, responsive sidebar
  src-tauri/
    tauri.conf.json       Tauri 2 config (productName CricDesk,
                          identifier app.cricdesk.desktop)
    capabilities/         Minimal permissions (core:default only)
    src/
      lib.rs              Tauri commands (see below)
      models.rs           Match / Channel / Favourites / Settings (serde)
      sample.rs           Sample dataset + MatchProvider/ChannelProvider
                          traits + demo channels + live-score simulation
      m3u.rs              M3U playlist parser (unit-tested)
      store.rs            JSON persistence in the app-data dir (unit-tested)
```

Tauri commands exposed to the frontend (`invoke` from `@tauri-apps/api/core`):

| Command              | Purpose                                                       |
| -------------------- | ------------------------------------------------------------- |
| `get_matches`        | Sample matches with simulated live clocks/scores              |
| `get_channels`       | Built-in demo channels                                        |
| `fetch_playlist`     | Download + parse a user M3U URL (reqwest, rustls)             |
| `fetch_xtream_playlist` | Xtream Codes login to the user's own provider → playlist   |
| `load/save_favourites`   | Favourites JSON in the app-data dir                       |
| `load/save_settings`     | Settings JSON (values clamped/sanitized in Rust)          |
| `load/save_user_channels`| Your imported/added channels (http(s) only)               |

### Plugging in a real scores API later

`sample.rs` defines a `MatchProvider` trait. Implement it with an HTTP client
for your scores API and swap `SampleMatchProvider` in `lib.rs`; the `Match`
model and the whole frontend stay unchanged. The same pattern applies to
`ChannelProvider` for built-in channels.

## Development

Prerequisites: Node 20+ (CI uses 24), a stable Rust toolchain, and the Tauri 2
system dependencies for your OS (on Ubuntu: `libwebkit2gtk-4.1-dev`,
`libayatana-appindicator3-dev`, `librsvg2-dev`, `patchelf`, plus build tools —
see the workflow for the exact list).

```sh
cd app
npm install
npm run tauri -- icon icon.svg   # generate src-tauri/icons/ (not committed)
npm run tauri dev                # desktop app with hot-reloading frontend
```

`npm run dev` alone also works in a plain browser: the UI falls back to a
small labelled sample dataset and `localStorage` persistence, except playlist
import, which needs the desktop backend.

## Building via CI

GitHub Actions is the build judge. `.github/workflows/app.yml` runs on pushes
touching `app/**` (and via manual dispatch):

1. **check** (Ubuntu): install Tauri deps → `npm install` → generate icons →
   `tsc --noEmit` → `vite build` → `cargo fmt --check` →
   `cargo clippy --all-targets -- -D warnings` → `cargo test`
   (M3U parser, match simulation, store, settings tests).
2. **build** matrix: Ubuntu 22.04 (`.deb`, `.AppImage`), Windows (NSIS, MSI)
   and macOS (`.app`, `.dmg`) via `tauri-action`, uploaded as workflow
   artifacts named `cricdesk-<platform>` (kept 14 days).

Bundles are **unsigned**: expect SmartScreen (Windows) and Gatekeeper (macOS)
warnings on first launch until code-signing certificates are configured.
The macOS build targets the runner's native architecture (Apple Silicon on
current `macos-latest` runners).

To build locally instead: `npm run tauri build` (after generating icons as
above). No `package-lock.json`/`Cargo.lock` is committed yet, so CI resolves
fresh dependency versions within the ranges in `package.json`/`Cargo.toml`;
commit the lockfiles after the first successful run for reproducible builds.
