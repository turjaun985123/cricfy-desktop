# CricDesk architecture

CricDesk is a [Tauri 2](https://tauri.app) desktop app: a Rust backend
owns data, import, and persistence; a vanilla TypeScript frontend
(no framework runtime) renders the UI in the OS webview and plays HLS
video. The UI is list/card/player shaped, so a framework would add
weight without buying anything.

## Repository structure

```
app/
  index.html            Vite entry page
  icon.svg              Original app icon; CI generates the icon set
  src/
    main.ts             Entire frontend: views, state, player, shortcuts
    styles.css          Dark sports theme, responsive sidebar
    vite-env.d.ts       Vite type declarations
  src-tauri/
    tauri.conf.json     Tauri 2 config (productName CricDesk,
                        identifier app.cricdesk.desktop, version 1.0.1)
    capabilities/       Minimal permissions (core:default only)
    Cargo.toml          Rust crate manifest
    build.rs            Tauri build hook
    src/
      main.rs           Binary entry point (calls lib::run)
      lib.rs            Tauri commands exposed to the frontend
      models.rs         Match / Channel / Favourites / Settings (serde)
      sample.rs         Sample dataset, provider traits, demo channels,
                        live-score simulation
      m3u.rs            M3U playlist parser (unit-tested)
      store.rs          JSON persistence in the app-data dir (unit-tested)
docs/                   This file, BUILDING.md, RE-REPORT.md
re/                     Reverse-engineering pipeline (CI only)
.github/workflows/      app.yml (check + 3-OS builds), re.yml (deep RE)
```

## Rust backend

| Module | Responsibility |
| --- | --- |
| `lib.rs` | Registers Tauri commands, wires providers and store together |
| `models.rs` | Serde data model shared with the frontend |
| `sample.rs` | `MatchProvider` / `ChannelProvider` traits, the labelled sample dataset, demo channels, simulated live clocks/scores |
| `m3u.rs` | Parses M3U/M3U8 playlists (`#EXTINF`, `group-title`, `tvg-name`, `tvg-logo`, `#EXTGRP`), resolves relative URLs, keeps http(s) only, dedupes |
| `store.rs` | Loads/saves favourites, settings, and user channels as JSON; sanitizes/clamps values on the way in |

Tauri commands the frontend can `invoke`:

| Command | Purpose |
| --- | --- |
| `get_matches` | Sample matches with simulated live clocks/scores |
| `get_channels` | Built-in labelled demo channels |
| `fetch_playlist` | Download + parse a user-supplied M3U URL (reqwest, rustls) |
| `fetch_xtream_playlist` | Xtream Codes login to the user's own provider, returns its playlist parsed like M3U |
| `load_favourites` / `save_favourites` | Favourites JSON |
| `load_settings` / `save_settings` | Settings JSON (clamped/sanitized in Rust) |
| `load_user_channels` / `save_user_channels` | Imported/added channels (http(s) only) |

Playlist import happens in Rust, so browser CORS never blocks an
import. Playback happens in the webview, so a stream host that blocks
cross-origin playback or requires special headers/DRM will not play —
by design.

### Plugging in a real scores API

`sample.rs` defines a `MatchProvider` trait. Implement it with an HTTP
client for a real scores API and swap `SampleMatchProvider` in
`lib.rs`; the `Match` model and the whole frontend stay unchanged.
`ChannelProvider` works the same way for built-in channels.

## Frontend

`app/src/main.ts` is a single vanilla TypeScript module:

- **Views:** Home, Live, Fixtures (All / Live / Today / Tomorrow /
  Upcoming / Recent filters with counts), Channels (category browser +
  import forms), Player, Favourites, Search, Settings.
- **State:** one in-memory state object; favourites, settings, and
  user channels are loaded from and saved through the Rust commands.
  In a plain browser (`npm run dev` without Tauri) it falls back to a
  small labelled sample dataset and `localStorage`, except playlist
  import, which needs the desktop backend.
- **Player:** hls.js with native-HLS fallback (macOS). Quality
  selector from the stream's renditions; the Settings quality cap
  (auto / 360p / 480p / 720p / 1080p) limits automatic rendition
  selection. Matches with several sources show Link 1..N chips; a
  fatal playback error fails over to the next link automatically
  (each link tried once until the user picks one manually), with
  manual retry and related channels from the same category.
  Toggling a favourite while watching does not restart the stream.
- **Shortcuts:** `/` or `Ctrl/Cmd+K` focuses search, `Esc` goes back,
  and in the player `Space`/`K`, `F`, `M`, arrow keys control
  playback, fullscreen, mute, seek, and volume.

## Data flow

```
Fixtures/Home ── get_matches ──▶ SampleMatchProvider (sample.rs)
Channels ────── get_channels ──▶ demo channels (sample.rs)
Import M3U ──── fetch_playlist ▶ reqwest download ─▶ m3u.rs parse
Import Xtream ─ fetch_xtream_playlist ▶ provider get.php ─▶ m3u.rs parse
Favourites / Settings / your channels ── load/save_* ──▶ store.rs (JSON)
Playback ────── hls.js in webview ──▶ stream URL (demo or user-added)
```

## Storage

Favourites, settings, and your channels are JSON files in the OS
app-data directory for `app.cricdesk.desktop`:

| OS | Location |
| --- | --- |
| Linux | `~/.local/share/app.cricdesk.desktop/` |
| macOS | `~/Library/Application Support/app.cricdesk.desktop/` |
| Windows | `%APPDATA%\app.cricdesk.desktop\` |

Xtream credentials are sent only to the server the user enters, for
that one import request, and the login itself is never stored.
Imported channel URLs are saved like any playlist, and some providers
embed credentials in those URLs — the import form says so.

## Alignment with the reverse-engineering report

The feature shape follows the feature matrix in
[RE-REPORT.md](RE-REPORT.md) (static RE of Cricfy TV v7.5, run on CI):

| RE finding (feature shape) | CricDesk |
| --- | --- |
| Event day filters | Fixtures: All / Live / Today / Tomorrow / Upcoming / Recent |
| Sports/category browsing | Channels category browser |
| Multi-source “Link N” playback | Link 1..N chips + automatic failover |
| User playlists (M3U, Xtream Codes) | Import your own M3U / Xtream login / single stream |
| Favourites, search | Favourites view; search across matches and channels |
| Quality setting | Quality selector + maximum-quality cap in Settings |
| Related content under player | Related channels from the same category |
| Bundled streams, accounts, endpoints, keys | **Not cloned** — demo + user-supplied sources only |
| Ads, remote config, tracking | **Not cloned** |
