# CricDesk

A cross-platform desktop app for sports fixtures, scores, and HLS
streaming — for Windows, macOS, and Linux. Built with Rust + Tauri 2
and a vanilla TypeScript frontend: small, fast, and native-feeling on
every platform.

CricDesk plays streams **you** supply: import your own M3U playlist,
sign in to your own Xtream Codes provider, or add a single HLS stream
URL. It also includes clearly labelled demo streams and a sample
fixtures dataset so every screen works out of the box.

## Download

Get the latest build from
[GitHub Releases](https://github.com/turjaun985123/cricfy-desktop/releases):

| Platform | File |
| --- | --- |
| Windows | `CricDesk_*_x64-setup.exe` (installer) or `CricDesk_*_x64_en-US.msi` |
| macOS | `CricDesk_*_aarch64.dmg` |
| Linux | `CricDesk_*_amd64.AppImage` or `CricDesk_*_amd64.deb` |

Each release includes `SHA256SUMS.txt` so you can verify your download.

> **Unsigned builds:** releases are not code-signed yet, so Windows
> SmartScreen and macOS Gatekeeper will warn on first launch. On
> Windows choose “More info → Run anyway”; on macOS right-click the
> app and choose “Open”.

## Features

- **Home / Live** — featured live match, live now, coming up, channels.
- **Fixtures** — filter by All / Live / Today / Finished / Tomorrow /
  Upcoming, with counts and auto-refreshing scores.
- **Channels** — browse grouped by category (sport-like categories
  first); import an M3U playlist, an Xtream Codes login, or a single
  stream; quick-open a pasted stream URL with saving optional; remove
  your channels anytime.
- **Player** — HLS playback (hls.js, native HLS on macOS) with
  multi-source **Link 1..N** switching, automatic failover to the next
  link on a fatal error, a quality selector, a maximum-quality cap,
  playback speed (0.5×–2×), fit/stretch/zoom resize modes, audio and
  subtitle track selection when the stream offers them, an
  always-on-top mini-player toggle, fullscreen, and error recovery
  with retry. Speed, resize mode, and track-language preferences are
  remembered.
- **Favourites** — star matches and channels; saved between launches.
- **Search** — teams, leagues, sports, venues, channels, categories.
- **Settings** — autoplay, start muted, quality cap, compact cards,
  default category, refresh interval, clear local data.
- **Keyboard shortcuts** — `/` or `Ctrl/Cmd+K` search, `Space`/`K`
  play-pause, `F` fullscreen, `M` mute, `←`/`→` seek ±10s,
  `↑`/`↓` volume, `<`/`>` speed, `R` resize mode, `T` mini-player,
  `Ctrl/Cmd+O` quick-open a stream URL, `Esc` back.

## Quick start

1. Install CricDesk from the table above and open it. Demo streams and
   sample fixtures (labelled “Demo” / “Sample”) work immediately.
2. To watch your own content, open **Channels** and either:
   - paste your **M3U playlist** URL and choose *Import playlist*, or
   - enter your own provider's **Xtream Codes** server, username, and
     password, or
   - **add or quick-open a single stream** (`.m3u8` URL), optionally
     saving it as a channel with your own name/category.
3. Pick a channel or match and press play. If a match has several
   sources, switch with the **Link 1..N** chips.

Your favourites, settings, and channels are stored only on your device
(see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#storage)).

## What CricDesk does not include

CricDesk is a clean-room, original app. It ships **no third-party
channel streams, no API keys or tokens, and no DRM or paywall
circumvention**. Playback is limited to clearly labelled public demo
streams and content you add yourself — only add content you have the
rights to use. Scores and fixtures are a labelled sample dataset
behind a provider interface a real API can plug into.

The feature shape was informed by a static reverse-engineering study
of the Cricfy TV Android app (v7.5), run entirely on CI. The findings,
feature matrix, and what was deliberately *not* cloned (ads, bundled
accounts/endpoints, tracking) are in
[docs/RE-REPORT.md](docs/RE-REPORT.md). No stream URLs, keys, or
secrets from that app are reproduced anywhere in this project.

## Building from source

See [docs/BUILDING.md](docs/BUILDING.md). In short: Node 20+, a stable
Rust toolchain, the Tauri 2 system dependencies for your OS, then
`cd app && npm install && npm run tauri dev`.

## Project layout

| Path | What |
| --- | --- |
| `app/` | The CricDesk desktop app (Rust + Tauri 2 + TypeScript) |
| `docs/ARCHITECTURE.md` | How the app is structured |
| `docs/BUILDING.md` | Prerequisites, dev/build, CI, releases |
| `docs/RE-REPORT.md` | Reverse-engineering report and feature matrix |
| `re/` | RE pipeline scripts (run on CI only) |
| `CHANGELOG.md` | Release history |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). One rule up front: never add
stream sources, playlist URLs, or credentials to this repo.

## License

[MIT](LICENSE) © 2026 CricDesk contributors.
