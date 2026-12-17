# Cricfy Desktop (CricDesk)

Two-part program, ordered 2026-12-17:

1. **Reverse engineering** — full static RE of the Cricfy TV Android APK
   (`Crikfy_V7.5.apk`, v7.5 build 54, package `app.cricfy.tv`) using
   [REA](https://github.com/morluto/rea) (`rea-agents@7.2.0`) + JADX,
   running **only on GitHub Actions CI** (`.github/workflows/re.yml`).
   The APK is downloaded by CI from its source URL and hash-gated
   (20,168,036 bytes, SHA-256
   `43293f09dcd1a7090b9469305f90b46944fffaf440329c1b9e7876698b31b8ba`);
   it is never committed to this repo. Findings land in
   [`docs/RE-REPORT.md`](docs/RE-REPORT.md) from CI evidence only.
2. **Cross-platform desktop app** — "CricDesk", a clean-room
   feature-shape clone for Windows/macOS/Linux: Rust + Tauri 2 +
   vanilla TypeScript (lean bundle, no framework runtime; the UI is
   list/card/player shaped and does not need one). Home live/upcoming,
   fixtures/scores, channel/category browser, HLS player, favourites,
   search, settings. Built and tested only on CI
   (`.github/workflows/app.yml`).

## Hard boundary

Cricfy TV is a third-party aggregator listing outside streams. This
project does **not** extract, embed, or republish pirate stream URLs,
API keys, tokens, or DRM/paywall bypasses — in the app or in the
report. Endpoints are reported by host/path shape with secrets
redacted. CricDesk plays HLS only from clearly legal/free demo
sources and from playlists/URLs the user adds themselves. Scores and
fixtures ship as a clearly labelled sample dataset behind a provider
interface a real API can plug into. Features that cannot be cloned
without infringing sources are named in the RE report as not cloned,
with the reason.

## Layout

- `re/` — RE pipeline scripts (REA MCP driver, JADX bootstrap, census)
- `docs/RE-REPORT.md` — evidence-based RE report + feature matrix
- `app/` — Tauri desktop app (see `app/README.md`)
- `.github/workflows/re.yml` — RE on CI, evidence as artifacts
- `.github/workflows/app.yml` — check (fmt/clippy/test/tsc) + 3-OS builds

No local builds, linters, or tests: CI is the only judge.
