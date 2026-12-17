# Building CricDesk

CricDesk is built with Rust + Tauri 2 and a Vite/TypeScript frontend.
GitHub Actions CI is the project's build judge: every push is checked
and built for Windows, macOS, and Linux there (see
[CI](#continuous-integration)). Building locally is fully supported
too — the steps below mirror what CI does.

## Prerequisites

All platforms:

- **Node.js 20+** (CI uses 24) and npm
- **Rust** stable toolchain via [rustup](https://rustup.rs)

Per-OS system dependencies (Tauri 2):

- **Windows:** Microsoft C++ Build Tools (Visual Studio installer,
  “Desktop development with C++”) and WebView2 (preinstalled on
  Windows 10/11; otherwise install the Evergreen runtime).
- **macOS:** Xcode Command Line Tools (`xcode-select --install`).
- **Linux (Debian/Ubuntu):**

  ```sh
  sudo apt update
  sudo apt install libwebkit2gtk-4.1-dev libayatana-appindicator3-dev \
    librsvg2-dev patchelf build-essential curl wget file libssl-dev
  ```

  Other distributions: install the equivalents (WebKitGTK 4.1,
  appindicator, librsvg) — see the
  [Tauri prerequisites guide](https://v2.tauri.app/start/prerequisites/).
  The exact package list CI uses is in `.github/workflows/app.yml`.

## Develop

```sh
cd app
npm install
npm run tauri -- icon icon.svg   # generate src-tauri/icons/ (not committed)
npm run tauri dev                # desktop app, hot-reloading frontend
```

`npm run dev` alone also works in a plain browser: the UI falls back
to a small labelled sample dataset and `localStorage` persistence,
except playlist import, which needs the desktop backend.

Checks (the same ones CI runs):

```sh
cd app
npx tsc --noEmit                 # TypeScript type-check
npm run build                    # tsc + vite build → app/dist/
cargo fmt --check --manifest-path src-tauri/Cargo.toml
cargo clippy --all-targets --manifest-path src-tauri/Cargo.toml -- -D warnings
cargo test --manifest-path src-tauri/Cargo.toml
```

## Build installers locally

```sh
cd app
npm install
npm run tauri -- icon icon.svg
npm run tauri build
```

Bundles land in `app/src-tauri/target/release/bundle/` (NSIS `.exe` +
`.msi` on Windows, `.app` + `.dmg` on macOS, `.AppImage` + `.deb` on
Linux). You can only build for the OS you are running; use CI for the
other platforms.

No `package-lock.json` / `Cargo.lock` is committed yet, so builds
resolve fresh dependency versions within the ranges in
`app/package.json` / `app/src-tauri/Cargo.toml`.

## Continuous integration

`.github/workflows/app.yml` runs on pushes touching `app/**` and via
manual dispatch:

1. **check** (Ubuntu): install Tauri deps → `npm install` → generate
   icons → `tsc --noEmit` → `vite build` → `cargo fmt --check` →
   `cargo clippy --all-targets -- -D warnings` → `cargo test`
   (M3U parser, match simulation, store, settings).
2. **build** matrix: Ubuntu 22.04 (`.deb`, `.AppImage`), Windows
   (NSIS `.exe`, `.msi`), macOS (`.app`, `.dmg`) via `tauri-action`,
   uploaded as workflow artifacts named `cricdesk-<platform>`
   (kept 14 days).

A second workflow, `.github/workflows/re.yml`, runs the
reverse-engineering pipeline behind
[RE-REPORT.md](RE-REPORT.md); it is unrelated to building the app.

Bundles are **unsigned**: expect SmartScreen (Windows) and Gatekeeper
(macOS) warnings on first launch until code-signing certificates are
configured. The macOS build targets the runner's native architecture
(Apple Silicon on current `macos-latest` runners).

## Release process

1. Bump the version in all three places and keep them in sync:
   `app/package.json`, `app/src-tauri/Cargo.toml`,
   `app/src-tauri/tauri.conf.json`.
2. Move the `CHANGELOG.md` “Unreleased” notes into a dated
   `[x.y.z]` section.
3. Push and wait for the `app.yml` check + 3-OS build to go green.
4. Tag the release (`vX.Y.Z`) and publish a GitHub Release with the
   Windows setup `.exe` and `.msi`, the macOS `.dmg`, the Linux
   `.AppImage` and `.deb`, plus a `SHA256SUMS.txt` covering every
   asset. Release notes come from the changelog section.
