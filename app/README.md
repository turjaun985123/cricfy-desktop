# CricDesk app

This directory holds the CricDesk desktop app: Rust + Tauri 2 backend
(`src-tauri/`) and a vanilla TypeScript + Vite frontend (`src/`).

- What the app is, downloads, features, and quick start:
  [../README.md](../README.md)
- How it is structured: [../docs/ARCHITECTURE.md](../docs/ARCHITECTURE.md)
- Prerequisites, dev/build commands, CI, and releases:
  [../docs/BUILDING.md](../docs/BUILDING.md)

Quick dev loop (see BUILDING.md for prerequisites):

```sh
npm install
npm run tauri -- icon icon.svg   # generate src-tauri/icons/ (not committed)
npm run tauri dev
```
