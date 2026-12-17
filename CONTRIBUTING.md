# Contributing to CricDesk

Thanks for helping. CricDesk is a small Rust + Tauri 2 + vanilla
TypeScript app; keep changes small, focused, and easy to review.

## Ground rules

- **No stream sources, ever.** Do not add third-party channel streams,
  playlist URLs, Xtream servers, API keys, tokens, or credentials —
  in code, docs, tests, or issues. CricDesk plays clearly labelled
  public demo streams and content each user adds themselves. A pull
  request that bundles a source will be closed.
- **No DRM/paywall circumvention** and no code whose purpose is to
  access content the user has no rights to.
- Keep the frontend framework-free and the Rust backend dependency-
  light unless there is a strong reason, discussed in an issue first.

## Workflow

1. Open an issue for anything beyond a small fix, so the approach can
   be agreed before code is written.
2. Fork, branch from `main`, and make the smallest true change.
3. Update `CHANGELOG.md` under **[Unreleased]** and any docs your
   change affects (`README.md`, `docs/ARCHITECTURE.md`,
   `docs/BUILDING.md`).
4. Open a pull request describing what changed and how it was
   verified.

## Verification is CI-only

GitHub Actions is the judge. Pushing your branch runs
`.github/workflows/app.yml`:

- **check:** `tsc --noEmit`, `vite build`, `cargo fmt --check`,
  `cargo clippy --all-targets -- -D warnings`, `cargo test`;
- **build:** Windows, macOS, and Linux bundles.

A change is done when CI is green on the exact commit — not before.
New Rust logic (parsers, store, models) should come with unit tests;
`app/src-tauri/src/m3u.rs` and `store.rs` show the pattern. See
[docs/BUILDING.md](docs/BUILDING.md) for local setup if you want to
run the same checks before pushing.

## Style

- Rust: `rustfmt` defaults, clippy-clean with warnings denied.
- TypeScript: strict mode, no framework, match the existing
  single-module structure in `app/src/main.ts`.
- Docs: plain, simple English; describe what the app does, never
  invent features or screenshots.
