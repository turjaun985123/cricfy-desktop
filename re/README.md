# RE slice — Cricfy TV APK reverse engineering (CI only)

Static reverse engineering of the Cricfy TV APK, run entirely on GitHub
Actions (`.github/workflows/re.yml`). Nothing is built, decompiled, or
analyzed locally; CI is the judge and the artifact is the evidence.

## Target

| fact | value |
|---|---|
| URL | `https://cricfytvap.com.co/app/Crikfy_V7.5.apk` |
| size | 20,168,036 bytes |
| SHA-256 | `43293f09dcd1a7090b9469305f90b46944fffaf440329c1b9e7876698b31b8ba` |
| version | 7.5 (54) |
| package | `app.cricfy.tv` |

The APK is **never committed**. The workflow downloads it in-job and
fails loudly if size or SHA-256 do not match the table above — wrong
bytes mean a wrong (or changed) target, and every downstream claim
would be about a different artifact.

## Hard boundary: redaction

No pirate stream URLs, keys, or tokens in any output, ever.

- Hosts are reported as `scheme://host/<first-segment-pattern>` only
  (e.g. `https://example.com/api/...`); query strings are always
  dropped, and id/token-looking first segments become `{id}`.
- Manifest `meta-data` **values** are never emitted (names only) — they
  are frequently API keys.
- The only decompiled sources in the artifact are the `app.cricfy.*`
  subset, line-redacted before copying. The wholesale third-party
  decompiled tree stays on the runner and dies with it.
- REA evidence (CLI captures, MCP responses, stderr) is redacted before
  writing, same rules.

## Pipeline

Trigger: `workflow_dispatch`, or push touching `re/**` / the workflow
itself. Runner `ubuntu-latest`, 90-minute timeout, Node 24, Temurin
JDK 21 (REA's jadx provider needs a full JDK 17+ including
`jdk.compiler`; `JAVA_HOME` comes from setup-java).

1. **Install REA** — `npm i -g rea-agents@7.2.0`; capture
   `rea --version` / `rea --help` as evidence.
2. **Doctor first** — `rea doctor --provider jadx --json` captured to
   `out/rea/doctor-jadx.json`. REA does not install Java or the
   headless JADX MCP JAR; both are caller-supplied
   (`REA_JADX_MCP_JAR`, `JAVA_HOME`). The exact JAR version/SHA come
   from this doctor output at runtime — docs mention 0.7.1, but nothing
   here hardcodes a version from memory.
3. **Bootstrap the JAR** — `re/bootstrap_jadx.py` extracts candidate
   URLs + SHA-256 digests from the doctor output, downloads the best
   `.jar` candidate, verifies ZIP magic and the digest (when doctor
   provided one), and exports `REA_JADX_MCP_JAR` via `$GITHUB_ENV`.
   If no URL can be extracted it fails loudly (`::error::`, nonzero) —
   but the step is `continue-on-error`, so the census leg still runs
   and the summary records the failure. Fix path without a code change:
   re-run via `workflow_dispatch` with `jadx_mcp_url` /
   `jadx_mcp_sha256` inputs set from the captured doctor evidence.
   A second doctor run after bootstrap proves the provider sees the JAR.
4. **APK gate** — download + size/SHA-256 verification (hard fail).
5. **REA evidence** — `re/rea_mcp.py` (see below). Always exits 0;
   outcome lands in `out/rea/rea-status.json`.
6. **Direct JADX** — latest skylot/jadx release zip, whole APK,
   `--show-bad-code`, resources included so `AndroidManifest.xml` is
   decoded, into `out/jadx/` (runner-only, not uploaded wholesale).
   JADX often exits nonzero on partial decompile errors while still
   producing a usable tree; the exit code is recorded and census
   judges what actually landed.
7. **Census** — `re/census.py` writes `out/census.json` +
   `out/census.md` (see below). Missing census fails the job.
8. **Summary + artifact** — step summary reports the REA verdict
   (bootstrap outcome, `rea_ok`, which MCP entrypoint answered, per-tool
   call results) and the census headline. Artifact
   `cricfy-re-<run_number>` (30 days) contains only the lean redacted
   set listed under Evidence layout.

### REA leg (`re/rea_mcp.py`)

The REA CLI subcommand surface for Android tools is **not verified**, so
the script assumes nothing:

- **CLI probes**: `--version`, `--help`, and `--help` for every
  plausible subcommand (`doctor`, `analyze`, `mcp`, `serve`,
  `inspect-android-package`, `inspect_android_package`, …), each saved
  with its exit code. A plausible tool invocation
  (`rea inspect-android-package <apk> --json`, signature, class search
  for `app.cricfy`) is attempted **only if that token is advertised**
  in the captured help. Prior verified CLI usage from snaptube-re-ci
  (`rea doctor --provider ghidra --json`, `rea analyze <target>
  --provider ghidra --json`, `rea decompile-all …`) is the pattern, not
  a guarantee for the Android family.
- **MCP stdio**: candidate entrypoints `rea mcp`, `rea serve`,
  `rea mcp serve`, bare `rea` (help-named one first), each given a
  JSON-RPC `initialize` handshake with a timeout. The first that
  answers gets `tools/list`, then calls for the advertised tools among
  `inspect_android_package`, `inspect_apk_signature`,
  `search_android_classes` (query `app.cricfy`), `open_binary`,
  `inspect_artifact`. Arguments are filled from each tool's advertised
  `inputSchema` (path-like → APK path, query-like → `app.cricfy`,
  `detail: "summary"` when allowed); required arguments that cannot be
  filled are reported, never guessed. Which candidate worked (or that
  none did) is recorded in `rea-status.json`.

REA knobs set by the workflow: `REA_JADX_HEAP_MIB=2048`,
`REA_JADX_OPERATION_TIMEOUT_MS=600000` (per-operation deadline; the
MCP client call timeout in `rea_mcp.py` defaults to 420 s — raise
`--call-timeout` if doctor/evidence shows operations hitting it).

### Census leg (`re/census.py`)

Stdlib-only, defensive: a missing JADX tree degrades sections to
explicit error entries; the census still writes. Sections:

- **Zip inventory** — entry count/sizes, DEX files, native `.so` per
  ABI with ELF dynamic exports (`readelf` if present, else a stdlib
  ELF parser; JNI exports called out), assets, `res/` counts by type,
  `META-INF`, largest entries.
- **Manifest** — from JADX's decoded `resources/AndroidManifest.xml`:
  package/version/SDK levels, permissions, features, application flags
  (debuggable, cleartext, backup, …), activities/services/receivers/
  providers with `exported` + intent filters, http/https deep links
  (scheme + host only), meta-data names. A redacted manifest copy is
  written for the artifact.
- **Package census** — total Java classes, top packages (2- and
  3-segment), full `app.cricfy.*` class list.
- **Hosts census** — from decompiled sources + resources, and separately
  from printable strings in DEX/assets/`.so`. Shapes only, schema
  hosts excluded, example source classes named.
- **SDK fingerprints** — media3/ExoPlayer, ads (AdMob, Unity,
  AppLovin, IronSource, Facebook Audience, Vungle, Mintegral),
  Firebase (core/analytics/crashlytics/messaging/remote-config),
  Retrofit/OkHttp, Glide/Coil/Picasso, Gson/Moshi, coroutines,
  Hilt/Dagger, Room, WorkManager, Play Billing, Cast, ijkplayer,
  libVLC, Flutter/React Native/Unity engine, WebView, HLS/DASH
  markers. Evidence = package class counts + marker-file counts +
  example classes.
- **Update / remote-config** — marker files (force-update, version
  checks, `.apk` mentions, remote config) + update-like app classes.
- **Obfuscation stats** — share of class names ≤ 2 chars, overall and
  within `app.cricfy.*`.
- **Signing** — `apksigner verify --print-certs` if available
  (PATH or `$ANDROID_HOME/build-tools`), else
  `keytool -printcert -jarfile` (v1 only), else a python note
  (META-INF inventory + APK Signing Block magic presence). REA's
  `inspect_apk_signature` evidence is the authoritative record when
  that call succeeded.

## Evidence layout (artifact `cricfy-re-<run_number>`)

```
out/
  census.json            machine-readable census (redacted)
  census.md              human-readable census (redacted)
  manifest-redacted.xml  decoded manifest, meta-data values stripped
  rea/
    rea-status.json      REA verdict: probes, advertised CLI, MCP attempts/calls
    doctor-jadx.json     doctor output BEFORE bootstrap (JAR source of truth)
    doctor-jadx-after.json  doctor output after bootstrap (if it succeeded)
    bootstrap.json       JAR URL/digest/size actually used
    rea-version.txt, rea-help.txt, cli-help-*.txt, cli-try-*.txt
    mcp-*-initialize.json, mcp-tools-list.json, mcp-call-*.json
    mcp-*-stderr.txt, jadx.log, jadx.exit.txt, npm-install.log
  app-src-redacted/      app.cricfy.* decompiled sources, line-redacted
```

Not in the artifact: the APK, the wholesale `out/jadx/` tree, the
downloaded JARs/tools.

## Reading the first run

Expected unknowns, in the order they will bite:

1. **Doctor output shape** — if it carries no direct JAR URL,
   bootstrap fails loudly and the REA leg degrades to CLI probes +
   MCP attempts without a JAR (Android tools will likely error;
   `inspect_apk_signature` may still work if it needs no provider).
   Read `doctor-jadx.json` in the artifact, then re-dispatch with
   `jadx_mcp_url`/`jadx_mcp_sha256`.
2. **MCP entrypoint** — `rea-status.json` records which candidate
   answered `initialize`, or each candidate's error. If none answered
   but help text names a different entrypoint, that is a one-line fix
   in `rea_mcp.py`'s candidate list.
3. **Tool argument names** — filled from advertised schemas; any
   `required arguments not fillable` entry names exactly what to add
   to `fill_arguments`.
4. **JADX exit code** — nonzero with a populated `out/jadx/sources`
   is normal partial-decompile noise; census class counts are the
   real signal. Zero classes + missing manifest means JADX itself
   failed — read `out/rea/jadx.log`.
5. **Timeouts** — REA jadx operations default to a 120 s provider
   deadline; the workflow raises it to 600 s and the MCP client waits
   420 s per call. A `timed out` call error with everything else green
   means raise `--call-timeout` (and mind the 90-minute job cap).

The job fails only on: APK size/SHA mismatch, census missing, or
infrastructure errors (install/download). REA failure alone never
fails the job — it is reported in the step summary and
`rea-status.json`, because a census without REA still answers most
questions, and a red job that hides which leg failed answers none.
