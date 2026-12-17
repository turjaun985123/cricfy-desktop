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
- Deep census emits structure/shape only (counts, class/method/field/
  algorithm names, curated protocol vocabulary, header hex, entropy).
  Long base64/hex secrets, quoted opaque strings, and byte-array key
  material are redacted in every leg.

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
6. **Direct JADX** — latest skylot/jadx release zip, whole APK via
   `re/jadx_run.py`: `--show-bad-code --no-debug-info -j 4`, 6g heap
   via `JAVA_OPTS`, resources included so `AndroidManifest.xml` is
   decoded, into `out/jadx/` (runner-only, not uploaded wholesale).
   Bounded fallbacks: minimal flags if zero Java files land, simple
   decompilation mode if the tree is tiny (<500 files). Exit 3 with a
   populated tree is accepted as bounded partial — the deep census
   records the exact failure census. Attempts land in
   `out/deep/jadx-run.json`.
7. **Census** — `re/census.py` writes `out/census.json` +
   `out/census.md` (see below). Missing census fails the job.
8. **Deep census (round 2)** — `re/deep.py` writes
   `out/deep/deep-census.json` + `.md` + `defpackage-mapping.json`
   (see below). Each section records failure instead of failing; only
   the APK hash gate is fatal.
9. **Summary + artifact** — step summary reports the REA verdict
   (bootstrap outcome, `rea_ok`, which MCP entrypoint answered, per-tool
   call results), the census headline, and the deep headline (JADX
   exit/failed classes, defpackage subsystems, AdMob verdict, asset
   shapes). Artifact `cricfy-re-<run_number>` (30 days) contains only
   the lean redacted set listed under Evidence layout.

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
  `inspect_artifact`. Which candidate worked (or that none did) is
  recorded in `rea-status.json`.
- **Argument filling (round 2, schema-type-driven)**: round 1 filled
  by property *name* and broke two calls — `open_binary`'s snapshot
  path got the APK path (rejected as non-JSON evidence) and
  `inspect_artifact`'s `artifact_limits` object got a path string.
  Now the schema *type* wins (object/array/bool/int are filled with
  that type, recursively, honouring enum/default/min/max), output /
  snapshot / evidence paths get a fresh path under `out/rea/` (never
  the APK), id-like properties reuse ids harvested from earlier call
  results (e.g. `open_binary` → `inspect_artifact`), and only required
  plus confidently classified optional properties are sent. On an
  error result the call retries with variants (required-only, then
  pre-created empty-JSON snapshot + empty limits object for server
  defaults), bounded by `--deadline-seconds` (1500). The exact
  advertised schema per tool is saved as `mcp-schema-<tool>.json` and
  every attempt (variant, arguments, error excerpt) is logged in
  `rea-status.json`.

REA knobs set by the workflow: `REA_JADX_HEAP_MIB=4096`,
`REA_JADX_OPERATION_TIMEOUT_MS=600000` (per-operation deadline; the
MCP client call timeout is 300 s, retries 180 s, overall MCP budget
1500 s inside a 32-minute step timeout).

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

### Deep census leg (`re/deep.py`, round 2)

Stdlib-only, one pass over the decompiled sources plus the APK zip.
Structure/shape only: evidence strings come from curated marker
vocabularies (API names, algorithm names, protocol field names) or
counts — arbitrary string literals, key material, decrypted values,
and endpoint values are never emitted. Sections (each isolated; a
failure records its traceback and the rest still write):

- **(a) JADX failure census** — run record (`jadx-run.json`), failed
  class count/list (method-not-decompiled / decompiled-incorrectly
  markers), by package, warn kinds, log error census.
- **(c) defpackage mapping** — every decompiled `defpackage` class
  scored against weighted string/API fingerprints and assigned to a
  subsystem (player/Media3, ads Mintegral/AdMaven/AdMob/other, network,
  UI, crypto/config, update, playlist/Xtream/M3U, WebView, Firebase,
  image, storage, JSON, other) with confidence, marker evidence,
  representatives, and app-shell → subsystem wiring. Full per-class
  assignment in `defpackage-mapping.json`. A DEX census (class_defs,
  defpackage coverage vs decompile, string-table marker counts) is the
  fallback/coverage check when decompile is partial.
- **(d) Opaque assets** — for `dataf`, `size-padding.dat`, `cache.dat`
  and any asset ≥512 KiB: Shannon entropy (whole + per-64KiB-block),
  printable/zero ratios, repeated-block counts, first/last header hex,
  magic-signature scan, whole-file decompression attempts (outcome +
  output size/entropy only), single-byte-XOR text test, shape verdict,
  plus code references to asset names.
- **(e) Config envelope** — algorithm literals at `getInstance` call
  sites, classes holding `signature`+`data` fields, verify/sign flow
  classes, cert/version-binding classes, JSON field-name census.
  Names and call sites only.
- **(f) Native libs** — per-`.so` ABI/size/entropy, ELF exports/imports,
  `DT_NEEDED`/SONAME, JNI exports, string-category counts (allowlisted
  strings only copied), Java `native` declarations, `loadLibrary`
  call sites, library identification (incl. the disguised
  `libdatastore_profile.so` shape).
- **(g) Player** — Media3 packages present, module evidence
  (HLS/DASH/RTSP/SmoothStreaming/progressive, data sources, DRM
  manager names, track/load-control, PiP, overlay), failover-callback
  classes.
- **(h) Protocol/ads/surfaces** — M3U/Xtream vocabulary evidence,
  update-flow evidence, ads clusters + AdMob live-vs-dead verdict
  (APPLICATION_ID meta-data, `MobileAds.initialize`, ad load calls,
  ad-unit-id shape), WebView settings shapes, cleartext flag, exported
  components, permissions.

Redaction (all legs): URLs → `scheme://host/<first-segment-pattern>`
(query/token material always dropped), JWTs, token/key assignments,
long hex (except 64-char SHA-256 shapes), long opaque base64, quoted
opaque strings, and long byte-range array literals (key/seed shape)
are stripped before anything is written.

## Evidence layout (artifact `cricfy-re-<run_number>`)

```
out/
  census.json            machine-readable census (redacted)
  census.md              human-readable census (redacted)
  manifest-redacted.xml  decoded manifest, meta-data values stripped
  deep/
    deep-census.json     round-2 sections (a)-(h), machine-readable
    deep-census.md       round-2 human summary
    defpackage-mapping.json  per-class subsystem assignment (all classes)
    jadx-run.json        JADX attempts: flags, exit codes, java counts
  rea/
    rea-status.json      REA verdict: probes, advertised CLI, MCP attempts/calls
    doctor-jadx.json     doctor output BEFORE bootstrap (JAR source of truth)
    doctor-jadx-after.json  doctor output after bootstrap (if it succeeded)
    bootstrap.json       JAR URL/digest/size actually used
    rea-version.txt, rea-help.txt, cli-help-*.txt, cli-try-*.txt
    mcp-*-initialize.json, mcp-tools-list.json, mcp-call-*.json
    mcp-schema-*.json    exact advertised inputSchema per MCP tool called
    open-binary-snapshot.json  REA snapshot output path (if it writes one)
    mcp-*-stderr.txt, jadx.log, jadx-attempt*.log, jadx.exit.txt,
    jadx-help.txt, jadx-version.txt, npm-install.log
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
   deadline; the workflow raises it to 600 s, the MCP client waits
   300 s per first attempt (180 s retries) inside a 1500 s budget.
   Step timeouts (REA 32 m, JADX 35 m, deep 20 m) keep the worst case
   inside the 90-minute job cap so the artifact still uploads.
6. **Deep sections** — `section_errors` in `deep-census.json` names any
   failed section; the rest of the evidence is still valid. A large
   `other` defpackage bucket means fingerprint vocabulary gaps, not a
   pipeline failure — check `marker_evidence_by_subsystem` and the DEX
   string-table marker hits before widening markers.

The job fails only on: APK size/SHA mismatch, census missing, or
infrastructure errors (install/download). REA/deep failure alone never
fails the job — it is reported in the step summary and
`rea-status.json` / `deep-census.json`, because a census without REA
still answers most questions, and a red job that hides which leg
failed answers none.
