# Cricfy TV APK — Reverse Engineering Report

Status: **round 1 filled from CI evidence run 49985227156 (GREEN);
round 2 (deep census) from CI run 50012411321 (SUCCESS, head
`25fb13a`, artifact `cricfy-re-3`)** — REA `rea-agents@7.2.0` Android
route plus a direct JADX decompile and scripted censuses, all on
GitHub Actions. No local RE was performed; the APK was never
executed. Every claim below is separated into Observed / Inferred /
Unknown and tied to an evidence file or class. Round-2 findings are
in "Deep RE round 2" below; where they supersede round-1 statements,
the round-1 text is corrected in place and marked as such.

Redaction boundary: no stream URLs, API keys, tokens, Remote Config
values that are endpoints/secrets, or DRM-bypass details appear in this
report. Hosts are shapes only (`scheme://host/first-segment` at most,
usually host only). Config key *names* are reported; values are not.

Evidence bundles: round 1 (`cricfy-re-2/`) and round 2
(`cricfy-re-evidence2/`, adding `deep/deep-census.md`,
`deep/deep-census.json`, `deep/defpackage-mapping.json`,
`deep/jadx-run.json`). Round-1 contents:

- `census.md` / `census.json` — zip inventory, manifest summary, host
  shapes, SDK fingerprints, signing (apksigner).
- `manifest-redacted.xml` — decoded manifest, meta-data values redacted.
- `rea/` — `rea-status.json`, `mcp-call-*.json`, `cli-try-*.txt`,
  `jadx.log`, `jadx.exit.txt`, doctor output.
- `app-src-redacted/app/cricfy/tv/**` — the 19 decompiled
  `app.cricfy.*` classes (secrets already redacted by the CI pipeline;
  two redaction points broke Java syntax, noted where relevant).

## Target identity and provenance

- File: `Crikfy_V7.5.apk` (note spelling: file says "Crikfy", package
  says `app.cricfy.tv`), 20,168,036 bytes.
- SHA-256: `43293f09dcd1a7090b9469305f90b46944fffaf440329c1b9e7876698b31b8ba`
  — identical in `census.json`, every REA evidence record
  (`subject.identity.sha256`), and the download site's published table.
- Source: `https://cricfytvap.com.co/app/Crikfy_V7.5.apk`
  (download-page button href; no redirect/ad observed). The site
  describes it as a third-party aggregator listing outside streams,
  not on Google Play, and states the site is not the developer.
- Package `app.cricfy.tv`, versionName `7.5`, versionCode `54`,
  minSdk 23, targetSdk 36, compileSdk 37 (`manifest-redacted.xml`,
  census manifest section, REA `inspect_android_package` summary —
  all three agree).
- Application class `app.cricfy.tv.app.ProApplication`; label
  `@string/app_name`; banner and icon both `@mipmap/ic_launcher`
  (Android TV banner reuses the launcher icon).

### CI evidence chain

- REA 7.2.0 (`rea/rea-version.txt`, `cli-version.txt`). MCP server
  initialised, 288 tools listed (`rea/rea-status.json`).
- MCP calls that succeeded (`ok: true` in `rea-status.json`):
  `inspect_android_package`, `inspect_apk_signature`,
  `search_android_classes` (query `app.cricfy` → exactly the 19
  classes below, coverage "complete",
  `rea/cli-try-search-android-classes.txt`). The same three succeeded
  via CLI (`inspect-android-package`, `inspect-apk-signature`,
  `search-android-classes`, exit 0); the underscore spellings are not
  CLI commands (exit 1).
- MCP calls that failed on argument filling in round 1, not on the
  target: `open_binary` and `inspect_artifact`. **Superseded in
  round 2:** both now succeed (see Deep RE round 2 §b); inventory
  coverage still comes primarily from the censuses.
- JADX decompiled the whole APK: 6,307 classes, 451 packages, 1,064
  resources (REA bridge `loaded` record; census sources section).
  `rea/jadx.exit.txt` records exit code **3** — JADX finished with
  decompilation errors in some classes, so individual method bodies
  (especially in `defpackage`) may be incomplete or reconstructed.
  `rea doctor` also exited 1 (`doctor-jadx.exit.txt`). Neither
  invalidates the inventory, but both cap confidence in fine detail.
- REA's own limitation, recorded in its output: "Static decompiler
  observations do not establish runtime behavior; the APK is never
  executed." That applies to this whole report.

## Architecture overview

Observed shape: a thin, mostly unobfuscated app shell (19 classes,
~6,100 lines excluding the generated `R.java`) over a large obfuscated
core. All real feature logic — fragments, adapters, networking, config,
ad mediation glue — lives in `defpackage` (4,272 classes), which R8
flattened and renamed. The app classes are activities, one service,
two utils and five custom views; they delegate almost everything to
`defpackage` types (`y20` app/config singleton, `nr1` config accessor,
`q11` guard/crypto constants, `mk`, `hw2` ad gate, `wd2` source
descriptor, `xe3` media-source factory, `wj0` player). Any claim about
*how* data is fetched is therefore necessarily partial: the call sites
are visible, the implementations are not in the evidence subset.

Two shells share the same fragments: `MainActivity` (phone/tablet) and
`TvActivity` (Android TV), chosen at splash by UI-mode/leanback
detection. Playback is Media3 ExoPlayer in `PlayerActivity`, with a
separate overlay-window player service (`FloatingPlayer`) and system
picture-in-picture. Monetisation is layered: Mintegral SDK, AdMaven,
a startup ad fragment, and a "support ad" flow that trades an ad view
for an ad-free window. Content (events/channels/sources) is not in the
APK as readable data; it arrives through a signed/encrypted remote
config channel (see Data plane).

## Observed

### Package, signing, manifest

Manifest (`manifest-redacted.xml`, census): 14 activities, 7 services,
3 receivers, 3 providers, 0 activity-aliases; no http/https deep
links. Only three components are exported: `SplashActivity`
(LAUNCHER + LEANBACK_LAUNCHER), `ExternalPlaybackActivity` (VIEW,
see Player), and AndroidX `ProfileInstallReceiver`.

Application flags: `allowBackup=false`, `usesCleartextTraffic=true`,
`largeHeap=true`, `supportsRtl=true`, `extractNativeLibs=true`,
`dataExtractionRules=@xml/data_extraction_rules`.
Features (all `required=false`): `android.software.leanback`,
`android.hardware.touchscreen`, `android.hardware.wifi` — one APK for
phone and TV. `<queries>` declares Custom Tabs service and VIEW
http/https visibility (browser/support-link handling).

App-owned components:

| Component | Exported | Notes |
|---|---|---|
| `SplashActivity` | yes | launcher + leanback launcher, `SplashEntryTheme` |
| `MainActivity` | no | singleTask |
| `TvActivity` | no | singleTask, `TvTheme` |
| `PlayerActivity` | no | singleTask, `supportsPictureInPicture=true`, exclude/auto-remove from recents, resizeable |
| `ExternalPlaybackActivity` | yes | VIEW http/https/rtsp/rtspt/file/content, `video/*`, `application/x-mpegurl`, `application/vnd.apple.mpegurl`; noHistory |
| `WebActivity` | no | in-app WebView |
| `SupportActivity` | no | support-ad gate screen |
| `SupportBrowserActivity` | no | Custom-Tab/external-browser support link |
| `LandscapeActivity` | no | trampoline → `PlayerActivity` fullscreen |
| `FloatingPlayer` service | no | `foregroundServiceType=mediaPlayback` |
| `FileProvider` | no | authority `app.cricfy.tv.provider`, `@xml/provider_paths` |

The remaining components belong to Firebase (init provider, component
discovery, sessions), Google measurement/datatransport, AndroidX
startup/profileinstaller, and Mintegral (4 activities:
reward-video ×2, common, loading).

Meta-data names (values redacted in evidence): `com.admaven.ads.APP_ID`,
`google_analytics_adid_collection_enabled`,
`google_analytics_default_allow_ad_personalization_signals`,
`com.google.android.gms.version`, Firebase component registrars
(analytics connector, crashlytics, installations, sessions,
datatransport), AndroidX startup initializers (emoji2, lifecycle,
profileinstaller), `FILE_PROVIDER_PATHS`. Notably **no**
`com.google.android.gms.ads.APPLICATION_ID` (AdMob app id) meta-data.

Permissions (10): `INTERNET`, `ACCESS_NETWORK_STATE`,
`ACCESS_WIFI_STATE`, `POST_NOTIFICATIONS`, `REQUEST_INSTALL_PACKAGES`,
`SYSTEM_ALERT_WINDOW`, `FOREGROUND_SERVICE`,
`FOREGROUND_SERVICE_MEDIA_PLAYBACK`, `WAKE_LOCK`, and the signature
permission `app.cricfy.tv.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION`.
No location, contacts, storage, camera, microphone, or phone-state
permission. `SYSTEM_ALERT_WINDOW` + `REQUEST_INSTALL_PACKAGES` are the
two high-trust asks (overlay player; self-update).

Signing (census apksigner + REA `inspect_apk_signature`, agreeing):
APK signing block present; v1 (JAR, `META-INF/CRICFY_C.SF/.RSA`), v2
and v3 schemes all present, one signer. Certificate is self-signed
(subject = issuer): `C=GB, ST=Manchester, L=Manchester, O=Mobile Apps,
OU=DevCompany Inc, CN=Alex Developer`; SHA-256 fingerprint
`42d56eca078d4521a1920a61e14a81fd674f91f2c55c53b42d3924c26e3f3835`;
RSA; validity 2026-05-02 → 2053-09-17 (REA record). This is a
developer key, not a Play App Signing key — consistent with
sideload-only distribution and the in-app updater.

### Code census (dex, classes, packages, obfuscation)

Zip inventory (census): 1,064 entries; 26,590,742 B uncompressed,
20,033,658 B compressed. One dex: `classes.dex` 9,054,832 B
(4,282,070 B compressed). `res/` 1,003 files; `assets/` 22 files,
10,580,819 B; `lib/` 8; `kotlin/` 8 (Kotlin builtins metadata —
Kotlin is in the build); `META-INF/` 3. `resources.arsc` 1,299,924 B.

Decompiled: 6,307 classes in 451 packages. Top packages (3 segments):

| package | classes | what it is |
|---|---:|---|
| `defpackage` | 4,272 | R8-flattened app + library code |
| `com.mbridge.msdk` | 1,795 | Mintegral ad SDK (unobfuscated) |
| `com.google.android` | 60 | GMS measurement/datatransport remnants |
| `org.chromium.support_lib_boundary` | 32 | WebView boundary interfaces |
| `androidx.fragment.app` | 27 | fragments |
| `androidx.appcompat.widget` | 22 | AppCompat |
| `app.cricfy.tv` | 19 | the app shell (below) |
| `com.google.firebase` | 15 | Firebase core/analytics/crashlytics stubs |
| `androidx.media3.*` | 11 | Media3 UI/exoplayer shells; impl in defpackage |

The 19 app classes: `R` (4,486 lines, generated), 9 activities
(`Splash`, `Main`, `Tv`, `Player`, `ExternalPlayback`, `Landscape`,
`Web`, `Support`, `SupportBrowser`), `ProApplication`,
`FloatingPlayer` service (777 lines), `utils/a` (538, crypto/integrity),
`utils/DataStoreBridge` (53, native bridge), and 5 views
(`CricfyBottomBar`, `CricfyCircleImageView`, `EventsRefreshLayout`,
`HeightWrappingViewPager`, `Utf8SafeTextView`). Largest:
`PlayerActivity` 1,589 lines, `TvActivity` 747, `WebActivity` 447,
`SupportActivity` 399, `MainActivity` 397, `SplashActivity` 360.

Obfuscation: 1,912 of 6,307 class names are ≤2 chars (30.3% overall),
but only 2 of 19 in the app package (10.5% — `utils/a` and `R`).
R8 renamed/flattened everything it could (app logic + AndroidX +
Media3 + Firebase impls into `defpackage`) while manifest-referenced
app classes and the Mintegral SDK kept their names. Resource *file*
names are also obfuscated: `res/` entries are short random names
(`res/DJ.mp4`, `res/px.ttf`, `res/sR.xml`, `res/5g.json`, …) while
resource *IDs* in `R.java` remain meaningful (`R.layout.activity_player`,
`R.id.events_fragment_container`, …). String constants in app code are
plaintext (UI text, config key names, preference keys); sensitive
strings are instead embedded encrypted in `defpackage` (see Data
plane). Every app class header carries the same R8 map id.

`R.java` is itself evidence: 157 layouts, 3 menus, 297 strings,
1,092 ids. App-owned layout names include `activity_splash/main/tv/
player/web/support`, `fragment_event/channel/category/favourites/
playlist/more/update/ad`, `item_event/event_home/channel/category/
banner/link/playlist/player_related`, `dialog_add_playlist`,
`dialog_links`, `dialog_video_set`, `dialog_floating_player`,
`dialog_edge_policy_notice`, `dialog_error`, `layout_floating_player`,
`layout_event_home`, `layout_swipe_gesture`, `message_banner`,
`player_controller`, `track_selection_dialog`. Arrays: `drm_types`,
`exo_controls_playback_speeds`, `multi_floatings`. Raw resources:
`edge_policy_wait`, `live`, `loading_anim`. Fonts: `alata`,
`roboto_medium_numbers` (plus `res/px.ttf`, 348,308 B, name-obfuscated).

### Native libraries

8 `.so` files: two libraries × 4 ABIs (arm64-v8a, armeabi-v7a, x86,
x86_64), all small (4.4–8.6 KB):

- `libdatastore_shared_counter.so` — genuine AndroidX DataStore
  native counter; exports the four
  `Java_androidx_datastore_core_NativeSharedCounter_*` JNI symbols.
- `libdatastore_profile.so` — **not** AndroidX despite the name. Its
  only export is `JNI_OnLoad` (methods registered dynamically), and
  the app class `DataStoreBridge` loads it by that name and declares
  three native methods: one returning a 24-byte array, one returning
  an int that must equal a hard-coded magic value, and one verifying
  `(byte[] certDigest, String packageName, "7.5", 54)`. Failure at
  any point throws `SecurityException`. In other words the app's
  anti-tamper/crypto seed library is disguised under a DataStore
  filename, and `utils/a.m()` additionally SHA-256-hashes the
  installed `.so`, every `lib/<abi>/libdatastore_profile.so` entry in
  the APK, `classes*.dex` and `resources.arsc` against embedded
  expected digests (in `defpackage`). Whether AndroidX DataStore
  itself is actually used for storage cannot be told from the app
  subset; the shared-counter lib may be a genuine dependency or
  cover. No other native code: no FFmpeg, no Widevine CDM of its own,
  no ad-SDK `.so`.

### Assets and resources

22 assets, 10,580,819 B — over half the APK's uncompressed size is
two files:

- `assets/.profile/size-padding.dat` — 5,242,880 B (exactly 5 MiB).
  Round 2 settled its contents: **all zero bytes** (entropy 0, zero
  ratio 1.0) — pure zero padding for APK size inflation, alongside a
  137 B structured-binary `assets/.profile/cache.dat`.
- `assets/dataf` — 5,029,775 B, no extension. No code references the
  name `dataf`, and no hosts appear in it. Round 2 found it is a
  **ZIP container** (local-header signature at offset 0, end-of-
  central-directory record as the final 22 bytes declaring 28
  entries) whose payload is near-maximal entropy (7.9954 bits/byte,
  incompressible) — compressed and/or encrypted entry data. Entry
  names and contents are not in the evidence; see Deep RE round 2
  §d. It is *not* readable channel data as shipped.
- Mintegral assets: `assets/template/**` ad templates (video202,
  video904, ec404, big201, ecPlayable, customWebview),
  `mbridge_download_dialog_view.xml`, `rv_binddatas.xml`,
  `template/metadata.json` (source of the `local.com` host shape —
  an SDK template placeholder, not an app backend).
- `assets/PublicSuffixDatabase.list` (132,737 B) — OkHttp public
  suffix list, so OkHttp is in the dependency graph (census marker
  files are inside Mintegral's bundled copy; app-side HTTP stack is
  in `defpackage`, unproven either way).
- `assets/dexopt/baseline.prof/.profm` — baseline profile.
- `res/DJ.mp4` — 2,581,249 B video in resources (name-obfuscated;
  plausibly the splash/loading animation — `R.raw.loading_anim` and
  splash `anim_splash` view exist; exact mapping unproven).
- `res/5g.json` (166,490 B) and `res/sR.xml` (174,568 B) — large
  name-obfuscated resources; a Lottie marker class exists
  (`com.airbnb.lottie`, 1 class) so the JSON is plausibly a Lottie
  animation. Unproven.

### Screens, flows, navigation

Entry: `SplashActivity` shows version text ("Version: 7.5"), an
animation area, an offline panel (`ly_offline` with Wi-Fi settings,
mobile-data settings and refresh buttons) and an `update_container`.
On create it starts a background init task (`defpackage` `jb2` via
executor `eb.a`) if online (`y20.p(this)`), else shows the offline
panel. When init completes it routes by form factor: TV detection is
`UiModeManager` current mode == 4 (television) OR leanback feature OR
`com.google.android.tv` feature; result cached in SharedPreferences
`DataPreferences/is_tv`. TV → `TvActivity`, else `MainActivity`.

Phone shell (`MainActivity`, 397 lines): Material toolbar (menu icon,
title, search action view with hint "Search"), navigation drawer, and
custom bottom bar (`CricfyBottomBar`: menu-inflated icon+label items,
label visible only on the selected item, selected-item background
drawable). Three bottom tabs, each a lazily created fragment kept in
its own container and shown/hidden, never recreated:

1. Events (default) — `defpackage.ii0`, container
   `events_fragment_container`, toolbar title = app name.
2. Sports — `defpackage.rr` with argument `mode="sports"`, title
   "Sports".
3. Categories — `defpackage.aq`, title "Categories".

Two overlay screens replace the tab content (back-arrow toolbar):
Favourites (`defpackage.ll0`, title "Favourites") and Playlists/IPTV
(`defpackage.gr1`, title "Playlists/IPTV"). Tapping a category opens
the channels overlay: same `rr` fragment with `mode="category"` and
the category JSON as argument, title from the category's
`name`/`title`. Search text is forwarded to whichever fragment is
visible if it implements the search interface (`defpackage.v91`);
tab, overlay mode, category JSON and search query survive rotation
via saved instance state. The drawer (`menu_nav`, populated by
`defpackage.e63`) — item ids in `R.java` indicate: home, sports,
categories, favourites, playlists, notifications (`noti`,
`noti_fragment_container`, `delete_all_noti`), telegram, share,
email, update, exit, plus a header with brand/tagline and a live
signal drawable. Drawer item handling itself is in `defpackage`
(`r91` listener), so exact destinations beyond Favourites/Playlists
are inferred from ids, not observed in app code. A `fragment_more`
layout also exists.

TV shell (`TvActivity`, 747 lines — half of it JADX-duplicated
anonymous click listeners): same fragments and overlays, but four
top buttons (Events, Sports, Categories, Favourites — favourites is
a first-class tab here), drawer, refresh button (re-runs current
fragment refresh), and a toggleable search field. Focus-change
listeners on the tab buttons for D-pad navigation. Playlists/IPTV is
an overlay as on phone. Both shells show the startup ad (below) once
per process and call `utils/a.h()` (delayed decoded-string action,
see Data plane).

Events screen shape (from `R.java` strings/ids + `EventsRefreshLayout`
pull-to-refresh wrapper): filter chips All / Live / Today / Tomorrow /
Upcoming / Recent (`chipAll/Live/Today/Tomorrow/Upcoming/Recent`,
strings `events_filter_*`), status/empty/loading states per filter,
event cards with team A/B names and flags, event-type icon row
(`event_type_rv`), category image, live badge/animation
(`live_anim_view`, `R.raw.live`), "hot" label, cricket/football score
fields (`cric_score`, `foot_score`). Sport/competition icon set in
drawables: cricket, football, Premier League, LaLiga, Serie A,
Bundesliga (+2), UCL, UEFA World Cup qualifiers, Copa del Rey,
Championship, Ligue 1, Süper Lig, MLS/USL, King's Cup, DAZN live,
basketball, baseball, tennis, golf, hockey, ice hockey, rugby,
boxing, MMA, WWE, darts, F1, motorsport, netball, Aussie rules,
American football, handball, PUBG. This is a multi-sport events
aggregator, cricket-branded.

Channels/categories: category cards with image + item count
(`cat_image`, `cat_name`, `cat_item_count`); channel items with logo
(`channel_img`, circle-cropped via `CricfyCircleImageView`) and label;
loading/unavailable/no-match strings. Favourites: `fragment_favourites`,
`item_channel`-style rows (exact layout reuse unproven).

Playlists/IPTV (`fragment_playlist`, `dialog_add_playlist`): add
playlist from URL or file (`add_playlist_from_url`,
`pick_playlist_file`), playlist name, and — from ids/strings —
Xtream Codes login fields (`username_input`, `password_input`,
`path_input`, `xtream_connection_title/message`, `xtream_use_http/
https`) plus per-stream advanced fields: `stream_url`, `title_input`,
`ua_input` (User-Agent), `ref_input` (Referer), `origin_input`,
`licence_input` + `drm_type`/`drm_types` array. So user playlists
support M3U URL/file, Xtream, and manually entered streams with
custom headers and DRM licence fields. Parsing/storage is in
`defpackage`; formats beyond these field names are unproven.

Notifications: a notifications screen exists (`noti_fragment_container`,
`noti_card`, `delete_all_noti`, `fragment_more`?) and
`POST_NOTIFICATIONS` is requested. No Firebase Messaging service or
receiver is in the manifest — there is **no FCM**. Notifications are
therefore local/in-app (config-driven announcements are the plausible
source; `message_banner` layout and player `message_txt` exist), or
posted by `defpackage` code. The only notification actually observed
in app code is the floating player's foreground-service notification.

### Data plane (where channel/event data comes from)

No app backend host appears anywhere in the evidence. Census host
shapes from decompiled sources (20 hosts) and from binary strings
(dex/assets/.so) are exclusively: Google/Firebase
(`firebase.google.com`, `app-measurement.com`,
`firebaseinstallations.googleapis.com`,
`firebase-settings.crashlytics.com`, `play.google.com`,
`www.googleadservices.com`, `pagead2.googlesyndication.com`,
`issuetracker.google.com`, `goo.gl`, `g.co`, `google.com`),
ad SDK (`publishers.ad-maven.com`, `local.com` template placeholder),
spec/namespace URIs (`dashif.org`, `whatwg.org`, `aomedia.org`,
`developer.apple.com`), toolchain/issue URLs
(`android.googlesource.com`, `youtrack.jetbrains.com`), a placeholder
(`default.url`), and `gist.github.com` ×2 — whose only example source
is `com.mbridge.msdk.setting.util.b`, i.e. **inside the Mintegral
SDK**, not app code. The gist is not the app's data source as far as
static evidence shows; no app class references gist, Retrofit,
OkHttp, or `HttpURLConnection` by name.

What app code *does* reference is a config object: `y20.n(context).p`
of type `defpackage.nr1`, holding two JSON documents (fields reached
as `nr1.b.b.a` and `nr1.c.b.b` — plausibly remote-fetched vs bundled/
cached) plus a SharedPreferences handle. Observed accessors and key
names (values never in evidence):

- `update_download_url`, `update_auto_download` (Splash update flow)
- `start_ad`, `start_ad_action` (startup ad; value passed through
  `defpackage.uv2.u()` decoder before use)
- `message`, `message_url` (player banner text + click target)
- `support_ad_enabled`, `support_wait_seconds` /
  `supportWaitSeconds` (support-ad gate; default 12 s)
- plus method-only gates whose keys are inside `defpackage`:
  ad-free window checks, edge-policy checks, support URL and
  interval getters (`nr1.x()`, `nr1.y()`).

Firebase Remote Config is present in the build (census fingerprint:
one marker class in `defpackage`; `RemoteConfig`/`remoteConfig`
marker files = 2) but no app class touches it directly — if used, it
is behind `nr1`. Equally, `nr1` could fetch a JSON document from an
endpoint whose URL is embedded encrypted (below) and merely coexist
with Remote Config. Static evidence cannot distinguish these; what
it proves is the *shape*: server-driven key/value config, fetched at
splash (background init before routing; offline panel if no network),
driving update URL, ads, messages and gates.

Payload protection (`utils/a`, 538 lines — the most revealing class):

- `a.c(context, string)`: if the payload is a JSON object with
  `signature` and `data` fields, it verifies an RSA
  `SHA256withRSA` signature over `data` against an embedded RSA
  public key (`a.o()`; key material not reproduced here), then
  decodes `data` with `a.g()`. A JSON array passes through as-is; any
  other string goes through `a.g()` directly. Bad signature →
  `SecurityException`.
- `a.g()`: layered obfuscation decode — Base64, pairwise char swap,
  full reversal, a fixed marker-suffix check (logged as "V2 marker
  not found" on failure), Base64, AES/CBC/PKCS5 decrypt with fixed
  16-byte key and IV literals (values not reproduced), swap/reverse
  again, Base64 cleanup and decode. This is obfuscation-grade, not
  secrecy-grade: anyone with the APK has the key.
- `a.e()`: decodes embedded strings split as two interleaved byte
  arrays held in `defpackage` (`q11`, `om2`): de-interleave,
  affine-permute seeded by the native magic int, rotate/XOR against
  a SHA-256 "entry" digest, GZIP-decompress. `a.h()` uses it at
  startup (Main/Tv `onCreate`) to decode a 58-byte entry and post it
  to the main thread after ~5 s — purpose unknown (toast/notice is
  the plausible shape; the runnable is in `defpackage`).
- Key derivation is bound to identity: `a.l()` derives a "url-key"
  and `a.a()` a "cert-proof" via SHA-256 over (signing-cert digest,
  label, package name, `"7.5"`, `54`, obfuscated constants, and the
  24-byte native seed from `DataStoreBridge.a()`). `a.f()/n()`
  verify every signing certificate against an embedded expected
  proof and the native verifier before any of this runs. Re-signing
  or repackaging the APK breaks the data channel by design.
- `a.m()`: integrity self-check — hashes installed
  `libdatastore_profile.so`, its APK entries for all 4 ABIs,
  `classes*.dex` and `resources.arsc` against embedded digests.

So the data plane, as far as static RE proves: endpoints and payloads
are encrypted/obfuscated at rest, config is fetched at splash,
catalogue payloads (events/channels/sources) are expected as signed
JSON envelopes or encoded strings decoded by `a.c()/a.g()`, and the
whole channel is pinned to the original signing certificate, version
7.5/54, and the native seed. The actual endpoint host(s), the
catalogue schema beyond what the player consumes (below), and whether
Firebase Remote Config or a custom fetch carries it are **unknown**
from this evidence. `assets/dataf` (5 MB) fits the same pattern —
opaque blob, no readable strings, no app-class reference — but its
role (offline catalogue cache? decoy? key material?) is unproven.

Intent/data contracts between screens (observed extras):

- Player/floating/landscape: `sources_json` (JSON array of source
  objects), `event_row_json` (event object), `source_index`,
  `title`, `event_key`, `related_context_json`, `start_fullscreen`,
  `count_external_ad_after_start`; legacy alternates `links` +
  `position`. Source objects carry at least `name`, `link`, `loop`
  (player reads these directly); event objects carry `eventName`,
  `links`, and a `source_chooser` sub-object with `current_key`
  (related-content context).
- Web: `url`, `title`, `is_support_ad`, `wait_seconds`/`seconds`;
  result extras `support_completed`, `support_closed_early`.
- Support: `app.cricfy.tv.extra.NEW_SUPPORT_ATTEMPT`,
  `.SUPPORT_COMPLETED`, `.SUPPORT_LINK_FALLBACK`.
- Fragment arguments: `mode` (`sports`/`category`), `category`
  (JSON), `current_event_key`, `related_context_json`,
  `arg_ad`/`arg_action` (startup ad).

Storage observed in app code: SharedPreferences file
`DataPreferences` with keys `is_tv` (bool), `video_setting` (bool —
caps video track selection, see Player), `floatings` (int — max
simultaneous floating windows, default 1); a second preferences
handle inside `nr1` with `support_ad_clicked` (bool). Favourites,
playlists, notification inbox and config cache storage are in
`defpackage` — mechanism (prefs vs DataStore vs files) unknown.
`allowBackup=false` and data-extraction rules are set, so none of it
is cloud-backed-up by default.

### Player stack

Engine: AndroidX Media3 ExoPlayer. `PlayerActivity` and
`FloatingPlayer` both use `androidx.media3.ui.PlayerView`; the player
instance, track selector and media-source factory are `defpackage`
types (`wj0`, `ba0`, `xe3`), consistent with R8 flattening Media3
impls. Census markers confirm HLS, DASH, RTSP and SmoothStreaming
media-source factories plus `PlayerView`, `DefaultTimeBar`,
`SubtitleView`, `AspectRatioFrameLayout` in the build. Constants
borrowed from Mintegral's bundled ExoPlayer2
(`com.mbridge.msdk.playercommon.exoplayer2.*` — `C.TIME_UNSET`,
`DefaultLoadControl`, `AdaptiveTrackSelection`, `TtmlNode`) appear in
app code; that is R8 constant/class sharing with the ad SDK's player,
not a second app player. `TtmlNode.ANONYMOUS_REGION_ID` (empty
string) is used as the app's empty-string constant throughout —
a fingerprint of aggressive R8 string/constant deduplication.

Source handling: each source JSON object becomes a `defpackage.wd2`
descriptor. Two paths: directly playable (`wd2.l(url)` scheme check →
build player via `xe3.n()/xe3.o()` media source) or needing async
resolution (`wd2.n()` true → `defpackage.de2.x()` resolver with
cancellable handle, result then played). What the resolver does —
redirect following, header injection, page extraction, DRM licence
fetch — is inside `defpackage` and **unknown**; its existence proves
some sources are not plain stream URLs. Scheme allowlist in app code:
http, https, rtsp, rtspt, file, content. Cleartext http is permitted
app-wide (`usesCleartextTraffic=true`).

Features observed in `PlayerActivity` (1,589 lines):

- Multiple sources per event/channel as selectable "Link N" chips
  (name from source `name`), in a horizontal strip under the player
  (portrait) or inside the controller (fullscreen/landscape), plus a
  `dialog_links` list dialog with logo/quality badge/subtitle rows
  (`link_context_logo`, `link_quality_badge`, `link_subtitle`).
- Automatic source failover: on playback error, advance to the next
  source (wrapping), at most `sources-1` times, with the counter
  reset after 30 s of successful playback; a 9 s/30 s watchdog
  (`h0()`) also triggers failover checks. Same logic in the floating
  player. Error UI offers Retry and Choose Source (when >1 source).
- Custom controls: back, settings, mute/unmute, lock/unlock controls,
  resize/adjust, fullscreen toggle, PiP button, play/pause, related
  button; controller auto-hide 5 s; keep-screen-on while playing.
  Resize modes from strings: fit / stretch / zoom
  (`player_resize_*`, `mode_fit`/`mode_fill` drawables, adjust
  width/height ids). Track-selection dialog layouts exist
  (`track_selection_dialog`, audio/video tabs, `exo_track_*` strings)
  and a playback-speed array — quality/audio/subtitle selection is
  the standard Media3 settings surface; exact wiring is in
  `defpackage` (`dp1` click handler, `p10` controller binder).
- `video_setting` preference caps track selection: in the floating
  player it sets max video size 1279×719 with size-cap enforcement;
  in `PlayerActivity` it is passed to the track-selector builder
  (`xv.j0`) together with two ints (plausibly width/height caps).
  A `dialog_video_set` layout and `force_low` id suggest a
  "force low quality" setting. Default off.
- Fullscreen: height-expand + sensor-landscape orientation handling
  (orientation listener on phones <600 dp), immersive system bars,
  display-cutout mode, insets handling split at API 35. Inline
  (portrait) player height is a fixed dimen (`_170sdp`).
- PiP: `supportsPictureInPicture=true`; 16:9 aspect; auto-enters on
  user-leave-hint while playing/buffering; controller hidden in PiP.
- MediaSession `CricfyPlayer` with title metadata and play/pause/stop
  actions (518) — lock-screen/Bluetooth controls; no media
  notification observed for the main player.
- Related content below the player (`lh1` fragment: related channels
  / related events, loading/empty states, popup variant
  `popup_player_related`), keyed by `event_key` +
  `related_context_json`.
- Config message banner (`message_txt`, marquee via
  `Utf8SafeTextView` selected-state) with optional click-through URL
  from config `message`/`message_url`.
- Edge-policy wait: a special event key (`__edge_policy_wait__`)
  swaps in a locally generated source list (`mk.g()`) and shows
  "Channel not available!" on failure; `dialog_edge_policy_notice`,
  `R.raw.edge_policy_wait`, countdown/progress-segment ids and
  `edge_policy_*` strings indicate a timed notice interstitial
  before some content. Mechanism/purpose beyond that is unknown.
- Loop flag per source (`loop` in source JSON → repeat-one).
- Position/play-state save-and-restore across stop/start and
  configuration change; generation counters guard async callbacks.

External playback: `ExternalPlaybackActivity` is exported for VIEW
intents (`video/*`, mpegurl MIME types; http/https/rtsp/rtspt/file/
content schemes) — the app registers itself as a system video
player. It validates the scheme, then hands URI + MIME type +
grant-read flag to a background task (`defpackage.rk0`); the
resulting flow (presumably into `PlayerActivity`, possibly via the
ad gate — `count_external_ad_after_start` exists) is in `defpackage`.
`LandscapeActivity` is a trampoline that forwards the standard
player extras with `start_fullscreen=true`, or toasts "No stream to
play."

Floating player (`FloatingPlayer` service, 777 lines): foreground
service (mediaPlayback type, notification channel
`floating_player_channel`, id 1001, "Floating Player / Player is
running in the background") hosting **multiple simultaneous**
overlay windows (`floatings` preference, `multi_floatings` array,
`dialog_floating_player`): each 250×160 dp, `TYPE_APPLICATION_OVERLAY`
(2038) on API 26+, draggable (touch listener), random initial
position, own ExoPlayer instance, close / expand-to-fullscreen /
mute / play / pause controls, same source-failover and resolver path
as the main player, audio-focus request (media usage). Expanding
reopens `PlayerActivity` with the same extras. Requires overlay
permission (`Settings.canDrawOverlays` checked; stops itself without
it). When the window cap is reached, the oldest window is reused for
the new stream.

DRM: `drm_types` array, `drm_type`/`licence_url` strings and a
licence input in the playlist dialog prove DRM fields exist in the
data model (Widevine licence URL shape). No DRM code is visible in
app classes; licence handling, if any, is in `defpackage`/`xe3`.
No bypass detail is present in the evidence and none is reported.

Headers/referer: the playlist form's UA/Referer/Origin inputs prove
per-source custom headers are supported for user-added streams.
Whether catalogue sources carry headers (inside `wd2`/resolver) is
unknown from the subset.

### Ads / analytics / remote config / update mechanism

Ad stack, layered:

1. **Mintegral** (`com.mbridge.msdk`, 1,795 classes — 28% of the
   dex): reward video, interstitial/common activities, native
   templates in assets, its own ExoPlayer2 fork for ad video, its
   own OkHttp. IronSource revenue-params entity present (mediation
   reporting shape). This is the dominant SDK by size.
2. **AdMaven**: `com.admaven.ads.APP_ID` meta-data (value redacted),
   host shape `publishers.ad-maven.com/api`, marker class in
   `defpackage`. AdMaven is a pop/push-style network; integration
   depth beyond the app-id is in `defpackage`.
3. **AdMob — dead/absent (round-2 verdict)**: no
   `APPLICATION_ID` meta-data, no `MobileAds.initialize`, no ad-load
   calls, no ad-unit-id shape, zero classes in the `ads_admob`
   cluster. The round-1 marker/host shapes are residual or mediation
   code inside other SDKs, not a live ad source.
4. **House/startup ad**: config keys `start_ad` / `start_ad_action`
   (decoded via `uv2.u()`) shown once per process as a full-screen
   fragment (`fragment_ad`, `startup_ad` tag) over Main/Tv. Content
   is server-driven (image/link/action shape); exact format unknown.
5. **Support ad** (the distinctive flow): `SupportActivity` offers
   "watch an ad / stay on the page N seconds → ad-free streaming for
   next H hours" (defaults N=12 s, H from config; strings
   `support_sdk_*`). Two modes: SDK fullscreen ad via the ad gate
   (`defpackage.hw2`, placement `"support"`), or fallback link mode
   opening a config URL in `SupportBrowserActivity` (Custom Tab with
   share disabled, URL-bar hiding) or `WebActivity`, with a wait
   timer; closing early shows a non-cancellable error dialog with
   re-open. Completion sets `support_ad_clicked`, calls
   `nr1.r()` (starts the ad-free window) and returns to Main/Tv.
   The same ad gate (`hw2`) wraps player start (placement
   `"external"`) and Main/Tv resume — i.e. interstitials before
   playback unless inside the ad-free window. Gate logic, frequency
   caps and network choice are in `defpackage`.
6. Banner shapes: `banner_img/banner_web/banner_layout`, `adv/
   adv_container`, `item_banner`, `videoAdContainer` ids — banner/
   native placements exist in layouts; assignment unknown.

Analytics/crash: Firebase Analytics (initialised in
`ProApplication.onCreate`, failures swallowed), Crashlytics,
Installations, Sessions, datatransport CCT backend;
`app-measurement.com` host shapes; ad-id collection and ad
personalisation meta-data present (values redacted, so on/off is
unknown). `ProApplication` also trims image caches on memory
pressure (Glide-shaped cache API in `defpackage`; `glide_custom_view_
target_tag` id confirms Glide).

Update mechanism (`SplashActivity` + `defpackage.zn2` downloader +
`fragment_update`): config-driven. If config says an update exists
(version comparison in `defpackage`; census markers `versionCode`
×13, `.apk` ×3, update-like app class = `SplashActivity`), the splash
shows an update card (Download → progress MB/% → Install). Download
URL from config `update_download_url` (http or https, userinfo
rejected); `update_auto_download` config can start the download
automatically on resume. Install goes through `FileProvider` URI
with `ACTION_VIEW` + APK MIME type (or legacy `INSTALL_PACKAGE`),
after checking `canRequestPackageInstalls()` on API 26+ and
deep-linking to settings if needed. Before install, a background
task (`hp1`) runs with the downloaded file and an expected size —
and `SplashActivity` contains SHA-256 signing-certificate digest
helpers (`A()`/`x()`), so the updater verifies the downloaded APK's
signer against the current app's before offering install (exact
comparison is in `defpackage`). "Update later" string exists, so
the prompt is dismissible at least sometimes; forced-vs-optional is
config/`defpackage` territory. This is a full self-update channel
outside any store, consistent with `REQUEST_INSTALL_PACKAGES`.

Web/support screens: `WebActivity` is a general in-app browser —
JavaScript on, DOM storage on, multiple windows on, JS-can-open-
windows on, mixed content **always allowed** (mode 0), hard-coded
mobile Chrome user-agent (Pixel 3 XL / Chrome 122 shape), popup
WebView handling, `intent://` links resolved to external apps with
`browser_fallback_url` support, share-link action, support-ad wait
timer with early-close result. `SupportBrowserActivity` is the
external-browser variant (Custom Tabs preferred, share disabled).
Drawer ids add telegram/email/share destinations (exact targets are
config/`defpackage`; no telegram host in census shapes, so the link
is not hard-coded plaintext).

### Security & privacy surface

- Transport: `usesCleartextTraffic=true` app-wide; WebView mixed
  content always allowed; update URL may be http. Stream and config
  traffic can be plaintext by design (typical for this app class,
  still a real exposure: config/update integrity then rests on the
  RSA envelope and signer check, which is presumably why they exist).
- Anti-tamper is unusually thorough for the category: cert pinning
  of its own data channel, native seed + magic, `.so`/dex/arsc hash
  self-check, version-bound key derivation, disguised native lib
  name, encrypted endpoints/strings, resource-name obfuscation.
  It protects the operator's config/catalogue channel and update
  path from repackaging, not the user.
- Crypto weakness: payload decode (`a.g()`) uses fixed key/IV
  literals in the APK — obfuscation only. The RSA signature on
  config envelopes is the actual authenticity control (private key
  server-side, not in evidence).
- Exported surface is small: splash, external-playback VIEW handler
  (scheme-allowlisted), profile installer. FileProvider not
  exported, grant-uri only. Dynamic-receiver permission is
  signature-level.
- Permissions are restrained for the category (no location/storage/
  contacts), but `SYSTEM_ALERT_WINDOW` (overlay over other apps),
  `REQUEST_INSTALL_PACKAGES` (install arbitrary APKs the config
  points to), `POST_NOTIFICATIONS`, `WAKE_LOCK` and foreground
  media service are the trust-relevant ones. A compromised config
  channel could push an update APK — mitigated by the signer check
  if it is enforced as the helpers suggest.
- Privacy: Firebase Analytics + Crashlytics + ad-id meta-data +
  Mintegral/AdMaven SDKs. What the ad SDKs collect is their standard
  behaviour, not auditable from this subset. No account system is
  visible anywhere (no login activity; `login_ly` id exists in some
  layout — possibly Xtream login; unproven).
- `allowBackup=false`; data-extraction rules present.

## Inferred

Each inference is tied to the evidence above; none is observed
directly.

1. **Catalogue is server-driven and encrypted in transit/at rest.**
   Splash blocks routing on a background init fetch with an offline
   fallback; config keys drive update/ads/messages; payload decoder
   `a.c()` accepts signed envelopes; no catalogue data is readable
   in the APK; `assets/dataf` is opaque. The events/channels/sources
   JSON almost certainly arrives through the same channel as config
   (or a sibling fetch in `defpackage`), decoded by `a.c()/a.g()`.
2. **`nr1` merges at least two config sources** (two JSON documents
   + preferences; support wait read with primary/fallback key
   spellings across both). Plausible pairings: Remote Config +
   fetched JSON, or fetched JSON + bundled defaults. Which is
   unknown.
3. **Ad gate (`hw2`) is a frequency-capped interstitial manager**
   keyed to the support-ad ad-free window: placements observed
   (`support`, `external`), preload on resume, show-before-playback,
   suppression inside the window (`nr1.m()/z()/a()` checks in
   `PlayerActivity`). Network selection (Mintegral vs AdMaven vs
   house) is inside it.
4. **`de2.x()` resolver** turns some source descriptors into playable
   URLs asynchronously — redirect/header/licence handling at
   minimum. Its existence plus per-source UA/Referer/Origin/licence
   fields implies sources are richer than bare URLs.
5. **`assets/dataf`** is a 28-entry ZIP container with
   high-entropy (compressed/encrypted) payload and no by-name code
   reference — plausibly an encrypted offline catalogue/fallback or
   key/config material read via a constructed name or native code,
   or decoy bulk; `size-padding.dat` is confirmed all-zero padding.
   Together they are ~10 MB of the 20 MB APK — the APK is
   deliberately fat.
6. **`res/DJ.mp4`** is the splash/loading video (splash has an
   animation area; `R.raw.loading_anim` exists). Mapping unproven
   because resource file names are obfuscated.
7. **Notifications are config announcements**, not push: no FCM in
   manifest, but an inbox UI + delete-all + message banner exist.
8. **Events data includes live scores/status** (score fields, live/
   finished filters, refresh layout, category descriptions) — a
   fixtures feed with status, refreshed client-side; cadence and
   source unknown.
9. **The app is a rebrandable template shape**: `ProApplication`
   name, generic config keys, house-ad slots and signer-bound
   config are consistent with a white-label IPTV/events app
   configured per operator. (Shape inference only.)

## Unknown

Revised after round 2. First, what round 2 settled (formerly listed
here as unknown): REA `open_binary`/`inspect_artifact` coverage (both
now succeed, §b); the exact JADX failure census (83 classes, §a);
`size-padding.dat` contents (all zero bytes, §d); `dataf` shape (ZIP
container, 28 entries, high-entropy payload, §d); AdMob status
(dead/absent, §h); native library inventory and exports (§f);
defpackage subsystem sizes as far as fingerprinting reaches (§c).

What static RE of this evidence still cannot establish, and why:

- **Live endpoint host(s) for config/catalogue/update, and stream
  sources themselves.** Endpoints are embedded encrypted in
  `defpackage` and payloads arrive through the signed/encrypted
  config channel; no app backend host exists in plaintext anywhere
  in the APK. Whether Firebase Remote Config carries any of it is
  likewise unproven. Providers, URL shapes, per-source header/DRM
  requirements and resolver (`de2`) behaviour are inside that
  channel and inside `defpackage`. This is a boundary of the
  evidence (and of this report's redaction rules), not a gap a
  deeper static pass of the same kind closes.
- **Runtime config values**: update URL/version policy, ad
  URLs/actions, support wait/interval in production, message text,
  gate thresholds. Envelope *structure* is now censused (§e);
  values and keys are withheld by the redaction boundary and, for
  server-side values, simply not in the APK.
- **`assets/dataf` entry names and contents.** The container shape
  is known (§d); the census did not parse its central directory,
  and no code references it by name, so what the 28 entries hold —
  and whether anything reads them at runtime — is unknown.
- **The 3,417 `defpackage` classes in the `other` cluster** (§c):
  fragment internals (events/channels/favourites/playlists/more/
  update/ad), drawer destinations, search semantics, favourites/
  playlist persistence format, Xtream/M3U parsing details beyond
  marker vocabulary, ad-gate frequency logic, notification
  generation, edge-policy purpose. R8 stripped the names and the
  fingerprint vocabulary is sparse, so most app logic cannot be
  assigned to a subsystem from static markers alone.
- AdMaven integration depth beyond its 5-class cluster and app-id;
  Mintegral placements actually enabled; analytics/ad-id collection
  on/off (meta-data values redacted); which Firebase projects back
  it (ids redacted/absent).
- Forced vs optional update in production; update signer-check
  enforcement point; exact role of `res/5g.json`, `res/sR.xml`,
  `res/DJ.mp4` mapping.
- Runtime behaviour generally: first-run permission prompts, actual
  ad frequency, playback success rates, TV focus behaviour. The APK
  was never executed; the 83-class JADX failure census (§a) bounds
  which method bodies may be mis-decompiled.
- Provenance beyond the download site: who operates the config
  channel, and the relationship between site, signer ("Alex
  Developer") and app brand. Nothing in the APK identifies the
  operator.

## Deep RE round 2

Method: CI run **50012411321** (SUCCESS, head `25fb13a`, artifact
`cricfy-re-3`, downloaded as `cricfy-re-evidence2/`). Same target APK
(SHA-256 unchanged), same redaction boundary (structure/shape only —
no URLs, keys, tokens, or decrypted values). One JADX attempt
(`--show-bad-code --no-debug-info`, 4 threads, 6 GB heap) plus a
scripted deep census over the decompiled tree, the APK zip, and the
manifest (`deep/deep-census.md` / `deep-census.json`,
`deep/defpackage-mapping.json`, `deep/jadx-run.json`), and a re-run
of the REA MCP calls (`rea/rea-status.json`, `rea/mcp-call-*.json`).
The APK was not executed. Findings are labelled Observed / Inferred /
Unknown within each subsection.

### (a) JADX failure census — bounded partial, exactly counted

Observed: 1 attempt, exit code **3**, 6,307 Java files, manifest
present; log ends "finished with errors, count: **55**". The failure
census is exact: **83 classes** carry method-not-decompiled (33) or
decompiled-incorrectly (50) markers — 62 in `defpackage`, the rest in
AndroidX (RecyclerView, GridLayoutManager, CoordinatorLayout,
media3 `AspectRatioFrameLayout`, GMS measurement) and Mintegral
packages (its ExoPlayer2 fork, OkHttp fork, foundation tools).
906 files carry JADX warnings, 33 carry errors. Inferred: this is a
bounded partial decompile — class/method inventory is complete, and
the 83 named classes (listed in `deep-census.json`) are precisely
where method bodies cannot be trusted; everything else decompiled
cleanly or with warnings only. That bounds, rather than merely
qualifies, the round-1 caveat about `defpackage` detail.

### (b) REA coverage — round-1 argument failures fixed

Observed: `rea_ok: true`. All five MCP calls now succeed:
`inspect_android_package`, `inspect_apk_signature` and
`search_android_classes` (as in round 1), plus the two that failed
in round 1 — `open_binary` (first variant rejected for an invalid
architecture argument; retry with path only succeeded) and
`inspect_artifact` (succeeded with `artifact_limits` as an object).
The `mcp-call-*.json` files contain the evidence records
(`inspect_artifact` and the Android calls carry `evidence_id`
records; `open_binary` returns a short result record). Inferred:
round-1's failures were argument-filling in the harness, not target
resistance; REA coverage of this APK is now complete for the calls
attempted. Inventory claims in this report still rest on the
censuses, which are more detailed.

### (c) `defpackage` subsystem clustering — heuristic, mostly unassigned

Method: weighted substring fingerprints (API names, MIME types,
protocol field names) over decompiled source, threshold 3; per-class
assignment in `defpackage-mapping.json`. Of 4,272 decompiled
`defpackage` classes, clustering confidence is: none 3,300, low 659,
below-threshold 117, medium 105, high 91. Assigned subsystems:

| subsystem | classes | | subsystem | classes |
|---|---:|---|---|---:|
| other (unassigned) | 3,417 | | network | 18 |
| ads_mintegral | 559 | | crypto_config | 15 |
| ui | 107 | | webview | 10 |
| player_media3 | 73 | | playlist_xtream_m3u | 6 |
| firebase_analytics | 28 | | json | 6 |
| storage_datastore | 26 | | ads_admaven | 5 |
|  |  | | update | 2 |
|  |  | | ads_admob | 0 |

Representatives corroborate round-1 call-site reading (ui: `ii0`,
`gr1`, `rr`, `lh1`, `ll0` — the fragments; player: `xe3`, `dp1`;
crypto_config: `de2`, `uv2`; update: `hp1`). Honest limit, stated
plainly: **this is a heuristic map, not a recovered architecture.**
80% of `defpackage` sits in `other` because R8 stripped names and
most app classes expose too few fingerprint strings to classify.
The counts prove where recognisable library/SDK mass lives
(Mintegral glue, Media3 impls, Firebase, DataStore); they do not
prove the size or boundaries of the app's own feature logic, which
is inside the 3,417. Do not read `ui: 107` as "the UI layer is 107
classes".

### (d) Opaque assets — padding confirmed, `dataf` is a ZIP container

Observed (entropy / magic / reference census over all 22 assets):

| asset | size | entropy | shape |
|---|---:|---:|---|
| `assets/.profile/size-padding.dat` | 5,242,880 B | 0.0 | **all zero bytes** — zero padding |
| `assets/dataf` | 5,029,775 B | 7.9954 | ZIP container, high-entropy payload |
| `assets/.profile/cache.dat` | 137 B | 6.5047 | structured binary |

`size-padding.dat`: zero-byte ratio 1.0, one distinct byte value —
the round-1 "opaque padding" is now simply confirmed zero padding
(APK size inflation, nothing hidden in it).

`dataf`: near-maximal entropy, incompressible (zlib sample ratio
0.99), all 256 byte values present. Its magic hits are **not**
incidental: a ZIP local-file header sits at offset 0 and an
end-of-central-directory record occupies the final 22 bytes,
declaring **28 entries** (28 local-header signatures found in
total). The `json_object_start` pattern hits (88) inside the payload
are incidental byte patterns in high-entropy data. So the shape is
a ZIP container whose entry payloads are compressed and/or
encrypted. No code references the name `dataf` as an asset literal (round 3
§k: substring hits are inside unrelated identifiers). Entry names
were unknown in round 2; round 3 §k identifies the bundle. `cache.dat` (137 B, mid entropy, one code
reference in `defpackage.b60`) is structured binary, plausibly a
profile/cache record; contents unknown.

### (e) Config envelope structure

Observed, structure only: algorithm literals across the tree are
AES/CBC/PKCS5 (and PKCS7 spelling variants), AES/GCM/NoPadding,
AES/CTR/NoPadding (Mintegral's cipher), RSA `KeyFactory`,
HmacSHA256, and SHA-256/384/1 digests. Exactly **1 class** performs
signature verification (`app.cricfy.tv.utils.a`, the round-1
envelope verifier; no `initSign` anywhere — signing is server-side),
**8 classes** touch signing-certificate binding (`utils/a`,
`SplashActivity`, and six `defpackage` classes including `de2` and
`hp1`), and **0 classes** declare both `signature` and `data` as
fields — the envelope is parsed as generic JSON, not a typed model.
481 distinct JSON field names appear across the tree. Inferred:
consistent with round 1 — one RSA-signed envelope entry point,
cert/version-bound key derivation spread across the config, resolver
and update paths. Values, keys and endpoints remain withheld by
boundary (and server-side values are not in the APK at all).

### (f) Native libraries

Observed: exactly two library names × 4 ABIs, nothing else native.
`libdatastore_profile.so` exports only `JNI_OnLoad` on every ABI —
dynamic registration, i.e. the app-owned disguised verifier/seed
library of round 1. `libdatastore_shared_counter.so` exports the
four genuine AndroidX DataStore `NativeSharedCounter` JNI symbols.
7 Java native declarations exist; `loadLibrary` is called for both
names (`datastore_profile` from `DataStoreBridge`,
`datastore_shared_counter` from two `defpackage` classes — so
DataStore storage is plausibly real, corroborated by the 26-class
storage_datastore cluster in §c). Census gap, noted not filled: the
deep census's ELF parser errored on the 64-bit ABIs
(`IndexError`), leaving their sizes/exports null there; the
round-2 bundle's `census.json` (readelf) covers them — profile
7,952 B (arm64) / 8,584 B (x86_64), shared-counter 7,112 B /
6,224 B, same export shapes. No FFmpeg, no bundled Widevine CDM, no
ad-SDK `.so`.

### (g) Player internals

Observed: the `androidx.media3.*` packages are thin shells (11
classes: ui ×5, exoplayer, dash, hls, image, rtsp,
smoothstreaming ×1 each) with the real implementation in the
73-class `player_media3` defpackage cluster (§c). HLS, DASH, RTSP
and SmoothStreaming media-source factories are all present and
referenced from `defpackage` (e.g. `u80` touches HLS/DASH/RTSP).
10 classes carry player error/state callbacks — but all 10 are
inside Mintegral's bundled ExoPlayer2, so they evidence the ad
player, not app failover; app failover remains as observed in round
1 from `PlayerActivity`/`FloatingPlayer` themselves. PiP entry is in
`PlayerActivity` (params helper in `defpackage.ao0`). DRM
session-manager references exist (24 files, including the Media3
HLS/DASH/SmoothStreaming factories), but Widevine/PlayReady/
ClearKey name hits are mostly Mintegral's ExoPlayer2 — DRM *shape*
is present in the data model and factories; no app-side licence
flow is proven, and none is reported. Subtitle surface: WebVTT and
SSA decoder names present (again largely Mintegral's text module;
one `defpackage` SSA reference), `SubtitleView` in the UI shell.
Playback-speed (2 files), resize modes (6 files), media session
(`PlayerActivity` + `defpackage.pp1`) all confirmed. Inferred:
round-1 player reading stands; round 2 adds protocol breadth
(RTSP/SmoothStreaming factories are real, not just census markers)
and locates the implementation mass.

### (h) Ads, playlist/update clusters, surfaces

Observed: Mintegral is 1,795 package classes plus a 559-class
`defpackage` cluster — by far the largest single subsystem in the
app. AdMaven cluster is 5 classes (app-id meta-data present).
**AdMob verdict: dead/absent** — no `APPLICATION_ID` meta-data, no
`MobileAds.initialize`, no ad-load calls, no ad-unit-id shape,
`ads_admob` cluster 0; any AdMob-shaped marker is residual/mediation
code inside other SDKs. Playlist cluster is 6 classes, two at high
confidence with real M3U vocabulary (`EXTM3U`, `EXTINF`,
`EXTVLCOPT`, `tvg-logo`, `group-title` in `defpackage.yr`/`hx0`) —
the M3U parser is genuinely in `defpackage`, as round 1 inferred
from the UI. Update cluster is 2 classes (`hp1`, `lu0`). Surfaces
re-confirmed exactly: WebView JavaScript enabled with literal
`true` ×11, mixed-content mode `0` (always allow) ×7, cleartext
traffic allowed app-wide; exported components are only
`SplashActivity`, `ExternalPlaybackActivity`, and AndroidX
`ProfileInstallReceiver`.

Round-2 net effect: the failure bounds are now exact (§a), REA
coverage is complete (§b), the padding asset is settled and `dataf`
has a container shape (§d), AdMob is closed (§h), and the
`defpackage` map is honest about its own limits (§c). The core
unknowns — live hosts, stream sources, config values, `dataf`
contents, the 3,417 unassigned classes, operator identity — remain
unknown for the reasons given in Unknown above; none of them is
closable by another static pass of this kind.


## Deep RE round 3

Method: CI runs **50042397077** (SUCCESS, head `87cf860`; REA-deep leg
failed on a script SyntaxError, all other legs produced evidence) and
**50043106447** (SUCCESS, head `5349df7`, fix round: rea_deep syntax,
ELF64 section-header format, baksmali default-package path, Ghidra
Java-exception handling — every round-3 leg produced evidence).
Tools on CI: REA 7.2.0 + JADX (as before), CFR 0.152, baksmali 3.0.9
(pin-by-version, computed SHA-256 recorded in artifact), Ghidra
11.4.2 (published SHA-256 verified, JDK 21). Same APK hash, same
redaction boundary. APK not executed.

### (i) `defpackage` clustering v2 — 855 → 3,199 assigned, mostly propagated

Observed: expanded fingerprints + named-package anchors (392 seeds)
plus label propagation over a 4,272-node / 24,215-edge reference graph
(static-call, cast, new, type, extends edges) assigns **3,199 /
4,272** (round 2: 855; delta +2,344 is coverage gained, not a
like-for-like re-measurement). Tiers: high 166, medium 226, low 85,
**propagated 2,722**, unassigned **1,073**. By subsystem:
ads_mintegral 2,555 (2,309 propagated), player_media3 358, ui 159,
crypto_config 32, network 24, storage 29, webview 10, firebase 8,
playlist 8, admaven 5, update 2. Honest reading: the Mintegral
number is graph-adjacent mass (its glue touches everything; max node
degree 819), not proof 2,555 classes are ad logic. High+medium tiers
(392) are the defensible core; propagated labels are neighbourhood
inference. The app's own feature logic remains largely inside
ui/player/crypto clusters plus the 1,073 unassigned.

### (j) JADX-failed classes — all 83 recovered at smali level

Observed: 83 failed (63 defpackage; subsystem guess: Mintegral 39,
other 25, player 7, ui 3, storage 3, network 2, zip/asset 2,
playlist 1, crypto 1). CFR 0.152 recovered **0** — expected, CFR
reads JVM bytecode, not dex (attempt recorded honestly). Baksmali
3.0.9 disassembled the single dex (8,141 class_defs, 59,507
method_ids, 47,635 string_ids — **not multidex**) and **all 83/83
failed classes were found** (1,854 methods, 3,044 const-strings;
smali subsystem census: other 49, Mintegral 11, player 5, ui 5,
storage 3, network/zip 2 each, firebase 2, playlist/crypto/admaven/
json 1 each). So no class is now a black box below smali level;
method bodies exist as bytecode even where JADX failed.

### (k) `assets/dataf` solved in shape — an unrelated MEMU emulator bundle

Observed (central-directory census, contents not extracted): 28
entries, 15,774,799 B uncompressed / 5,022,817 B compressed, deflate
22 + stored 6, **no encryption flag on any entry**. Entry names are
plainly a `dataf/memu_run_time/MEMU/run_time/` tree: `memu-fb`,
`memu-sdl`, `memu-x`, `memu-win.exe`, `memu-sdl.exe`, `SDL3.dll`,
`libSDL3.so` (twice, identical size), `portaudio_x64.dll`, ROMs
(`sdx-type07.rom`, `mfx.rom`, `boot-type07.rom`, `pascal0/1.rom`,
`CFX-II.rom`), `.mtx` tape images, `memu.cfg`. That is the MEMU
Memotech MTX emulator runtime for desktop platforms — **not** stream
config, not Android code, and nothing in the app plausibly executes
Windows/Linux binaries. Verdict: payload-shaped but functionally
decoy/bloat (or a build-machine artefact swept into assets);
`size-padding.dat` re-confirmed 5 MiB all-zero. Correction to round
2: the 10 `dataf` substring hits are inside unrelated identifiers;
no exact `dataf` asset-open literal is proven. Candidate readers by
pattern only: `defpackage.v81` (non-literal asset open + Zip/GZIP
streams) and a Mintegral file class. Who reads it, if anyone, remains
unknown — but its contents are no longer an unknown that matters.

### (l) Native verifier — JNI table recovered by Ghidra

Observed (Ghidra 11.4.2 headless, arm64 + arm32 + shared-counter):
`libdatastore_profile.so` is tiny (22 functions arm64, 14 arm32),
exports only `JNI_OnLoad`, imports only 5 libc symbols
(`__cxa_atexit/finalize`, `__register_atfork`, `memset`, `strlen`) —
no file-I/O, network, or digest imports at all. The
`JNINativeMethod` table was recovered (high confidence, both ABIs):
**`d() -> byte[]`, `e() -> int`, `f(byte[], String, String, int) ->
boolean`**, with 1 RegisterNatives vtable-call candidate each.
SHA-256 K-constant prefix is present in `.rodata` (both ABIs); no
AES/TEA/MD5/CRC constants. Inferred shape: a seed provider (`d`),
a version/state int (`e`), and a verify predicate (`f`: bytes + two
strings + int) with a self-contained SHA-256 — consistent with
cert/config binding done in native code, inputs supplied from Java.
Hash-flow caller census is empty because there are no digest imports
to call: the hashing is internal. No bypass detail is reported.
`libdatastore_shared_counter.so` confirmed genuine AndroidX (41
functions, static `Java_*` exports, mmap/file callers, stack canary;
profile lib has no canary, no BIND_NOW, RELRO partial, NX on).
Round-2 ELF64 parser bug root-caused (section format string) and
fixed; 64-bit census now complete.

### (m) Config / player / ads / network depth

Observed: 17 config/catalogue candidate classes (top `defpackage.de2`
— crypto+JSON+network+cert-binding, AES/CBC + SHA-256, JSON field
names include `link_key`, `playback_key`, `request_type`,
`request_body`, `stream_url` shapes — names only); crypto+JSON+
network co-occurrence in only 4 classes. Cert-binding touches 30
classes. Update: 304 update-touching classes, install-permission
evidence in Splash + `hp1`; **forced-vs-optional still not decidable**
(no cancelable-flag literals in update classes). Player: 358-class
Media3 cluster, header field names Referer/Origin/User-Agent/Cookie
present, DRM session-manager shape in 24 files (mostly Mintegral
ExoPlayer2; no app licence flow proven), PiP in PlayerActivity,
ExternalPlayback contract = VIEW/BROWSABLE, http/https/rtsp/rtspt/
file/content, `video/*` + mpegurl MIME. Ads/network: **no JS bridge
interfaces at all** (0 `addJavascriptInterface`), WebView JS on ×11,
mixed-content always ×7, file-access flags mixed true/false across
SDKs; OkHttp interceptor-touching classes 0 (app networking is not
OkHttp-interceptor shaped), Retrofit absent, TLS pinning evidence
present (CertificatePinner/pin shape, values withheld) inside SDK
code, cleartext allowed, no network-security-config. Firebase:
analytics + Crashlytics + remote-config key names present
(`dma_consent_settings`, `gmp_app_id` shapes), project ids withheld.
Screens: 157 layouts, 33 activity/fragment classes, drawer =
Network Stream / Playlists / Cric Score / Foot Score / Floating
Player / Enable Low Quality / Copyright / Telegram / Contact /
Update App / Share / Exit; dialogs: add-playlist, edge-policy,
error, floating-player, links, ns, video-set.

### (n) REA deep tools

Observed: 288 tools advertised, 26/26 calls ok (evidence ids in
artifact): `inspect_android_jni_bindings` whole-APK, class inspect +
reference trace for 12 key `app.cricfy.*` classes (PlayerActivity 129
members/61 methods; FloatingPlayer 13 referrers; Splash 15; utils.a
17 members/6 referrers), 1 method structural summary. Honest gap:
the JNI-bindings summary extraction returned zero declarations —
either the server summary shape or our parser missed them; Ghidra
§l is the JNI evidence of record. REA coverage is otherwise complete
for advertised Android tools.

Round-3 net effect: assignment coverage 855→3,199 (tiered honestly),
failed classes 83/83 at smali, `dataf` identified as emulator bloat,
native verifier's JNI contract recovered, JS-bridge absence and
pinning presence established. Still unknown: live hosts/stream
sources/config values (encrypted channel), 1,073 unassigned classes'
exact roles, forced-update enforcement, runtime behaviour (never
executed), operator identity. None is closable by more static passes
of this kind; runtime observation would be the next evidence type.

## Feature matrix for the desktop clone

Mapping to existing CricDesk screens (Home/Live, Fixtures, Channels,
Favourites, Search, Settings, HLS player, M3U). "Clone" = behaviour
worth reproducing; "Adapt" = same user need, desktop/legal form;
"Not cloned" = deliberately excluded.

| Feature (evidence) | Clone / Adapt / Not cloned | Why / CricDesk mapping |
|---|---|---|
| Events home with All/Live/Today/Tomorrow/Upcoming filters, team flags, live badge, scores | Clone | Core screen. Maps to Home/Live + Fixtures; filters and status chips are the proven shape. Data must come from a legal/sample provider, not their feed. |
| Sports tab (channels by sport) | Clone | Maps to Channels grouped by sport; same `rr` list reused. |
| Categories → channel list | Clone | Maps to Channels category browser. |
| Favourites | Clone | Existing Favourites screen; local persistence. |
| Playlists/IPTV: M3U URL/file add | Clone | Existing M3U support; user-supplied playlists only. |
| Xtream Codes login | Adapt | Only if user-supplied credentials to their own provider; never bundled accounts. Settings/Playlists. |
| Manual stream add with UA/Referer/Origin/licence fields | Adapt | Header fields are legitimate for user streams; DRM licence field only for content the user is licensed for. No licence-fetching for third-party streams. |
| Search across visible list | Clone | Existing Search; per-screen filter semantics match. |
| Multi-source per event ("Link N" chips) + auto-failover + choose-source dialog | Clone | Best player idea in the app. HLS player: source switcher + failover counter with 30 s reset. Sources are user/legal ones. |
| Player controls: lock, mute, resize fit/stretch/zoom, quality/audio/subtitle tracks, speed | Clone | Standard Media3 surface; desktop equivalents (keyboard shortcuts for lock/mute/fullscreen). |
| Force-low-quality setting (`video_setting`, 720p cap) | Clone | Settings toggle capping rendition height — useful on weak connections. |
| Related channels/events under player | Clone | Player side/below list from same catalogue. |
| Config message banner in player | Adapt | Local announcement/notice bar; not a remote ad/message channel. |
| PiP | Adapt | Desktop always-on-top mini-player window instead of Android PiP. |
| Floating overlay player, multi-window | Adapt | Multiple always-on-top player windows is a genuinely good desktop feature; no overlay permission needed on desktop. Cap configurable like `floatings`. |
| External playback (register as video player for VIEW intents) | Adapt | File/URL association + "open stream URL" entry; desktop equivalent. |
| TV shell (4 top tabs, D-pad focus) | Adapt | Keyboard/remote navigation mode; favourites as first-class tab is worth copying in the desktop nav. |
| Splash with offline panel + retry/settings shortcuts | Clone | Startup connectivity check with clear offline state. |
| Self-update via config URL + APK install | Adapt | Desktop updater only through the project's own signed release channel; never a third-party config-pointed binary. Signer-check idea is sound. |
| Startup house ad, interstitial ad gate, Mintegral/AdMaven/AdMob | Not cloned | Ad SDKs and ad-gating are the monetisation of a pirate aggregator; no place in CricDesk. |
| Support-ad flow (watch ad → ad-free window) | Not cloned | Same reason; also deceptive-pattern adjacent (wait timers, early-close punishment dialog). |
| Signed/encrypted config + catalogue channel, cert-pinned data plane | Not cloned | Exists to hide stream sources and prevent repackaging. CricDesk data providers stay open and inspectable. |
| Anti-tamper (native seed, hash self-check, disguised .so) | Not cloned | No threat model for an open desktop clone. |
| `assets/dataf` + size padding | Not cloned | Opaque/fat-APK tricks; nothing to reproduce. |
| Notifications inbox (config announcements) | Adapt | Local notifications for followed events/fixtures only; no remote announcement channel. |
| Telegram/email/share drawer links | Adapt | Share/copy-link is fine; operator community links are theirs, not cloned. |
| Edge-policy wait interstitial | Not cloned | Purpose unknown, shape is a timed gate before content; no desktop need. |
| Cleartext-everything transport | Not cloned | HTTPS by default; http only where a user-supplied playlist/stream requires it, visibly. |
| Firebase Analytics/Crashlytics/ad-id | Not cloned | No tracking in the clone; crash reporting only if opt-in and self-hosted. |

## Headline findings

1. The app is a thin unobfuscated shell (19 classes) over 4,272
   R8-flattened `defpackage` classes; Mintegral alone is 1,795
   classes (28% of the dex). Feature logic is mostly behind the
   obfuscation boundary; call sites and contracts are what static
   RE can prove.
2. No app backend host exists in plaintext anywhere in the APK.
   Config/catalogue arrive through an encrypted, RSA-signed,
   certificate-pinned channel decoded by `utils/a`; endpoints are
   embedded encrypted in `defpackage`. The only gist reference is
   inside the Mintegral SDK, not the app.
3. Anti-tamper is serious: native seed library disguised as
   `libdatastore_profile.so`, cert/version-bound key derivation,
   dex/arsc/.so hash self-checks. Repackaging breaks the data
   channel by design.
4. Player is the strongest part: Media3 HLS/DASH/RTSP, multi-source
   chips with automatic failover, quality cap setting, PiP, related
   content, plus a multi-window floating overlay player service.
5. Monetisation is layered and aggressive: Mintegral + AdMaven +
   server-driven startup ad + interstitial gate before playback +
   "support ad" trade (watch/stay → ad-free hours). AdMob is
   dead/absent (round-2 verdict).
6. Full self-update channel (config URL, in-app download with
   progress, signer check, FileProvider install) — sideload-only
   distribution, self-signed "Alex Developer" cert, v1+v2+v3.
7. ~10 MB of the 20 MB APK is two bulk assets: `size-padding.dat`
   (5 MiB, confirmed all zero bytes) and `dataf` (5.0 MB ZIP
   container, 28 entries, high-entropy payload, no by-name code
   reference); catalogue data is not readable in the APK as shipped.
8. User-playlist support is real: M3U URL/file, Xtream login, manual
   streams with UA/Referer/Origin/DRM-licence fields.
9. No FCM, no account system, restrained permissions except overlay
   + install-packages; cleartext traffic and mixed-content WebView
   allowed app-wide.

## Deep RE round 4 (runtime/dynamic + deeper static)

CI: run `50047211145` (first pass, both jobs success; dynamic leg
failed on a script bug, runtime screens blocked by a Pixel Launcher
ANR dialog, version-diff found no candidate) → one batched fix round
→ run `50049102645` SUCCESS, both jobs (static+native, runtime+
dynamic). Evidence artifacts `cricfy-re4-static-2` /
`cricfy-re4-runtime-2` (redacted, residual scan 0). Boundary held:
shape only, no stream URLs/keys/config values/backend hosts, no TLS
interception, no pinning/anti-tamper bypass, no screenshots.

### §o Runtime-proved (emulator, API 34 google_apis x86_64)

- Install + cold launch clean: Splash → MainActivity, am-start
  total ~3.7 s, no FATAL/ANR in logcat census, debuggable=false,
  targetSdk 36, 8 granted permissions (network state, wifi state,
  foreground service + media playback, internet, notifications,
  overlay, wake lock).
- **The encrypted catalogue channel works live**: home loaded a real
  event list at runtime (48 events; All 48 / Live 3 / Today 37 /
  Finished 2 / Tomorrow 6; sports Football 30, Cricket 11, Boxing 5,
  Motorsport 2) with countdowns and start times. This proves the
  config/envelope path end-to-end in shape; no endpoint or value was
  recorded. Filter label/order correction vs static rounds:
  **Finished**, order All/Live/Today/Finished/Tomorrow.
- Favourites screen reachable, empty state "No Favourites Found";
  bottom tabs Live Events / Sports / Categories; top actions
  Favourite Channels / Refresh / Search Channels (content-descs).
- Offline relaunch stays on Splash with an offline panel
  ("OPEN WIFI SETTINGS / OPEN MOBILE DATA SETTINGS / REFRESH /
  VERSION: 7.5") — startup is network-gated, no cached catalogue
  shown offline in this state.
- Synthetic ExternalPlayback VIEW intent (legal test HLS) opened
  PlayerActivity ("Show player controls", "No Relevant Content
  Found" related rail) — exported contract works as mapped.
- Process shape: ~172 MB RSS / ~67 MB PSS at home; run-as denied
  (not debuggable), no external-data files.
- Network byte volumes are whole-emulator `/proc/net/dev` only
  (uid netstats unavailable in both passes); they include system
  traffic and prove nothing app-specific. `dataf` logcat mentions
  (35) are substring noise, not asset-open proof.

### §p Dynamic census: Frida spawn timed out, fallback recorded

Frida 16.7.19 server+client matched, adb root ok, server running,
but `spawn` timed out waiting for launch (21 s) — consistent with
anti-instrumentation, emulator spawn friction, or both; not
distinguished. Per plan, labelled fallback ran: launcher launch,
`am profile` start accepted (0-byte trace, deleted on-device),
logcat census (16,100 lines, 94 app-pid), keyword categories
(network 109, crypto-algorithm 64, player 21, native-datastore 17),
meminfo shape. **No crypto/network/player API census was obtained**;
that unknown remains. No hooks dumped values at any point.

### §q Native full (Ghidra decompile-all, 4 targets)

All functions decompiled: profile arm64 22/22, arm32 14/14,
x86_64 22/22, shared-counter arm64 41/41; round-3 expectations all
match (5 imports, no canary, SHA-256 K+IV present, JNI d/e/f
signatures). Cross-ABI: same JNI table/imports/string labels
(Jaccard 1.0); arm32 has 8 fewer internal functions (inlining).
State-machine shape (inference): registration → entry → input
conversion → SHA-256 digest → result encoding, error path aside;
`f` reaches 5 functions incl. 2 hash-core candidates, `d`/`e` are
leaf-shaped. Emulation feasibility: `partial_not_established` —
primitive is standard SHA-256, but input semantics/encoding and
expected-value source are unknown and were not extracted; no
bypass implemented.

### §r Version diff: inconclusive

Four mirror pages tried (cricfy.cricket, cricfy.football,
cricfyapp.pk unreachable, cricfy.to); 25 candidates pooled, 3
download attempts: HTTP 404, HTTP 522, one malformed srcset
candidate. No older APK obtained, so no lineage/signer diff.
Mirror download links are dead/gated from CI egress; this is a
provenance limit, not evidence about the builds.

### §s SDK SBOM (versions only where provable)

Present: Media3/ExoPlayer, Mintegral, AdMaven (manifest meta-data),
Firebase core/analytics/crashlytics, AndroidX core/appcompat/
fragment/recyclerview, Material, OkHttp (Mintegral-bundled
`thrid.okhttp`), Kotlin stdlib + coroutines, DataStore, Play
services base + ads-identifier. Absent: Retrofit, Glide, Coil,
Gson, Moshi, Room, WorkManager, Firebase messaging. Remote-config
presence is string-marker only (weak). Versions with evidence:
Firebase Analytics 23.2.0 (low, properties files), Crashlytics
20.1.1 (low), OkHttp 3.12.13 (medium, UA shape, Mintegral-bundled),
Kotlin 2.0.0 (low, @Metadata). Misattribution guards: "Media3
2.8.4" evidence is Mintegral's bundled ExoPlayer2, not the app's
Media3 version (unknown); ads-identifier 18.0.0 is not AdMob —
round-2 AdMob-dead verdict stands. Most AndroidX versions unknown.

### §t Clustering v3

v2 reproduced exactly (3,199/4,272). Naive-Bayes shape classifier
over the 1,073 unassigned: v3-high 521 + v3-medium 408 counted,
78 low-candidate, 66 still unassigned → **4,128/4,272 assigned**
(+929, like-for-like vs reproduced v2). Mostly ads_mintegral
(824) and ui (97). Holdout accuracy 0.933 full / 0.940
name-ablated; true precision on obfuscated targets likely lower.
Floor: 66 tiny/sparse R8-synthesised classes are subsystem-neutral.

### §u dataf reader verdict

Static: **candidate** — 2 classes combine asset access with
zip-stream types (`defpackage.v81`, one Mintegral file class), no
`dataf` literal anywhere, substring only in `defpackage.aj0`.
Runtime: no asset-open proof obtained (Frida census failed, maps
inaccessible). Verdict unchanged: MEMU bundle, reader unproven,
possibly never read.

### Round-4 unknowns (updated)

Still unknown: live hosts/stream sources/config values (encrypted
channel + boundary), crypto/network API census (Frida spawn
timeout), forced-vs-optional update, dataf reader, 66 unassigned
classes, older-build lineage (mirrors dead from CI), operator
identity, real-device/TV behaviour. Runtime proved: catalogue
loads live, filter shape, offline gate, deep-link player, clean
cold start. App alignment from round 4: Finished filter label/order
(CricDesk 1.0.2); no other new legal feature found.

## Deep RE round 5 (dynamic v2 + full UI/TV/storage + native emulation + diff/security)

CI: run 50059339312 (static failure: native5 crash + residual
allowlist; phone/TV success), fix run 50062546064 (all three jobs
success), fix-2 run 50069577358 (static/phone/TV all success).
Shape only throughout; redaction residual 0 on final artifacts.

### §v Dynamic census obtained (Frida attach-after-launch)

Round-4 spawn timeout root-caused as frida-server start-mode
mechanics, not app anti-tamper: daemonize mode + launch/settle with
NO server running, fresh server at attach time → control attach ok,
both app windows (after-splash, immediate) census ok, 147 hooks.
Home-idle census shape (both windows near-identical): MessageDigest
16 digests (SHA1 x6, MD5 x2 getInstance), Base64 decode 2
(150→110 B) / encode 6 (44-110→60-150 B), NO Cipher/Mac/Signature/
KeyStore calls in window, 1 socket connect, ~11.7 KB read /
~2.2 KB written, 1 DNS lookup, 2 URL constructions, SQLite heavy
(16-18 transactions, 21-23 writable-db opens), prefs reads/writes
small. Verifier class `app.cricfy.tv.utils.DataStoreBridge`
declared methods a/b/c (Java) + d/e/f (native) hooked; no d/e/f
calls observed in home-idle windows. OkHttp RealCall class absent
(obfuscated/bundled shape). Catalogue config evidently arrives
with very little Java-crypto surface in-window: digest+Base64
dominate, consistent with native-side verification (round 3/4).

### §w Full UI exploration (hierarchy text only)

Proved: cold launch 2.7 s; event filters All/Live/Today/Finished/
Tomorrow/**Upcoming** (label-matched); Refresh; Sports tab
(29 rows) and Categories tab (21 rows, category opens 12-row
channel list); Search field opens and accepts harmless query;
Favourites empty state, one row present after add attempt
(long-press menu semantics still not cleanly proved); drawer
enumerated 19 items (Sports, News, Discovery, Network Stream,
Playlists, Bangla, Floating Player, Musics, Enable Low Quality,
HOTSTAR, ...); no Settings screen (drawer toggles are the
settings shape); portrait-locked (display rotates, app bounds
stay portrait); legal ExternalPlayback + PiP shape; offline
gated splash; no ad gate / update prompt observed in session.
Playlists screen itself still not reached (drawer route failed in
that leg's state; drawer leg enumerated the item) — playlist form
shape remains static-only evidence. Event detail not tapped
(playback-risk boundary).

### §x TV / leanback (real TV emulator image)

AOSP TV API 34 x86 image: leanback launcher resolves to
SplashActivity, launch reaches dedicated `TvActivity` (2.0 s),
home labels Live Events/Sports/Categories/Favourites. D-pad focus
stuck on a top-left ImageButton across all directions
(no_focus_movement); tab tour partial (Sports reached). Static:
leanback+touchscreen features required=false, banner == icon ref,
one `res/TV.xml`, no TV layouts — TV support is a single activity
over the phone UI shape, focus handling weak.

### §y Storage forensics shape (rooted emulator)

27-29 files, ~0.8 MB app data. SharedPreferences: Crashlytics
(3 keys), measurement (13 keys), app `DataPreferences.xml`
(6 keys: favourite_channels, app_config_json, is_tv,
player_called, app_startup_json, support_ad_clicked — key names
only, values dropped). SQLite: only Google transport/measurement
DBs (7+2 tables, schema names only); no app catalogue DB.
Cache is oat/art only. Offline: config persists on disk
(app_config_json) yet UI still network-gates — persistence is
not used as offline catalogue.

### §z Native emulation (Unicorn, synthetic inputs)

Static JNI table scan = 0 entries (table built dynamically).
Emulating dynsym JNI_OnLoad with fake JavaVM/JNIEnv captures
RegisterNatives: d `()[B`, e `()I`,
f `([BLjava/lang/String;Ljava/lang/String;I)Z`, fnPtrs in image
exec, class shape app-package. 15/15 synthetic entry calls
returned: d() output length 24 B deterministic, e() large-
magnitude int, f() false across the synthetic matrix. Capstone
census 12 functions (vs Ghidra 22, heuristic delta recorded),
hash-core candidate 544 B score 8. No bypass/patch/key material.

### §aa Clustering 66 + SBOM exact

DEX default-package name mapping fixed (jadx defpackage.X = dex
X). Of 66 still-unassigned: 8 v5-medium assigned (total
4,136/4,272), 20 low-candidate, 38 floor (20 tiny). Best guesses
mostly ads_mintegral (47). SBOM exact only where pinned:
OkHttp 3.12.13 (medium, Mintegral-bundled), bundled ExoPlayer2
2.8.4 (medium, ads player — explicitly NOT app Media3); app
Media3 present (11 named classes), version unpinned. AdMaven +
Mintegral present; AdMob play-services-ads present as library,
ad loading still dead (round 2).

### §ab Older-version hunt v2 + security surface

12 candidates attempted: 7 APKs identified, 5 download-failed.
Best older: app.cricfy.tv 6.7 (47), 18,147,756 B, different
signer (lineage-qualified, not proven; one mirror claims signing
key changed at 7.5). Diff shape vs 7.5: older had FCM + Glide +
Room, 2 dex, 5,407 class_defs, dataf already present; 7.5 adds
Mintegral/IronSource/AdMaven meta-data, +6 activities, drops 6
permissions (ad-id/query-all-packages/c2dm...). Other mirrors
serve different packages (com.cricfy.livetv.sports etc.) —
repacked/lookalike lineage, excluded. Security: exported 3/27,
2 unguarded (Splash, ExternalPlayback); WebView JS on x11,
file-access x4 (Mintegral), safe-browsing off x4, no JS bridge;
cleartext true, no NSC; allowBackup=false +
dataExtractionRules present; special permissions
REQUEST_INSTALL_PACKAGES + SYSTEM_ALERT_WINDOW; dangerous only
POST_NOTIFICATIONS. Exported-intent synthetic fuzz (emulator):
3/3 accepted-shape, no crash. Findings by shape only.

### Round-5 unknowns (updated)

Still unknown: live hosts/stream sources/config values
(encrypted + boundary), forced-vs-optional update, playlists
form runtime shape, favourite add/remove exact gesture, TV
D-pad focus model beyond stuck-button evidence, dataf reader
(no file-open of dataf observed in Frida windows: is_dataf=no),
38 floor classes, older-build lineage proof, operator identity,
real-device behaviour. Closed this round: crypto/network API
census, storage shape, TV launch, native length contract,
older-build diff shape, security surface census.
App alignment: Upcoming filter, low-quality toggle, floating
player, network-stream quick-open already in CricDesk — no new
legal feature found, app untouched at 1.0.2.
