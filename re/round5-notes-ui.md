# RE round 5 slice B — UI exploration + TV + storage forensics: notes

Scope of this slice (files written): `re/ui5.py`, `re/tv5.py`, this
notes file. No workflow/report/app edits, no commit/push — the
coordinator integrates, pushes, and runs CI. Nothing was run locally;
CI is the proof, per workspace law.

Round-4 baseline assumed: APK v7.5 (54) `app.cricfy.tv`, CI emulator
API 34 x86_64, Splash→Main ~3.7 s, live catalogue (48 events),
filters All/Live/Today/Finished/Tomorrow, bottom tabs Live Events /
Sports / Categories, top actions Favourite Channels / Refresh /
Search Channels, offline gated splash, ExternalPlayback legal HLS
works, ~172 MB RSS.

## Boundary (both scripts)

Shape only. Hierarchy TEXT census only — never screenshots, raw
hierarchy XML parsed in memory and never written. No catalogue stream
is played: event/channel rows are never tapped (event-card probe taps
only an explicit detail/info affordance distinct from the card, else
records `boundary_not_tapped_playback_risk`; channel rows are only
long-pressed for the favourite menu). Ads are never clicked, not even
a close box — ad-gate presence is recorded, the script waits bounded,
then uses BACK. Update prompts are recorded, never accepted; no
download/install affordance is tapped. Share/Telegram/Contact/Email
are recorded as external destinations and backed out of. The only
values entered anywhere are the public legal test HLS
(test-streams.mux.dev) under our own "Legal Test" / "Legal Test
Stream" names and the harmless search word "cricket"; the full legal
URL is typed into the app but never written to output. Xtream form
fields are censused with NO credentials and NO submit; the playlist
file option is censused with nothing picked. No accounts, no TLS
interception, no pinning/anti-tamper bypass.

Event/channel NAMES are not listed: screens emit known UI chrome
labels (allowlist), category-level examples (sport names), and
counts/shape buckets for everything else. Drawer/settings/form/menu
labels may additionally pass a strict safe-label shape (those screens
carry no catalogue titles). All output passes `re/redact4.py`; a final
residual scan is reported in `residual_final`, and label/name fields
are dropped if it trips (`residual_dropped_fields`).

Exit contract: nonzero (3) ONLY on APK hash-gate failure (exact
round-4 workflow values: size 20168036, SHA-256 prefix
`43293f09dcd1a70…`, full digest in-script). Every other failure is a
per-step verdict in `steps[]`/`verdicts{}` and the script exits 0
with evidence. Timeouts on every subprocess; soft deadlines skip
optional legs (ui5 1500 s, tv5 dynamic 900 s).

## ui5.py — navigation map design

Args mirror runtime4.py: `--apk --out-dir --package [--serial]`.
Outputs `<out-dir>/ui5.json` + `ui5.md`: `meta`, `steps[]`,
`screens[]` (inventory), `navigation_map[]` (from/to/action/found
edges), `verdicts{}` per feature, plus section records.

Primitives (adapted from runtime4.py's proven patterns):

- System-dialog hygiene: Chrome disabled before cold launch; ANR/
  stopped dialogs dismissed only when title+button belong to a system
  package (never the app package, so an app ad/dialog can never be
  tapped); foreign foreground backed out of / app relaunched, bounded.
- `dump_screen(label, context)`: uiautomator dump → in-memory tree →
  census (controls by class, row-candidate count, edit fields with
  rid-tail/label-or-hint/masked-input shape, switches, webview, ad
  gate, update prompt, empty state, loading, per-screen a11y census).
  Ad-SDK foreground: wait bounded, then BACK. Loading label: settle
  and re-dump. Per-screen residual gate on label fields.
- `find_node` by text/content-desc regex (exact match outranks
  substring; bottom/top/smallest tie-break so bottom tabs beat drawer
  duplicates), tap clickable-ancestor bounds centre. `goto`,
  `back_to_home` (bottom tabs visible + drawer closed + no overlay),
  `open_drawer` (labelled affordance, top-left icon-shape fallback).
- Row candidates = wide clickable app rows carrying unknown/time/
  score-shaped text, nested clickables de-duplicated. This is the
  event/channel/playlist count heuristic everywhere.

Legs, in order (each isolated, optional past soft deadline except
device/install/package/storage):

1. Device facts, install (`-r -g`), package info (version,
   debuggable, ExternalPlayback component from dumpsys), system prep,
   cold launch + home census (ad/update presence verdicts).
2. Event filters: tap each chip All/Live/Today/Finished/Tomorrow
   (+Upcoming/Recent if present), census + row count per filter;
   Refresh top action.
3. Event-card boundary probe (see Boundary). Records row shape:
   clickable/long-clickable, label categories, child class tails.
4. Search: Search Channels → EditText → type "cricket" → result
   row-count shape, label categories, empty state. No result names.
5. Favourites initial: Favourite Channels (drawer fallback), empty
   state shape.
6. Sports tab (+ one known sport category list), Categories tab
   (+ one category channel list). On the channel list: favourite-add
   via explicit add-to-favourite affordance or long-press menu only.
7. Favourites add/remove: verify row appears, long-press remove
   (confirm only our own just-added favourite), verify empty/count.
8. Playlists/IPTV via drawer: initial census; add-dialog branches —
   M3U URL (fill name + legal test HLS, submit), manual stream
   (option required, or advanced header fields prove the branch; fill
   title + legal HLS, submit), Xtream (fields census, dismiss, no
   credentials/submit), file (option census, external picker backed
   out of, nothing picked). A branch option absent from the dialog is
   recorded as absent, never mislabelled. Long-press menu shape on
   our legal entry (not deleted — persistence leg needs it).
9. Drawer every item: enumerate (with bounded drawer scrolls), then
   per item reopen drawer → tap → census title/controls → boundary
   handling: Telegram/Contact/Email/Share external-record-only;
   Update record-only; Exit last (confirm dialog cancelled via BACK,
   or app exited → relaunch); Floating Player censused, overlay
   enable/start never tapped, no permission granted; Notifications
   delete-all recorded, not tapped; Network Stream form censused and
   legal manual HLS submitted there if the playlists manual branch
   did not submit; switch items (e.g. Enable Low Quality) toggled
   and restored to prior state; Settings sub-items explored depth-1
   (destructive/external items — delete/clear/reset/sign-out/update/
   download/rate/share — recorded, not tapped; toggles restored).
10. Settings presence: drawer item (leg 9) or overflow-menu fallback;
    absence recorded honestly (drawer toggles are then the settings
    shape).
11. Rotation: force landscape via `settings put system
    user_rotation 1` (+ accelerometer off), census bounds/labels,
    restore original values, census portrait.
12. Legal playback + PiP: ExternalPlayback VIEW intent with legal
    test HLS (round-4 proved), census player, HOME, PiP evidence
    from dumpsys activity/window mention counts + foreground
    packages. Back to home.
13. Persistence: force-stop → relaunch → playlists legal name/rows
    and favourites rows/empty state after restart.
14. Offline: wifi+data disabled → force-stop → relaunch → offline
    panel vs home-tabs verdict → re-enable in `finally` → relaunch
    online.
15. Storage forensics (below).
16. Aggregates: accessibility totals + coverage ratios (clickable
    label coverage, image content-desc coverage, content-desc
    coverage, <48dp touch targets using `wm density`), ad-gate and
    update-prompt screen lists.

### Storage forensics shape

Access: `adb root` first (google_apis image is rootable), shell `id`
checked for uid=0; else `run-as <package>`; else `denied` recorded
honestly with rc/detail. Census per tree (app data
`/data/user/0/<package>` or run-as `.`, external
`/sdcard/Android/data/<package>`): file count/total bytes, by
top-level category (shared_prefs/databases/files/cache/code_cache/…)
with per-category type buckets, by-type counts/bytes (extension
buckets + sqlite sidecars), directory categories, capped sample
files (path only when every component passes a safe-name shape, else
depth/type shape). Cache shape is broken out separately.

SharedPreferences: each `shared_prefs/*.xml` parsed in memory; KEY
NAMES only (safe-shape keys verbatim, others as length shape),
value-type counts, string-value length buckets. Values never
recorded. SQLite: `databases/*` main files (sidecars excluded);
schema via device `sqlite3 -readonly … .schema` if present, else a
streamed copy read through host sqlite3 with
`mode=ro&immutable=1`, schema table/column NAMES only (no rows, no
row counts), copy deleted before exit. Non-SQLite magic recorded.
Offline persistence verdict combines restart evidence (legal entry
visible after force-stop) with offline UI evidence (panel present,
home not visible) → e.g. `persisted_on_disk_but_offline_ui_gated`.

**Workflow must upload `ui5.json`/`ui5.md` by name, never `out/**`
wholesale** — the transient schema copy lives in the out-dir during
the leg (deleted after, but belt-and-braces).

## tv5.py — TV attempt + static fallback

Args: `--apk --out-dir --package [--serial] [--static-only]`.
Outputs `tv5.json` + `tv5.md`. Same hash gate/exit contract.

Static leg (always; `--static-only` runs only this, no adb): binary
AXML manifest census (parser adapted from deep4_static.py, extended
with element stack): package/version/sdk, uses-feature names +
required flags, activities with exported/label/banner shape and
intent-filter actions/categories/data schemes+mime types, application
banner/icon/label shape (resource-ref vs literal; banner-ref ==
icon-ref check), meta-data names; resource entry census (res type
counts, tv/leanback/banner-named entries, tv layout names, banner/
launcher entry sizes + PNG IHDR dimensions); dex keyword counts
(TvActivity/leanback/LEANBACK_LAUNCHER/UiModeManager/
android.software.leanback/com.google.android.tv/is_tv) and
resources.arsc keyword counts. Verdict `leanback_static`:
`leanback_entry_declared` / `partial_leanback_shape` /
`no_leanback_shape`.

Dynamic leg: detect TV first (leanback feature via `pm list
features`, `com.google.android.tv` feature, `ro.build.
characteristics` containing tv, UiMode dump, wm size/density). If no
device or not a TV image: verdict `skipped_no_device` /
`skipped_not_a_tv_image`, static census is the fallback, exit 0 —
nothing installed. On a TV image: install, resolve
LEANBACK_LAUNCHER + LAUNCHER components (`cmd package
resolve-activity --brief`, plus query-activities mention check),
launch leanback entry (monkey fallback), wait past splash, census
TV home (known labels, categories, unknown count, focused shape, ad/
update presence). D-pad focus path (DOWN/DOWN/RIGHT/RIGHT/UP/LEFT,
focus shape each step, no activation). D-pad tab tour: focus-search
for Events/Sports/Categories/Favourites, then Search and Playlists
(census only, BACK out); CENTER pressed ONLY when the focused label
exactly matches the safe allowlist — never on rows/ads/update.
System dialogs dismissed only for system packages (incl. TV
launchers); ad surfaces never CENTER/tapped.

## Workflow requirements (coordinator)

Reuse re4.yml's APK download + size/SHA-256 verification verbatim
(scripts re-gate independently). KVM enable step as in re4.

Job 1 — phone UI + storage (+ static TV census, cheap):

```yaml
runs-on: ubuntu-latest
timeout-minutes: 60
# emulator step:
uses: reactivecircus/android-emulator-runner@v2.38.0
with:
  api-level: 34
  target: google_apis        # rootable: storage leg wants adb root
  arch: x86_64
  profile: pixel_6            # ui5 drawer/FAB coordinates assume it
  disable-animations: true
  emulator-boot-timeout: 600
  emulator-options: -no-window -no-audio -no-boot-anim -gpu swiftshader_indirect -no-snapshot
  script: |
    python3 re/ui5.py --apk work/Crikfy_V7.5.apk --out-dir out/ui5 --package app.cricfy.tv || true
    python3 re/tv5.py --apk work/Crikfy_V7.5.apk --out-dir out/tv-static --package app.cricfy.tv --static-only || true
    ls -la out/ui5 out/tv-static || true
```

ui5 soft deadline is 1500 s of script time; typical expectation is
well under that, but drawer-every-item + playlists branches are many
uiautomator dumps (each ~2–5 s with settles). Job timeout 60 min
covers boot + worst case. Do NOT add a per-script `timeout` shorter
than ~35 min or the storage leg (last) is what gets cut.

Job 2 — TV dynamic (separate job; feasibility is coordinator's call):

```yaml
runs-on: ubuntu-latest
timeout-minutes: 45
uses: reactivecircus/android-emulator-runner@v2.38.0
with:
  api-level: 34
  target: android-tv          # fallback: google-tv
  arch: x86                   # API 34 TV images are x86/arm64 only,
                              # there is NO x86_64 TV image at 34
  profile: tv_1080p
  disable-animations: true
  emulator-boot-timeout: 600
  emulator-options: -no-window -no-audio -no-boot-anim -gpu swiftshader_indirect -no-snapshot
  script: |
    python3 re/tv5.py --apk work/Crikfy_V7.5.apk --out-dir out/tv --package app.cricfy.tv || true
    ls -la out/tv || true
```

Notes: the APK ships x86 native libs (4-ABI profile lib per round 3),
so x86 TV install is plausible; if install fails with
INSTALL_FAILED_NO_MATCHING_ABIS that is itself the verdict to record.
TV images are user builds — no adb root; tv5 needs none. If the TV
job's image turns out not to be TV, tv5 detects and exits 0 with the
static census; the job should not be retried to hide that.

Both jobs: residual gate + artifact upload by explicit filename
(never `out/**`):

```yaml
- name: Redaction residual gate
  if: always()
  run: |
    set +e; fail=0
    for f in out/ui5/ui5.json out/ui5/ui5.md \
             out/tv-static/tv5.json out/tv-static/tv5.md; do
      if [ -f "$f" ]; then
        python3 re/redact4.py --check < "$f" > /dev/null
        rc=$?; echo "$f residual-check rc=$rc"
        [ "$rc" = "3" ] && fail=1
      else echo "$f MISSING"; fi
    done
    exit $fail
# upload-artifact path: the four files above, by name.
# final gate: ui5.json + tv5.json non-empty.
```

Push paths should include `re/ui5.py`, `re/tv5.py`,
`re/round5-notes-ui.md`, and the new workflow file. Retry policy as
re4: emulator jobs may be re-run manually max 2 attempts for infra
failure (boot timeout/queue), never to hide a script verdict.
Catalogue-dependent counts (rows per filter, search results) will
vary run to run with the live catalogue — that variance is expected
evidence, not flakiness to retry away.

## Expected evidence

- `ui5.json: verdicts` — one status per feature: cold_launch,
  event_filters, refresh_action, event_detail (boundary or detail),
  search, favourites, favourite_add/remove_long_press, sports_tab,
  categories_tab, playlists, playlist_add_m3u_url_legal,
  playlist_add_manual_legal_hls, xtream_form_shape, drawer_every_item,
  settings (+settings_items), rotation, legal_external_playback,
  pip_legal_stream, persistence_across_restart, offline_behaviour,
  storage_access/file_tree, shared_prefs_keys, sqlite_schema,
  offline_persistence, accessibility_labels, ad_gate_presence,
  update_prompt_presence.
- `screens[]` inventory: every visited screen with title-known,
  controls census, known labels, category examples, unknown counts,
  edit fields, switches, ad/update/empty/loading flags, a11y census.
- `navigation_map[]`: the walked graph with found/missed edges —
  missed edges are findings (affordance absent), not just failures.
- Drawer item results: per-item top activity, labels, controls,
  boundary notes, toggle restore outcomes.
- Playlist branch records: dialog options, form fields by kind
  (name/url/username/masked/ua/referer/origin/licence), submitted,
  legal name visible, still-on-form.
- Storage: access mode, tree categories/sizes/types, prefs key
  names + value types, SQLite table/column names, cache shape,
  offline persistence verdict.
- `tv5.json`: static leanback verdict + manifest/resource/dex
  census always; dynamic detection/resolve/launch/D-pad records when
  a TV image is provided, graceful skip verdict otherwise.
- `residual_final.total == 0` in both, or dropped-fields list naming
  exactly what was withheld.

## CricDesk delta checklist (fill from results)

| Cricfy shape (evidence field) | CricDesk today | Delta decision (fill) |
|---|---|---|
| Bottom tabs + top actions (`screens[home].known_labels`) | Home/Live, Fixtures, Channels, Favourites, Search, Settings | ☐ nav parity? favourites first-class? |
| Event filters + per-filter counts (`event_filters`) | Fixtures filters | ☐ Finished chip? counts on chips? |
| Event card shape / detail boundary (`event_card_probe`) | Event rows | ☐ detail view vs direct play; score/countdown fields |
| Sports/Categories → channel list rows (`sports_categories`) | Channels grouped | ☐ category item counts; two-level browse |
| Search semantics + result shape (`search`) | Search screen | ☐ per-screen filter vs global; empty state copy |
| Favourites empty/add/remove (`favourites_*`) | Favourites screen | ☐ long-press menu vs star; empty state |
| Playlists add branches + field kinds (`playlists.*.fields`) | M3U import | ☐ M3U URL/file, manual stream, UA/Referer/Origin fields |
| Xtream form fields (`playlists.xtream_form.fields`) | Xtream login | ☐ field parity (server/user/pass/http toggle) |
| Drawer inventory (`drawer.items_enumerated`) | Settings/sidebar | ☐ which items have desktop equivalents |
| Low-quality toggle (`drawer` item result + restore) | Settings | ☐ rendition cap toggle placement |
| Floating player surface (`drawer` item result) | — | ☐ always-on-top mini-player (adapt, per report) |
| Notifications inbox (`drawer` item result) | — | ☐ local-only notifications (adapt) |
| Score screens (`drawer` cric/foot score results) | — | ☐ score centre worth cloning? |
| Rotation behaviour (`rotation`) | Window resize | ☐ layout breakpoints |
| PiP shape (`legal_playback_pip.pip`) | — | ☐ mini-player window |
| Persistence + offline (`persistence_restart`, `offline`, `storage.offline_persistence`) | Local store | ☐ offline cached catalogue vs gated splash (clone the persistence, not the gate) |
| Storage shape (`storage.shared_prefs`, `storage.sqlite`) | App-data dir | ☐ settings keys / DB tables worth mirroring |
| A11y coverage (`accessibility`) | Desktop a11y | ☐ label coverage bar to beat |
| TV shell tabs/focus (`tv5 dpad_tab_tour`, `tv-home`) | Keyboard nav | ☐ remote/keyboard mode; favourites as tab |
| Leanback entry/banner (`tv5 static.leanback_static`) | — | ☐ TV packaging if ever targeted |

Clone/adapt/not-cloned rulings from docs/RE-REPORT.md feature matrix
still stand (ads, support-ad, encrypted config, anti-tamper,
self-update via config URL: not cloned). This slice only fills the
behaviour-shape blanks above.

## Fix round after CI 50059339312 (ui5.py only)

CI evidence (phone job SUCCESS): cold launch proved; home after
Refresh 162 nodes / 8 rows; search tap found but no EditText;
Sports/Categories tabs proved; favourites empty proved; legal
playback + PiP proved; storage proved (27 files; prefs 3 files,
key counts 3/13/4; sqlite 2 DBs, table counts 7/2). Gaps:
`event_filters found=[]`, drawer open `found=false`
(`top_left_icon_shape`; that screen had only 34 nodes vs 162 on
home — degraded/post-dynamic state), `playlists reachable=false`,
settings absent, rotation partial (bounds unchanged), initial home
was the launcher (34 nodes) until Refresh.

Changes (navigation robustness only; boundary, redact4 gate,
timeouts and exit contract unchanged; nothing run locally):

- **Pre-navigation health gate** (`ensure_healthy_home`): healthy =
  app package on top + bottom tabs visible + ≥50 app-package nodes
  (proved home 162 nodes; launcher/degraded 34) + no drawer/overlay.
  Launcher/degraded → relaunch + settle + guarded Refresh tap,
  bounded to 2 recovery rounds; merely off-home → back home first.
  Runs at cold-launch home, filters, event-card, search,
  favourites, sports/categories, playlists, drawer leg (explicit
  re-check), settings and rotation, and inside `open_drawer`.
  Every gate lands in `health_gates[]` (checks/actions/final).
- **Drawer**: verified strategies in order — (1) left-edge swipe
  from x=0 to 62% width at mid-height, (2) hamburger content-desc
  variants (`open navigation drawer`/`open drawer`/`main menu`/
  `open menu`/`menu`/`hamburger`) then resource-id-tail shape
  (drawer/hamburger/nav-menu/menu-icon/navigation), toolbar-zone
  guarded, (3) top-left clickable nodes by bounds (≤3 candidates,
  known top actions excluded). Each attempt is verified by drawer
  item labels appearing (≥2 strong labels — Playlists/IPTV, Network
  Stream, Telegram, Exit, Update App, Floating Player, scores,
  low-quality — or ≥4 drawerish); failed strategies recover to a
  healthy home before the next. Winning strategy recorded in
  `drawer_open_attempts[]`, `drawer.drawer_strategy` and the
  navigation edge. Edge swipe is horizontal-only, never a row tap.
- **Event filters**: text/content-desc variant matching
  (case-insensitive, count suffixes stripped, `Filter: Live`-style
  descs; All/Live/Today/Finished/Tomorrow/Upcoming/Recent variant
  sets) inside a hard chip guard — tap bounds chip-sized
  (≤45% width, 32–220 px tall, upper screen, not bottom-tab zone) —
  so a `Live` badge inside an event card (tap ancestor = the card)
  can never be tapped. Horizontal chip-row heuristic: scrollable
  upper-screen row detection, swipe the row to reveal off-screen
  chips (≤2, retry), and a canonical-order positional fallback
  (≥4 chips, not a sport-category row, no chip already
  label-matched to another filter) recorded as
  `found_via: positional_chip_row` and excluded from the `proved`
  count (≥4 label-matched required). Still-not-found records
  `event_filter_census_shape`: safe labels only (known/category
  verbatim, unknowns as category counts), top clickables shape and
  chip-row shape. Refresh now uses the same guarded tap.
- **Search**: after the tap, bounded longer wait (5 × 2.5 s
  re-dumps), one tap on a search-labelled bar to focus if present,
  field search across EditText/TextInputEditText/
  AutoCompleteTextView, SearchView class, focused search node and
  focusable search-rid node. Typing only into a real field
  (`field_kind`/`field_shape` recorded); otherwise nothing typed
  and a safe-labels census shape is recorded.
- **Playlists**: drawer route first (multi-strategy drawer +
  ≤2 drawer scrolls, expanded label variants), then overflow menu
  (content-desc variants, then top-right clickable bounds,
  verified by menu labels), then a guarded direct-home affordance.
  Route tried/taken recorded (`playlists.route`,
  `playlists_route_attempts[]`); unreachable records a census
  shape. Branch submissions unchanged: legal-test-only M3U/manual,
  Xtream fields censused with no credentials and no submit.
  Settings presence uses the same drawer-scroll + overflow routes.
- **Rotation**: `wm user-rotation lock 1` (then 3 if bounds stay
  portrait) plus `settings put system user_rotation`, verified by
  bounds and dumpsys window/display orientation shape
  (`_orientation_shape`: rotation integers/orientation words only).
  Restore: `wm user-rotation free` + original settings values,
  verified in `portrait_restored`. Display-rotated-but-app-portrait
  is its own verdict (`display_rotated_app_bounds_portrait` — app
  portrait-lock shape), distinct from no rotation at all.
- `ui5.md` gains a health-gates/navigation-robustness section
  (gate outcomes, drawer strategy per open, filter census shape,
  search field kind, rotation record, playlists route).

Remaining risk: all of this is still unproven until CI runs it —
no local execution per workspace law. Specific unknowns: whether
the edge swipe opens the drawer vs switching a ViewPager tab (the
hamburger/bounds strategies and health recovery are the net);
whether filter chips carry any text/desc at all (positional
fallback + census shape are the evidence either way); whether
search opens a field on a longer wait or is a filter-as-you-type
bar with no EditText; whether the app portrait-locks (rotation
verdict now separates that from a failed rotation request); health
gate adds dumps/launches, so worst-case leg time grows — soft
deadline still skips optional legs and storage still runs last.

## Honest limits

- Hierarchy text only: custom-drawn/Canvas/WebView content with no
  text/desc nodes is invisible except as node/class counts. A screen
  can be rich and still census as few known labels + many unknowns.
- Row-candidate counts are a heuristic (wide clickable + unknown
  text). Nested cards, grids, and RecyclerView recycling can over-
  or under-count; treat as shape, not exact catalogue size. Round-4
  exact counts came from label parsing this slice deliberately does
  not repeat (names not listed).
- The event-detail question may stay a boundary verdict: if there is
  no distinct detail affordance, this slice proves the card shape and
  that detail-vs-playback cannot be separated without tapping the
  card — which the boundary forbids. That unknown is recorded, not
  resolved.
- Favourite add/remove depends on long-press menu semantics; if the
  app uses a star icon with an unlabelled desc or swipe actions, the
  verdict is `infeasible_or_not_found` with the menu census as
  evidence. Same for playlist add affordance (labelled vs FAB shape)
  and form-field kind classification (rid-tail/label heuristics;
  `other` fields are reported as such).
- The legal test URL is an HLS stream, not an M3U playlist
  container: submitting it as a playlist URL may parse as segments,
  error, or be accepted as a single entry. `legal_name_visible` /
  `still_on_form` distinguish those outcomes; a rejection proves the
  form validation shape, not that M3U add is broken.
- Ad-gate presence is timing-dependent (startup ad once per process,
  support-ad windows). Absence in this run does not prove absence in
  the app; presence screens are listed either way.
- PiP via HOME only proves auto-enter shape; if PiP requires the
  player PiP button, verdict is `no_pip_evidence_after_home`, not
  "no PiP" (manifest `supportsPictureInPicture` is in tv5 static
  activity census / round-3 report).
- Storage depth depends on access: root on google_apis should give
  the full tree; run-as only works if debuggable (round 4:
  debuggable=false, run-as denied) and `run-as … sh -c` may be
  further restricted; external-data tree may legitimately not exist.
  Prefs/SQLite shape is names/types only by design — no values, no
  rows, no row counts — so e.g. whether favourites live in prefs vs
  SQLite is inferable only from key/table names.
- TV dynamic leg is unproven until CI runs it: API 34 TV is x86,
  D-pad focus-search is a bounded heuristic (focus order is the
  app's), and the TV launcher/ad surfaces may differ from phone.
  Static leanback census is the guaranteed evidence.
- Live catalogue variance: filter/search/category counts reflect the
  catalogue at run time; comparisons across runs need that caveat.
- Scripts were written read/grep-only against runtime4.py/redact4.py/
  re4.yml patterns and not executed locally; first CI run is the
  proof. Expect possible first-pass navigation misses (label
  variants) — they surface as `found: false` edges and per-feature
  verdicts, which is the designed failure mode.
