# Round 5 slice D notes — older-version hunt v2 + security surface deep

Files: `re/diff5.py`, `re/security5.py` (this note is the third).
No workflow/report/app edits from this slice; coordinator integrates.
No local runs were made (search/fetch/read/grep only); CI is the judge.
Baseline: v7.5 (54), `app.cricfy.tv`, 20,168,036 B, SHA-256
`43293f09…b8ba`, signer CN=Alex Developer (prefix `42d56eca`).
Both scripts hash-gate the baseline themselves and exit nonzero
**only** on hash-gate failure; everything else is evidence + exit 0.

## Candidates found (search/fetch, 2026-12-17 — no guessed URLs)

Direct APK candidates (embedded in `diff5.py:DIRECT_CANDIDATES`,
tried first, in this order):

| # | URL | Source page | Claimed |
|---|---|---|---|
| 1 | https://cricfyapktv.net/Downloads/CRICFy_v7.3.apk | https://cricfyapktv.net/all-versions/ | v7.3 "Previous" (Nov 2026); v5.1↓ listed not hosted |
| 2 | https://download.netmiror.com/cricfytv.com.pk_6.7.apk | https://cricfy.pk/download | page v6.8, filename 6.7 — mismatch is the point of the check |
| 3 | https://tinyurl.com/4dj98m8a | https://firestickhacks.com/ak47-sports-alternatives/ | unstated (Downloader code 6012538 in article) |

Both direct URLs were returned verbatim by fetching the source page's
download link (binary body, HTTP 200). The shortlink was printed in
search-result text.

Source pages (embedded `SOURCE_PAGES`, fetched in CI, deep4 extractor,
new candidates attempted after direct ones, total cap 12 attempts;
hunt stops early once a genuine older same-signer build is in hand):

- https://cricfyapktv.net/all-versions/ — v7.3
- https://cricfy.pk/download — v6.8
- https://cricfy.rest/download/ — v7.1, 5-second timer (button may
  not be in static HTML; recorded, not worked around)
- https://cricfy.rest/old-versions/ — table v6.6–v7.3, page itself
  says it serves only its latest upload
- https://cricyfy.com.in/cricfy-tv-apk/ — v7.2, archive 7.1/6.8/5.7;
  **claims package `com.cricfy.livetv.sports`** — likely different /
  repacked lineage, manifest check decides
- https://cricfy.net.in/old-versions/ — table v6.8→v4.2, but every
  "Get" link resolved to one parked-domain shortlink
  (`inlivku.online`, domain-for-sale) — expected dead, kept to close
  with evidence
- https://get-cricfytv.com/cricfy-tv-old-versions/ — v6.8 latest
- https://cricfytvin.com/blog/cricfy-tv-old-versions — v7.2/v6.8;
  its download page now claims v7.5 (24.5 MB, different size) and
  that **v7.5 changed signing key vs v7.4−** — if true, a genuine
  older build will read `older-versioncode-different-signer`, which
  diff5 reports as lineage-qualified, not as a repack verdict
- https://criicfy.org/ — v7.3 details / v6.8 title (contradictory)
- https://cricfyx.com/ — v7.3 title / v6.8 banner
- Round-4 pages kept: https://www.cricfy.cricket/download/ (v6.6),
  https://www.cricfy.football/ (v6.6),
  https://cricfyapp.pk/https-cricfyapp-pk-cricfy-tv-v6-6-apk/ (v6.6),
  https://cricfy.to/

Mirror claims are mutually contradictory (same version at different
sizes/packages); claimed version is provenance only — package +
versionCode + signer cert decide. Candidate APKs live only in the CI
work dir and are deleted before outputs are written; never artifact,
never commit.

## Workflow needs (coordinator)

Static job (extend the re4 static shape; jadx tree reused):

```yaml
- name: Round 5 diff + security (static)
  continue-on-error: true
  timeout-minutes: 40
  run: |
    python3 re/diff5.py --apk "${APK_PATH}" --jadx-dir out/jadx \
      --out-dir out/deep5 --tools-dir tools --work-dir work/diff5
    python3 re/security5.py --apk "${APK_PATH}" --jadx-dir out/jadx \
      --out-dir out/deep5
    head -n 120 out/deep5/diff5.md out/deep5/security5.md || true
```

- Network egress to the mirror hosts above (diff5 downloads bounded:
  80 MB/candidate, 120 s/request, ≤12 attempts; page fetch 4 MB cap).
- `tools/jadx/bin/jadx` optional but preferred (candidate manifest
  decode; AXML fallback is built in). No new Python deps (stdlib;
  `cryptography` used opportunistically via deep4 signer code).
- Artifact: add `out/deep5/**` (diff5.json/.md, security5.json/.md).
  Final gate: both JSONs non-empty.
- **Redaction gate caveat:** do NOT gate diff5/security5 output with
  plain `redact4.py --check` — it will flag allowlisted identity
  evidence (full APK/signer SHA-256, named mirror provenance hosts).
  Gate on the in-script `residual_scan.clean` field instead (raw
  redact4 total is recorded alongside for transparency).

Emulator job (optional, after runtime/dynamic census in same boot):

```yaml
python3 re/security5.py --apk work/Crikfy_V7.5.apk --jadx-dir out/jadx \
  --out-dir out --emulator --install --package app.cricfy.tv || true
```

- Needs `adb` on PATH inside the emulator-runner script (it is, in
  the re4 setup) and the APK path; `--install` does `adb install -r
  -t` first (skip it if runtime4 already installed the app — but
  note security5 then writes security5.json/.md in `--out-dir`,
  overwriting the static run's files if the same dir is shared;
  prefer a separate out dir or accept the emulator copy as the
  superset: it contains the full static census + fuzz results).
- Legal test HLS: only if coordinator supplies BOTH
  `--test-hls-url <public legal test stream>` and
  `--test-hls-extra-key <documented extra name>`; script never
  guesses extra keys and only sends it to an ExternalPlayback-named
  exported activity. Default: empty intents only.
- Add `out/security5.json`/`out/security5.md` to the runtime
  artifact list if run there.

## Expected evidence

diff5 (`diff5.json/.md`): baseline gate record; per-candidate attempt
census (origin, claimed version, provenance host/path shape, download
status/size/SHA-256, APK-magic, manifest package/version, signer set
+ subjects, lineage verdict); source-page census; attempt/outcome/
lineage counts; deletion record. If a genuine/qualified older build
is obtained: full shape diff vs v7.5 (scalars incl. class counts,
permissions/components/meta-data deltas, SDK presence delta,
player/ads shape, native libs per ABI, assets + dataf presence,
feature-delta notes). Verdicts: `genuine-older-same-signer` /
`older-build-obtained-lineage-qualified` / `no-older-build` /
`no-apk-obtained` — the last two close round-4's "inconclusive"
with a per-candidate census instead of repeating it.

security5 (`security5.json/.md`): exported surface (explicit/implicit
basis, guards, actions/schemes), deep-link scheme/host shapes
(non-SDK hosts redacted), WebView fingerprint census (JS, file/content
access, mixed content, safe browsing, JS bridges, SSL-error shape),
permission→API-usage mapping + dangerous/special classification,
cleartext/NSC/backup/extraction-rule presence, intent-redirection +
PendingIntent mutability fingerprints, overlay/tapjacking census,
findings list with severity rationale, fuzz plan (always) and, with
`--emulator`, crash/accept census per exported component.

## Honest limits

- Search-index claims are SEO content, largely fabricated-looking
  (invented changelogs, contradictory sizes/dates, a parked-domain
  "archive", one page claiming a different package). Only two direct
  APK URLs could be resolved by fetch; the rest is CI extraction.
  A same-signer older build is plausible (v7.3 direct link) but not
  promised; a key rotation at v7.5 (one mirror's claim) would make
  every genuine older build read different-signer.
- Same package+signer proves signing-key continuity, not mirror
  authorisation or pre-signing integrity. Different signer proves
  neither repack nor rotation.
- Static fingerprints are shape, not reachability: SDK-internal code
  inflates counts, reflection/native paths are invisible, and
  co-occurrence (e.g. SSL `proceed()`) needs the example-class check
  before any finding is quoted as fact. Findings say so inline.
- Exported inference is manifest-only; runtime permission checks
  inside components are not visible. Implicit-export inference uses
  pre-Android-12 semantics labelled by basis.
- Fuzz is empty-intent crash/accept shape only — by design it cannot
  prove a component safe against crafted extras, and providers are
  never queried. No payloads, no bypass steps, anywhere.
- Timer/JS-gated buttons (cricfy.rest) may yield no candidate; that
  is recorded per page, not circumvented.
