# Round 5 notes — slice A (dynamic v2: attach-after-launch + fallbacks)

Files in this slice (only these three; coordinator integrates):

- `re/dynamic5.py` — host driver (CI emulator only)
- `re/frida_census5.js` — Frida agent (shape census, attach mode)
- `re/round5-notes-dynamic.md` — this file

No workflow, report, or app files are touched by this slice. Nothing
here was run locally; CI is the judge.

## Why this design (round-4 lesson)

Round 4 (`re/dynamic4.py`) used Frida **spawn**; it timed out at
21 s and the run could not distinguish anti-instrumentation from
emulator friction, so no crypto/network API census was obtained.
Round 5 changes the route, not the boundary:

1. **Attach-after-launch, two windows**, each a fresh normal launch
   (launcher intent via `am start -W`, monkey fallback; no taps):
   - `after_splash`: settle 20 s on home (default), then attach by pid;
   - `immediate`: attach ~1 s after the pid appears.
   Both run even if the first succeeds — they observe different
   windows (steady-state home vs startup/splash calls). The
   immediate window narrows, but does not close, the gap where
   splash-time verifier/crypto calls predate attach.
2. **Control attach first**: attach + trivial script + RPC ping
   against a benign `sleep` process. This is the discriminator
   round 4 lacked:
   - control ok + app attach timeout/error → app-specific
     (anti-instrumentation or app-state friction);
   - control fails too → server/attach mechanics or emulator
     friction; app verdicts must not be read as anti-tamper proof.
3. **Every blocking Frida call is thread-bounded** (device connect
   30 s, enumerate 20 s, attach 30 s, script load 30 s, RPC 10 s).
   A wedged call yields a `*_timeout` verdict in JSON; the leg
   never hangs. All subprocesses have timeouts; an overall soft
   deadline (`--deadline-seconds`, default 1100) turns late
   techniques into `skipped_deadline` verdicts.
4. **Fallbacks only if no attach attempt produced a census**, each
   bounded with its own verdict:
   - ART method tracing: `am profile start` (plain, then
     `--sampling 1000` variant), 20 s window, `am profile stop`,
     trace size, host-side method-name census (name-shape strings
     only), trace deleted on device and host, never uploaded.
     Expected failure mode: `unavailable_not_profileable` if the
     app is not profileable/debuggable from shell.
   - strace: availability probe always; census only as fallback,
     `strace -f -c` summary (syscall names + call/error counts).
     Raw trace lines (paths) are never requested. Google-APIs
     emulator images usually have no strace →
     `unavailable_not_present` is a likely, honest verdict.
   - simpleperf: probe always; fallback `simpleperf stat
     --duration N -p <pid>`, known-event counters parsed by name.
   - Perfetto: **availability probe only** (presence/size/version
     category). No trace capture by design.
5. **Always-on context**: logcat census (counts/categories) +
   redacted capped logcat text; UI hierarchy **shape** (class and
   resource-id-local-name census, flag counts, text
   presence/length buckets — raw XML and UI text never written);
   dumpsys gfxinfo/meminfo numbers. If no attempt captured the
   hierarchy, one plain launch + home settle captures it.

Session flow: hash-gated install → launch → settle on home →
census window → force-stop. No catalogue/event/ad clicks, no
stream playback, no screenshots.

## Census surface (agent)

Shape only, aggregated in-process, snapshot every 5 s + RPC final:

- **Crypto**: Cipher/MessageDigest/Mac/Signature/KeyStore (+
  KeyPairGenerator/KeyFactory/SecretKeyFactory, SecretKeySpec/
  IvParameterSpec/GCMParameterSpec/PBEKeySpec, KeyGenerator,
  SecureRandom, Base64, EncryptedSharedPreferences/MasterKey
  presence): algorithm names, counts, init modes, key/params class
  names, input/output **lengths**. Key/IV bytes never read.
- **Network**: HttpURLConnection/HttpsURLConnection/URLConnection
  (methods, status-code classes + codes, content lengths, header
  **names** from a well-known allowlist + value lengths), URL
  construction/open counts, Socket connect, InetAddress lookups,
  socket stream byte **volumes**, SSLContext protocol, OkHttp if
  resolvable by name (calls, methods, status classes, body
  lengths; `Request.Builder.url` argument never inspected,
  CertificatePinner.add count only), Cronet/WebView load counts
  (arguments never read). No hosts, URLs, headers values, bodies.
  Socket volumes are process-wide (ads/SDK included) — the report
  says so; they are not proof of app-backend traffic.
- **JNI verifier d/e/f**: declaring class is **discovered**, not
  assumed — direct `app.cricfy.tv.utils.DataStoreBridge` first,
  then a bounded `enumerateLoadedClasses` scan (≤20,000) for a
  `*DataStoreBridge` suffix. Declared methods are censused via
  reflection (name, native/static flags, arity, return-type label)
  and every declared method is hooked (native d/e/f and any Java
  wrappers): call counts, argument lengths / int buckets, return
  shape (byte[] length, boolean value, int **bucket** — never the
  magic int, never seed bytes, never the cert/package/version
  strings). If the class is not findable, the discovery record
  says `not_found` and the native module/export census is the
  evidence. Caveat: hooking a native method replaces its Java-side
  implementation and calls through; if that fails for a method,
  `hook_status` records `failed` for it.
- **Storage**: SharedPreferences get/put counts with **key names
  only** (identifier-shaped, non-opaque names; values never, value
  lengths for strings), file open/write/read shape by access
  **category** (app-private/files|cache|databases|shared_prefs|…,
  external-storage, system, …) + extension + `dataf` boolean,
  asset open shape (name length/extension/`dataf`), SQLite call
  counts + open category (SQL and table names never read).
- **Player/Media3**: MediaPlayer + ExoPlayer/Media3 builder,
  setMediaItem(s)/prepare/play/pause/stop/release/seekTo, listener
  registration counts, playback-state and player-error-presence
  shape, HLS/DASH media-source factory and HTTP data-source open
  counts. Nothing is played, so mostly surface/preload shape.
  Listener interfaces are not hooked (anonymous implementations
  would undercount); obfuscated Media3/OkHttp names resolve as
  `class_absent` in `hook_status`, honestly.
- **Native**: module presence + export census (JNI_OnLoad/Java_*
  names only, incl. `libdatastore_profile.so` size/exports),
  dlopen basenames, JNI_OnLoad/RegisterNatives counters if they
  happen after attach (in attach mode they usually predate it and
  read zero — honest, not a failure). JNINativeMethod name strings
  are never read.

## Redaction gate

`re/redact4.py` gates **every** output (`dynamic5.json`,
`dynamic5.md`, `dynamic5-logcat-redacted.txt`,
`dynamic5-hierarchy-shape.txt`): redact → residual scan (redact4
union a strict local scan) → drop any failing JSON leaf (path
recorded) and drop any failing text stream wholesale (placeholder
file + counts in JSON). `redaction.residual_total_after_prune`,
`dropped_fields`, and per-stream records are reported in JSON and
MD. If redact4.py cannot be imported, the gate degrades to the
local scan, text streams are dropped, and the degradation is
recorded — never silent. Full SHA-256 digests never enter outputs
(16-hex prefixes only; redact4 redacts ≥32-hex).

Exit codes: **0 whenever evidence was produced**, even if Frida and
all fallbacks failed (verdicts are inside the JSON). **2 only when
the APK hash gate fails** (missing APK, or size/SHA-256 mismatch
against the pinned round-4 values from `re4.yml`:
size `20168036`, SHA-256 prefix `43293f09dcd1a709…`, overridable
via `--expected-size` / `--expected-sha256`). Nothing is installed
or run when the gate fails, but the JSON/MD verdict files are
still written.

## What the coordinator must add to the workflow

Mirror the round-4 `runtime-dynamic` job; the dynamic leg becomes:

1. **Trigger paths**: add `re/dynamic5.py`, `re/frida_census5.js`,
   `re/round5-notes-dynamic.md` (and keep `re/redact4.py`) to the
   workflow `push.paths`, or rely on `workflow_dispatch`.
2. **APK download + hash gate** in the workflow as in re4
   (same URL/size/SHA-256 env pins). `dynamic5.py` re-gates the
   same values internally before install, so a workflow/script pin
   drift fails loudly (exit 2) instead of censusing the wrong APK.
3. **Frida pins (unchanged from round 4, record SHAs)**:
   - download `frida-server-16.7.19-android-x86_64.xz` from the
     Frida 16.7.19 GitHub release, `sha256sum` the `.xz` and the
     decompressed binary into the artifact (as re4 did), decompress
     to `tools/frida-server`, `chmod +x`;
   - `python3 -m pip install --user "frida==16.7.19"` and print
     the client version. Client and server versions must match
     exactly; do not let frida-tools drag the client to 17.x
     (Frida 17 removed the Java bridge from GumJS; the agent would
     report `java_bridge_unavailable`).
   - No extra packages are needed: strace/simpleperf/perfetto are
     probed on-device; ART tracing uses `am profile`. Do **not**
     push a strace binary in this round — `unavailable_not_present`
     is acceptable evidence; adding one is a separate decision
     (pin + SHA recording would be required).
4. **Emulator**: `reactivecircus/android-emulator-runner@v2.38.0`,
   API 34, `google_apis` (not playstore — `adb root` must work for
   frida-server), `x86_64`, pixel_6, KVM enable step as in re4,
   `emulator-boot-timeout: 600`, same emulator options.
5. **Invocation** inside the emulator script (after any runtime
   leg; dynamic5 force-stops and relaunches the app itself):

   ```sh
   python3 re/dynamic5.py --apk work/Crikfy_V7.5.apk --out-dir out \
     --package app.cricfy.tv --frida-server tools/frida-server
   ```

   Defaults already encode the design (both attempts, 20 s
   settle, 35 s collect per attempt, 20 s fallback windows,
   1100 s soft deadline). Note the exit code: the script exits 2
   **only** on APK hash-gate failure — do not mask it with
   `|| true` if the coordinator wants that gate to fail the leg;
   masking is safe for all other outcomes because they exit 0.
   If the runtime leg runs first in the same boot, dynamic5 still
   works (it clears logcat, force-stops, reinstalls with `-r`).
6. **Timeouts**: job `timeout-minutes: 60` as in re4 is ample.
   Worst-case dynamic5 wall clock is bounded by its 1100 s soft
   deadline plus bounded subprocess/thread timeouts (~25 min
   absolute worst case if every Frida call wedges and all
   fallbacks run; typical Frida-ok path ≈ 3–4 min). If a step
   timeout is set, keep it ≥ 30 min so verdicts, not the runner,
   end the leg.
7. **Residual gate step**: extend the re4 loop to the four
   dynamic5 outputs, e.g.:

   ```sh
   for f in out/dynamic5.json out/dynamic5.md \
            out/dynamic5-logcat-redacted.txt \
            out/dynamic5-hierarchy-shape.txt; do
     if [ -f "$f" ]; then
       python3 re/redact4.py --check < "$f" > /dev/null
       echo "$f residual-check rc=$?"
     else
       echo "$f MISSING"
     fi
   done
   ```

   (Fail the job on rc=3, as re4 did. The script already gates
   internally; this is the independent check.)
8. **Artifact**: upload only the four dynamic5 outputs plus the
   frida-server SHA record. Never the APK, trace files, hierarchy
   XML, or screenshots (none are produced in `--out-dir`).
9. **Final gate**: `out/dynamic5.json` must exist and be non-empty.
   Do not gate on `status == frida_ok` — `fallback`/`failed` with
   honest verdicts is a successful evidence run; read the verdicts.
10. **Retry policy**: as re4 — manual re-run max 2 attempts for
    infra failure (boot timeout/queue); never retry to hide a
    code failure or an app-specific attach refusal.

## Expected evidence

- `techniques[]`: ordered verdicts — frida import/server/connect/
  enumerate, control attach, both attach windows, fallback probes,
  each fallback or `skipped_frida_ok`, hierarchy, logcat.
- Per attempt: launch timing, settle liveness, attach/load
  seconds, collect liveness (died-after-attach seconds if it
  dies), snapshot count, hook installed/absent/failed counts,
  verifier discovery, full census (counters/labels/lengths/
  durations/hook_status/verifier/native) from the last snapshot.
- Interpretation shortcuts:
  - control `ok` + after-splash `attach_timeout` + immediate
    `ok` → timing/state-sensitive refusal, startup window works;
  - control `ok` + both app attaches timeout/error → app-specific
    anti-instrumentation is the leading explanation;
  - control fails → fix server/emulator first; app verdicts are
    not evidence about the app;
  - `partial_app_died` with snapshots → census up to death is
    valid; death timing is in the attempt record;
  - verifier `discovery: direct`, declared d/e/f native, hooked,
    but zero `verifier_*` counters in after-splash and non-zero
    in immediate → verifier runs at splash, as static rounds
    inferred; zero in both → it ran before even the immediate
    attach, or only on paths home-idle does not reach.
- Fallback evidence if Frida fails: ART trace size + method-name
  census (or not-profileable verdict), syscall summary census,
  simpleperf counters, plus logcat/hierarchy/dumpsys shape —
  strictly weaker than the Frida census and labelled as such.

## Honest limits

- Attach mode cannot see splash-time calls that complete before
  attach; the immediate window (~1 s after pid) still misses
  `Application.onCreate`-era work. Spawn would see it but is what
  timed out in round 4; re-trying spawn is out of scope here.
- Home-idle only by design: catalogue/player/network paths behind
  clicks or playback do not fire. Counters prove what home-idle
  does, not what the app can do.
- Abstract/interface hooks undercount overrides; obfuscated
  OkHttp/Media3 internals resolve absent; socket volumes are
  process-wide; header-name census is allowlist-shaped.
- ART trace method census is name-shape extraction from the trace
  header/records, not a full trace decode; counts are string
  occurrences, not call counts. The trace itself is deleted.
- strace/simpleperf attach to the app process (ptrace/perf) only
  as fallbacks; either may perturb or be refused — verdicts and
  app-liveness-after are recorded. No anti-tamper bypass is
  attempted anywhere in this slice: if the app refuses
  instrumentation, the refusal itself is the evidence.
- Unverified until CI runs it. First-run risks, in order: Frida
  attach behaviour on this emulator image, native-method hook
  replacement on d/e/f, `am profile` profileable refusal,
  simpleperf stat flag shape on API 34.

## Fix round — CI 50059339312 (dynamic census failed, job green)

Evidence: frida-server 16.7.19 started (pid present) and
enumerated, then the **control attach to `sleep` returned
ServerNotRunningError** — the server died on first attach. The app
then launched (`am start -W` TotalTime 3709 ms) and died ~2 s into
settle; immediately after, activity/input/window services were
gone ("Can't find service") for the immediate attempt and every
fallback (monkey rc 252/253, ART/strace/simpleperf all
`launch_failed`). Later in the **same boot** ui5.py launched the
app fine (cold 3237 ms). Logcat keyword categories:
native_datastore 110, root_emulator 95, network 92, crash 88,
instrumentation 8.

Ranked root-cause hypotheses:

1. **frida-server crashes on the injection path on this emulator
   image** (started + enumerated fine, died on attach to a benign
   verified-shape process). Candidate mechanisms: SELinux/ptrace
   refusal killing the server/helper, helper/agent extraction or
   exec failure, or the nohup/adb-shell process-group coupling.
   This is server mechanics, not app anti-tamper — the control
   proved that much, which is what it was for.
2. **Transient system_server collapse/restart** took the app down
   ~2 s after launch and left services missing for a window;
   everything after burned against dead services. The same-boot
   ui5 success proves the app, root, emulator and the on-device
   frida-server *file* do not by themselves kill the app, and that
   services recover. What triggered the collapse (frida helper
   remnants, memory pressure, emulator instability) is not
   distinguishable from that run's evidence — the fix makes the
   next run distinguish it.
3. App self-exit on detecting a *running* frida-server process at
   startup: weakened by (2)'s same-boot success, but the original
   order (server started before launch, and left dead-but-present
   after the control failure) could not exclude it. The new order
   excludes it by construction.
4. Control attach targeted a wrong pid (mis-parsed `$!`): no
   positive evidence, but it would explain a system-wide collapse,
   so it is now excluded by construction (comm check).

Changes in `re/dynamic5.py` only (boundary unchanged: shape only,
redact4 gate, timeouts everywhere, exit 0 with verdicts, exit 2
only on hash gate):

- **Server lifecycle**: binary pushed/chmod/`--version` once
  (`frida_server_push`); **no server process exists while the app
  launches/settles**. Control and each app attempt start a
  **fresh instance** at attach time, reconnect the client device
  handle, verify alive after 2 s + enumerate count, and stop it
  after. Start modes rotate: `daemonize` (`-D`, timeout-bounded),
  `nohup_loopback`, `nohup_default` (the failed shape),
  `nohup_all`; labels only in output (listen addresses would trip
  the IPv4 residual scan). A mode whose server **dies on attach is
  blacklisted** for the run; a control-proven mode goes first for
  app attempts. Control is retried **once on the next mode** if
  the server dies on attach. `--frida-server` is now required for
  the Frida route (no silent "try an already-running server");
  without it the verdict is `frida_server_push failed` and
  fallbacks still run.
- **Order**: wait-for-services → stop any server → launch +
  settle app → start fresh server → attach immediately.
  Trade-off: the immediate window now attaches ~4–5 s after pid
  (server start + enumerate) instead of ~1 s; still far earlier
  than after-splash, and it buys the discrimination in (3).
- **Death shape**: after any server death, app death in
  settle/collect, or launch failure: bounded logcat tail
  (`-t 1000`) + dmesg tail **category counts only** (frida-named,
  avc-denied, signal/segv, ptrace, helper/agent,
  permission-denied, system_server, zygote, oom/killed,
  tombstone, services-missing), dmesg availability/rc/bytes shape
  (text never emitted; unavailable is an expected shape), service
  state, server pid presence. Stored as `failure_shape`.
- **System-service guard**: `service check activity/window/input`
  (servicemanager answers while system_server is down) polled in
  a bounded recovery loop (≤90 s, deadline-capped) before the
  census, each control round, each attempt, **each fallback
  independently**, and the hierarchy launch; also after any death
  that leaves services down. Every wait is recorded in
  `system_services[]` (already-alive / recovered / polls / final
  state) and summarised in the MD. **Monkey runs only if
  `am start` fails AND services are alive**; wake/force-stop/
  uiautomator/dumpsys are likewise skipped against dead services
  instead of producing noise.
- **Fallbacks recover**: each fallback launch waits for services,
  ensures no frida-server is running, and **retries once** after a
  launch/pid/settle failure (riding out a system_server restart),
  so ART/strace/simpleperf are no longer all burned by one
  transient collapse. ART profile refusal is discriminated
  `unavailable_services_down` vs `unavailable_not_profileable`.
- **Discriminated verdicts** (new): `launch_failed_services_down`,
  `app_died_before_attach_services_down` vs
  `app_died_before_attach` (services alive + no server running ⇒
  app self-exit), `server_<verdict>` (start/connect/enumerate
  failure with app/services liveness recorded),
  `app_died_during_settle(_services_down)` for fallbacks;
  attempt records carry `frida_server_running_at_launch`,
  `server_mode`, `attach_status`, `server_died_on_attach`,
  `services_alive_at_app_death`. `status_reason` names the
  control verdict, attempt verdicts and blacklisted modes.
- Control sleep pid is **comm-verified** (`/proc/<pid>/comm ==
  sleep`) before attach; mismatch ⇒ no attach attempted.

Reading the fix CI: control ok on any mode + census ⇒ done.
Control dies on attach in every mode + failure_shape shows
avc/ptrace/signal counts ⇒ server/injection mechanics on this
image (next lever would be a different server version/image, a
coordinator decision — pins unchanged here). App dies in settle
with services alive and no server running ⇒ app self-exit on
root/emulator/file presence. App dies with services down +
system_server/zygote/oom shape ⇒ emulator collapse; the recovery
waits should still salvage later attempts/fallbacks in the same
run. Remaining risk: if frida-server 16.7.19 injection is
fundamentally broken on this image, no start mode fixes it — the
run then yields fallbacks + a clean discriminated verdict instead
of a census. Unverified until CI; nothing was run locally.
