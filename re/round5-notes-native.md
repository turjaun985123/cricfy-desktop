# Round 5 slice C notes — native emulation + 66 unassigned + SBOM exact

Files in this slice (coordinator integrates; nothing here commits,
pushes, or edits workflows/report/app):

- `re/native5.py` — Unicorn synthetic-input emulation of the
  `libdatastore_profile.so` verifier shape + capstone CFG census
  fallback. Writes `<out-dir>/native5.json` + `native5.md`.
- `re/cluster5.py` — round-4 clustering reproduction, per-class
  fingerprint dump + clustering + best-guess for the
  still-unassigned classes, and SBOM-exact (class-set fingerprints,
  DEX version evidence, dependency graph). Writes
  `<out-dir>/cluster5.json` + `cluster5.md`.
- `re/round5-notes-native.md` — this file.

Both scripts hash-gate the APK themselves (size 20,168,036,
SHA-256 `43293f09…b8ba` prefix; full digest in-script) and exit
nonzero **only** on hash-gate failure. Every other failure is
recorded as a section error / degraded verdict and the script
exits 0. All output passes `re/redact4.py` redaction + residual
scan; digests/fingerprints are truncated to 16 hex chars so they
survive the ≥32-hex redaction rule as evidence prefixes.

## Workflow needs (static job, no emulator)

Reuse the round-4 static job shape (`re4.yml` `static-native`):
checkout, Temurin 21, APK download + size/SHA-256 gate, JADX
download + `re/jadx_run.py` decompile. Add:

1. **Pip pins** (new; `continue-on-error: true` so a pip failure
   degrades to the symbolic/DEX legs instead of killing the job —
   both scripts record missing unicorn/capstone as evidence):

   ```yaml
   - name: Install emulation pins (unicorn/capstone)
     continue-on-error: true
     run: |
       python3 -m pip install --user "unicorn==2.0.1.post1" "capstone==5.0.3"
       python3 -c "import unicorn, capstone; print(unicorn.__version__, capstone.__version__)"
   ```

   Pins are also stated in `native5.py` (`UNICORN_PIN` /
   `CAPSTONE_PIN`) and echoed into `native5.json`, with the
   observed installed versions beside them. Both packages ship
   abi3 manylinux wheels, so the runner's Python 3.12 is fine.

2. **Steps** (after JADX; order between the two is irrelevant):

   ```yaml
   - name: Round 5 native emulation shape
     continue-on-error: true
     timeout-minutes: 20
     run: |
       python3 re/native5.py --apk "${APK_PATH}" --out-dir out/deep5
       head -n 120 out/deep5/native5.md || true
   - name: Round 5 cluster66 + SBOM exact
     continue-on-error: true
     timeout-minutes: 40
     run: |
       python3 re/cluster5.py --apk "${APK_PATH}" \
         --jadx-dir out/jadx --out-dir out/deep5
       head -n 120 out/deep5/cluster5.md || true
   ```

   Defaults inside the scripts: native5 overall deadline 600 s,
   per-call instruction cap 500k, per-call wall cap 5 s;
   cluster5 deadline 900 s. `mkdir -p out/deep5` in the prepare
   step (scripts also create the out dir themselves).

3. **Ghidra/JADX reuse**: JADX tree is required for cluster5's
   reproduction leg (same tree round 4 used; `cluster5.py` imports
   `deep3_sources` + `deep4_static` and re-runs their exact
   clustering inputs/rules). Ghidra is **not** needed by either
   script — native5 re-derives offsets from ELF structure +
   capstone instead of consuming round-4 pseudocode. If the
   coordinator wants a cross-check, the round-4 `native4/` census
   artifact can be eyeballed against `native5.json`
   `capstone_census.functions` (start offsets, roles), but no
   script input depends on it.

4. **Redaction gate + artifact**: add `out/deep5/native5.json`,
   `out/deep5/native5.md`, `out/deep5/cluster5.json`,
   `out/deep5/cluster5.md` to the `redact4.py --check` residual
   gate list and to the uploaded artifact paths; add the four
   files' existence to the final gate if the coordinator wants
   them mandatory. Push-trigger paths should add
   `re/native5.py`, `re/cluster5.py` (and this notes file only if
   desired).

## Expected evidence

### native5

(Fix round 2 below supersedes the `jni_table` gating and the
emulation lifecycle described here: emulation now starts from
the dynsym JNI_OnLoad export and RegisterNatives capture, and
the static table is optional evidence.)

- `elf`: segments/sections/imports/exports/relocations of the
  arm64 profile library, re-derived (imports expected: 5 libc).
- `jni_table`: JNINativeMethod triples found by stride-24 scan of
  non-executable segments with relocation-resolved pointers;
  `expected_jni_check` verdicts for `d ()[B`, `e ()I`,
  `f ([BLjava/lang/String;Ljava/lang/String;I)Z`.
- `capstone_census`: discovered function count vs round-4's 22
  (heuristic discovery — a differing count is reported with the
  reason class, not hidden), call-graph shape, per-function
  branch/call/xref shape, JNIEnv slot-load candidates, scored
  SHA-256-core candidates (K/IV ADRP xrefs, ror/extr and eor/and
  density, immediate-64).
- `emulation`: lifecycle per fresh instance
  (.init_array → JNI_OnLoad with RegisterNatives capture
  cross-checked against the static table → one entry), behind a
  fake JNIEnv/JavaVM. Fixed synthetic matrix only:
  `d()`/`e()` fresh ×2 + same-instance second call; `f(...)`
  10 length/int cases + null byte[] + null String + determinism
  repeat. Recorded: output **length** contract, boolean/int
  return shape, phase sequences (JNI slot categories, import and
  internal-call events), global-write counts, unhandled
  JNI-slot/import counts, determinism booleans (outputs compared
  in memory only).
- `hash_core_direct`: ≤3 documented ABI hypotheses for the top
  core candidate (compression(state,block); one-shot
  out-first/data-first vs standard SHA-256 of a synthetic input,
  boolean only), canary-checked buffers.
- `verdict`: `emulation_shape_established` /
  `emulation_partial…` / `symbolic_only` /
  `elf_table_census_only`, with blockers listed.

### cluster5

- `unassigned66.reproduction`: v2 + v3 counts vs the round-4
  headline. Note the arithmetic: 4,272 − 4,128 = 144 remaining =
  66 still-unassigned + 78 v3 low-candidates (not counted as
  assigned in round 4). All three numbers are reported;
  `matches_round4_headline` flags drift instead of assuming it.
- `unassigned66.per_class_fingerprints`: one row per
  still-unassigned class — DEX fingerprint (superclass,
  interfaces, access flags, declared method/field counts,
  invoke/field/type owner packages, method vocabulary,
  const-string **categories** only, annotation types, shape
  flags, code-walk completeness), jadx shape, v3 prediction,
  labelled-neighbour vote, and a combined best guess
  (neighbour vote + NB + fingerprint + DEX anchors) with
  confidence capped at `v5-medium`; only `v5-medium` counts
  toward the assigned total. The 78 low-candidates get the same
  treatment under `low_candidate_fingerprints` /
  `low_candidate_guess_summary` /
  `clusters_among_low_candidates`, never added to the headline.
- Name mapping (fix after CI run 50059339312, which reproduced
  the headline exactly but emitted empty fingerprints/guesses,
  floor 0 of 0, `defpackage_class_defs=0`, and all 66 in
  `missing_from_dex`): R8 classes are in the DEX **default
  package** (`La9;`, package `""`); jadx presents them as
  `defpackage.a9`. `cluster5.py` now canonicalises every
  DEX-derived name to jadx form in `descriptor_to_fqcn`
  (`a9` → `defpackage.a9`; `dex_fqcn` inverts it), covering
  class_defs, superclass/interfaces, invoke/field/type owners,
  field types, annotation types, the dependency graph and the
  DEX inventory. Expected next CI: `defpackage_class_defs` ≈
  the R8 mass (jadx total 4,272, modulo jadx/DEX count deltas),
  `missing_from_dex` empty (or only genuinely renamed
  synthetics, now listed as `defpackage.*`),
  `per_class_fingerprints` = 66 rows, non-empty
  `guess_summary` with floor `N of 66`, clusters computed, and
  a `defpackage` node with real class_defs/edges in the graph.
- `unassigned66.clusters_among_still_unassigned`: Jaccard
  connected components over fingerprint features + singletons.
- `unassigned66.honest_floor`: how many stay unassigned and why
  (tiny R8-synthesised shapes, thin/split neighbourhoods).
- `sbom_exact.table`: per dependency — present, exact version
  only for unique high/medium evidence, candidates, evidence
  list (round-4 leg merged with DEX static VERSION fields,
  DEX token+version strings, @Metadata mv), class-set +
  API-surface fingerprint prefixes with class/method counts,
  submodule fingerprints (e.g. `androidx.media3.*`), and a
  narrowed constraint only where a mechanism supports one
  (Media3 release-train co-versioning, Kotlin metadata floor,
  Firebase BoM non-pinning, OkHttp/Mintegral bundling note).
- `sbom_exact.dependency_graph`: nodes (app / defpackage / deps /
  platform) + class-pair reference edges from DEX refs.
- `sbom_exact.special_verdicts`: AdMaven present, AdMob absent
  (dead), Mintegral present — each re-derived, not assumed.
  Round-4 partials (Firebase Analytics 23.2.0 / Crashlytics
  20.1.1 low, OkHttp 3.12.13 medium, Kotlin 2.0.0 low) are
  re-graded by the merged evidence; low evidence stays a
  candidate, never an exact claim.
- Player split (fix after CI run 50059339312 claimed
  `media3_exoplayer` exact 2.8.4 medium): round 4 established
  2.8.4 is Mintegral's **bundled ExoPlayer2**, not app Media3.
  `cluster5.py` now splits player evidence and named classes
  into app `androidx.media3` vs `bundled_exoplayer2`
  (`com.google.android.exoplayer{,2}.*`, `ExoPlayerLib/` UA,
  exoplayer-token and 2.x evidence) before any exact claim.
  Expected next CI: the media3 row is labelled
  `androidx.media3 (app player)`, present only on app-side
  proof, exact only if an app-side 1.x marker pins it
  (otherwise present/version-unpinned with the exclusion stated
  in `constraint`); 2.8.4 appears only under
  `bundled_exoplayer2` / `player_split.bundled_exoplayer2` /
  `special_verdicts.bundled_exoplayer2` at medium, attributed
  to the Mintegral-bundled player, and the Media3 fingerprint
  counts app classes only.

## Fix round 2 (after CI 50062546064)

CI 50062546064 static job succeeded but native5 verdict was
`emulation_infeasible_no_table`: the static JNINativeMethod scan
re-derived 0 entries, d/e/f `not_found`, capstone functions=1,
hash-core candidates []. Round-3/4 Ghidra had already proved
`libdatastore_profile.so` (arm64, 7,952 B) registers
d()->byte[], e()->int, f(byte[],String,String,int)->boolean via a
RegisterNatives candidate, with 22 functions and memset/strlen-
family imports. Conclusion: the table is built dynamically
(stack/relocated/constructed inside JNI_OnLoad), not stored as a
static stride-24 table, and the old seed set (static table +
STT_FUNC exports + .init_array, unbounded bodies) collapsed to
one swallowed body. Changes in `re/native5.py` only (this notes
file aside; no workflow change needed -- same pins and steps):

- **Emulation no longer requires a static table.** The
  `no_jni_table_entries` / `emulation_infeasible_no_table` gate
  is gone. A registration-discovery instance runs first:
  .init_array -> dynsym `JNI_OnLoad` export -> fake JavaVM/JNIEnv
  -> RegisterNatives capture (class-name shape = category +
  descriptor/segment lengths, never the descriptor text; method
  names/signatures; fnPtr offset + class
  image_exec/image_other/outside_image/null; per-call count arg,
  table-pointer class stack/image/heap, per-entry read errors).
  Captured d/e/f are then called with the same fixed synthetic
  matrix (lengths/determinism only; d() bytes never emitted,
  hashed, or fed to f()). Every matrix instance re-runs
  JNI_OnLoad and re-captures in-instance; a static-table entry
  is only a labelled `static_table_fallback` for a name capture
  missed. The static scan remains as optional cross-check
  evidence with an `interpretation` field stating 0 is the
  expected dynamic-table shape.
- **Fault path is evidence, not a dead end.** If JNI_OnLoad
  faults/caps/aborts, `registration_discovery.fault_shape`
  records kind, Unicorn detail, PC class/image offset,
  invalid-memory shapes, and counts captured before the fault,
  plus `partial_phase_sequence`; entries captured before the
  fault are still called, labelled
  `entry_call_after_onload_fault`. New verdicts:
  `emulation_infeasible_no_registration_captured`,
  `emulation_infeasible_no_onload_or_table`,
  `emulation_infeasible_entry_calls_faulted` (replacing the
  generic/no-table names). A synthetic TLS page
  (TPIDR_EL0/TPIDRRO_EL0 + canary slot) removes the
  null-page canary-load fault shape; init_array pointers
  outside the image are skipped and recorded.
- **Capstone discovery rebuilt.** Seeds: ALL defined dynsym
  function symbols (FUNC/GNU_IFUNC any bind, plus JNI-named or
  sized NOTYPE; linker symbols excluded), .init_array, ELF
  entry, function-pointer relocations (RELATIVE/ABS64 into
  exec, PLT excluded), static-table entries, and a .text
  prologue sweep (prologue/paciasp/bti after ret/unconditional
  branch/padding; candidates covered by another body pruned,
  BL/tail targets kept and relabelled). Recursive BL/tail-call
  targets are decoded from instruction encodings, not capstone
  `op_str`. Bodies are bounded by dynsym st_size / next seed /
  segment end (`bound_bytes`/`bound_kind` per function) so one
  body cannot swallow fnPtr-only neighbours. Xref tracking now
  covers ADR, LDR-literal, mov-reg propagation, ADD-result
  addresses, and SHA-256 K/IV in big-endian as well as
  little-endian word order; the LDR-unsigned decoder no longer
  matches STR. The count is reported honestly against 22:
  `function_count_delta_vs_round4`, `seed_provenance_counts`,
  `discovered_seed_counts`, sweep candidate/pruned counts --
  no forced match. Hash scoring also emits
  `hash_core_below_threshold_top` so a near-miss core is visible
  instead of an empty list.
- **Expected evidence next CI:** `emulation.
  registration_discovery` with `jni_onload_status` (ideally
  `returned`), `registered_captured` = d/e/f with expected
  signatures and `image_exec` fnPtrs, class shape, table-pointer
  class (stack would confirm the dynamic-table diagnosis),
  `expected_jni_check` all `match`; `entry_resolution` sources
  `register_natives_capture`; matrix completion + length
  contract + determinism as before; verdict
  `emulation_shape_established`/`emulation_partial` -- or, if
  OnLoad faults, the fault shape + partial phases naming exactly
  where it stopped. Capstone: function count near 22 with
  provenance showing dynsym/sweep/BL mix (exact 22 not
  guaranteed; delta + provenance are the record), and a
  hash-core candidate at score >= 4 or a below-threshold top
  entry explaining the miss. Boundary, redaction, pins, and
  exit codes (nonzero only on APK hash-gate failure) unchanged.
  No local runs; CI is the judge.

## Honest limits

- **Emulation is shape, not behaviour.** The fake JNIEnv returns
  neutral values for unhandled slots (Call*Method, Get*Field, …;
  counts recorded per run), so any path depending on real Java
  return values diverges from on-device behaviour. String
  encoding is observed only via which getter slots fire under
  synthetic ASCII. Timing/threading/linker order beyond
  .init_array + JNI_OnLoad are not modelled. `d()` output bytes
  never leave memory and are never fed into `f()`; the synthetic
  matrix is fixed in advance with no adaptive search, so nothing
  here is a bypass, patch, or key/expected-value extraction.
- **Function discovery is heuristic.** Recursive BL/tail-call
  discovery with sequential ADRP tracking can miss shared-body,
  thunk, or computed-target functions and can over-extend a body
  past its first `ret`; counts are reported against round 4 with
  that caveat. Vtable-slot loads are candidates, not proof.
- **Hash-core ABI hypotheses may all miss.** A wrong-ABI fault is
  recorded as shape evidence; the `f()`-path runs still exercise
  the core in situ either way.
- **66-class guesses are uncalibrated.** The combiner rule is
  stated in-script, confidence is capped at medium, and the
  floor is reported plainly. Neighbour labels inherit round-3/4
  inference error.
- **SBOM fingerprints claim no version alone.** They are the
  canonical class-set/API hashes a future Maven/AAR comparison
  would match; this leg downloads no AARs, so exact versions come
  only from in-APK markers. Obfuscated (defpackage) SDK mass is
  invisible to named-class fingerprints — presence evidence
  (meta-data, components, string markers, graph edges from
  defpackage) is the compensating signal, as in round 4. The
  bundled-ExoPlayer2 attribution to Mintegral is inherited from
  round 4; this leg re-derives the 2.8.4 marker and the split,
  not the bundling owner.
- **No local verification.** Per workspace law nothing was built,
  run, or tested locally; CI is the judge. First CI run should be
  read for: pip pin availability, `jni_table.entry_count`,
  emulation completion counts, reproduction headline match, and
  residual-scan totals.
