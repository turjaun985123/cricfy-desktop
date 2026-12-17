# Cricfy TV APK — Reverse Engineering Report

Status: **awaiting first CI evidence run** (`.github/workflows/re.yml`).
Every claim below will be filled from CI artifacts only, separated
into Observed / Inferred / Unknown. No local RE was performed.

## Target identity (verified before RE)

- Source: https://cricfytvap.com.co/app/Crikfy_V7.5.apk
  (download-page button href; no redirect/ad observed)
- File: `Crikfy_V7.5.apk`, 20,168,036 bytes
- SHA-256: `43293f09dcd1a7090b9469305f90b46944fffaf440329c1b9e7876698b31b8ba`
  (exact match with the site's published table)
- Version 7.5 (build 54), package `app.cricfy.tv`, minSdk 23,
  targetSdk 36, Android TV launcher entry (per site table; to be
  confirmed from the manifest in CI evidence)
- Site describes it as a third-party aggregator listing outside
  streams; not on Google Play; site is not the developer.

## Method

REA (`rea-agents@7.2.0`) Android route
(`inspect_android_package`, `inspect_apk_signature`,
`search_android_classes`, class/method inspection) with the
doctor-prescribed jadx-headless-mcp JAR on Temurin JDK 21, plus a
direct JADX decompile and a scripted census — all on GitHub Actions.
Evidence: CI artifacts (census JSON/MD, REA evidence JSON, app-package
decompiled subset). The APK and wholesale decompiled tree are not
committed.

## Observed

_(filled from CI evidence)_

### Package, signing, manifest
### Code census (dex, classes, packages, obfuscation)
### Native libraries
### Assets and resources
### Network surface (hosts by shape, secrets redacted)
### Player stack
### Ads / analytics / remote config / update mechanism
### Security & privacy surface

## Inferred

_(architecture, screens/flows, data flow — each tied to evidence)_

## Unknown

_(what static RE cannot establish: runtime behaviour, server-side
logic, reflection/dynamic loading residue)_

## Feature matrix for the desktop clone

| Feature | Clone / Adapt / Not cloned | Why |
|---|---|---|
| _(filled after RE)_ | | |
