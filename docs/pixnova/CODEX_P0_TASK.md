# Pixnova VPN — Codex P0 Build Audit

> **Phase:** P0 / read-first build audit. **Do not modify app code, publish packages, upload to stores, or touch production VPN servers.**

## Objective

Use the fork of [YuanDevTeam/OneXray](https://github.com/YuanDevTeam/OneXray) as the base for **Pixnova VPN**. Our first milestone is to confirm the unmodified upstream app can be built in a reproducible development environment, especially for iOS and macOS (including Intel Macs).

User preference: preserve OneXray's existing clean, ad-free and essential-feature interface. After a passing build baseline, adjust only what is necessary for **white minimalist design**: main background `#FFFFFF`, neutral gray card `#F6F6F6`, primary text/action `#171717`, secondary text `#8E8E93`; green/red only for connection states. **No deep blue, gradient, neon styling, ads or unnecessary new features.**

## Verified repository information (inspection only, not a successful build)

- Fork: `sunytonyli/pixnova-onexray`; default branch `main`.
- `pubspec.yaml` declares `Flutter >=3.50.0` and `Dart >=3.14.0 <4.0.0`; version `26.11.7+1` at the time of inspection.
- The repository has `ios/`, `macos/`, `ios/tunnel/`, `macos/tunnel/`, `.github/workflows/build.yml` and `validate.yml`.
- Upstream's `readme/FIRST_RUN.md` and `build_scripts/README.md` require a **sibling checkout** of `https://github.com/XTLS/libXray.git` to prepare native libraries and Geodata. This differs from Clash Mi's unresolved private/local Dart packages. Check exact libXray ref and build reproducibility; do not assume it succeeds.
- An existing root `AGENTS.md` contains upstream engineering instructions. **Read it and follow its existing constraints; do not overwrite it.**
- Main license GPL-3.0, with `LICENSE-EXCEPTION` limited to a provider's exclusive VPN service and not a general third-party subscription client. Keep the planned configurable client GPL-compliant and preserve attribution and notices. Audit third-party components.

## P0 task checklist

1. Inspect `AGENTS.md`, `pubspec.yaml`, `readme/FIRST_RUN.md`, `build_scripts/README.md`, `docs/validation.md`, `swift/`, `ios/`, `macos/`, and Apple-related GitHub workflows. Ground claims in source paths and relevant lines.
2. Establish a reproducible dependency graph: Flutter/Dart, Go (from libXray's go.mod), Python 3.12+, LLVM/libclang, Xcode, SwiftPM, native `LibXray.xcframework`, FFI generated code, Geodata and any signing requirements. Identify exact versions/commits where available.
3. In a suitable environment, attempt only **non-publishing** setup / static checks. If unavailable or offline, record precise blocker and commands to reproduce. Never claim a successful iOS/macOS build without logs.
4. Confirm how Apple's Network Extension, `tunnel` targets, Bundle IDs, App Group, entitlements and signing work. Distinguish simulator compilation from actual-device VPN functionality. Investigate Intel Mac compatibility and minimum macOS version.
5. Audit shipped support, with explicit source locations, for VLESS Reality, VLESS WebSocket TLS, custom links/QR/subscriptions, Smart/Custom routing, Apple direct rules, DNS settings, failover/health checks and reconnect. Do not promise future functionality merely from Xray-core support.
6. Review the GitHub Actions configuration to propose a **safe validation-only** CI job. Existing build scripts may upload to TestFlight/App Store; do not trigger release/packaging workflows and do not request or access signing secrets during P0.
7. Assess GPL-3.0 and the VPN Provider Exception in the context of keeping arbitrary third-party configuration/URL imports. Document obligations and any unknown third-party license conditions.
8. Outline minimal future modification plan after green build: preserve design, do not rewrite core, white theme only where needed, optional brand name and icons, functionality only if demonstrated missing.

## Requested deliverables

Write these files under `docs/pixnova/` so they don't overwrite upstream docs:

- `ARCHITECTURE.md`: source-backed modules, native bridge, data/control flow.
- `BUILD_BASELINE.md`: exact environment, dependencies, commands and actual evidence. Use **UNVERIFIED** for unexecuted steps.
- `FEATURE_AUDIT.md`: feature-by-feature present/partial/missing matrix supported by code paths.
- `LICENSE_RISK.md`: GPL/exception and third-party dependency review.
- `DEVELOPMENT_PLAN.md`: P1 build → P2 white minimal visual tweaks → P3 missing user-requested functionality → P4 iOS/macOS tests, with acceptance criteria.
- `UI_DESIGN_SPEC.md`: minimal changes to retain OneXray's existing layout, default pure-white theme, no ads.

## Restrictions and acceptance

- First inspect, then document; **no business code, dependency overrides, release workflows, entitlements, signing settings or VPN server settings changed in P0**.
- No real server credentials, UUIDs, subscription URLs, signing certificates, tokens or keys in the repo or logs.
- Preserve the existing `AGENTS.md` and license files.
- Documentation commits may be pushed to an independent branch; create/update a **Draft PR**, never merge automatically.
- Report static checks, network access, CI availability, actual build, simulator test and true VPN device test **separately**.
- Stop at P0 with explicit blockers and recommended P1 decision.

## User-owned workflow

Fork owner will review PRs. This document is a task specification, **not evidence that Codex Cloud has been launched or that any build was run**.
