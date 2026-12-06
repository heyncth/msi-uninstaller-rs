# msi-cleaner — Technical Design Document

**Status:** Draft for approval — no application source code until approved  
**Source:** `MicrosoftProgram_Install_and_Uninstall.meta.diagcab` (Microsoft, latest download; payload SHA-identical to workspace copy, signature-only delta)  
**Source extraction:** 137 files via `7z x`; core logic in `MSIMATSFN.ps1` (2369 lines)  
**Target:** Rust binary `msi-cleaner`

---

## 1. Purpose

Port the Microsoft diagnostic/repair package `MicrosoftProgram_Install_and_Uninstall.meta.diagcab` to a standalone Rust tool that:

1. Detects the three Windows Installer failure modes encoded in this cab.
2. Force-uninstalls stuck MSI products with pre-delete backup and restore-point protection.
3. Repairs missing/mismatched `LocalPackage` and patch-cache registry entries.
4. Clears the `msiserver\Wow64` flag left by prior tooling.

---

## 2. Scope

### 2.1 In scope — three root causes (from extracted cab)

| # | Root cause | Detect (TS/VF) | Repair (RS) | Primary sources |
|---|------------|----------------|-------------|-----------------|
| 1 | **Wow64Detect** | Read `Wow64` value `== "1"` under `HKLM\SYSTEM\CurrentControlSet\Services\msiserver` | Delete that value | `TS_Wow64Detect.ps1`, `RS_Wow64Detect.ps1` |
| 2 | **RapidProductRemoval** | Product fails `MsiConfigureProduct` uninstall; ARP/components left behind | Force-uninstall + registry product-key removal + LPR (non-shared components, shim rules, ARP) | `TS_/RS_/VF_RapidProductRemoval.ps1`, `MSIMATSFN.ps1` (`UninstallProduct`, `RapidProductRegistryRemove`, `LPR`) |
| 3 | **MissingPatchCache** | `LocalPackage` (`.msi`/`.msp` under `C:\Windows\Installer`) missing/mismatched; patch keys under `Patches` / `AllPatches` bad | Re-register or repair `LocalPackage` + patch registry | `TS_MissingPatchCache.ps1`, `RS_MissingPatchCache.ps1`, `MSIMATSFN.ps1` (`FixPatchTSRS`, `FixMSITSRS`) |

Entry flow (from `DiagPackage.diagpkg`): `Win8GlobalDetector.ps1` → `MF_WindowsInstaller.ps1` → per-root-cause TS (test) / RS (repair) / VF (verify) scripts.

### 2.2 Non-goals / exclusions

- No guessed `Components` / `Features` / `UpgradeCodes` / `SharedDLLs` arrays — LPR derives deletes from live APIs (`MsiEnumComponents`, `MsiGetComponentPath`, `MsiEnumClients`).
- No `InProgress` key cleanup, no `msiexec.exe` process killing — not present in this cab; gated behind explicit future request only.
- No locale/`strings.psd1` port, no WTP dialog UI, no Authenticode/catalog verification, no `Win8Library`/`CL_Win8Helper` dispatcher plumbing beyond what the three root causes need.
- `shim.xml` product-specific LPR rules: parse embedded cab XML directly (`include_str!` + `quick-xml`); no JSON convert step.

### 2.3 Source file map (cab → port)

| Cab file | Role | Port target |
|----------|------|-------------|
| `MSIMATSFN.ps1` | Core library: GUID codec, uninstall, RPR, LPR, backup XML, FixPatch/FixMSI | `guid.rs`, `msi_api.rs`, `backup.rs`, `cleaner.rs` |
| `TS_/RS_/VF_RapidProductRemoval.ps1` | Detect / repair / verify product removal | `scanner.rs`, `cleaner.rs` |
| `TS_/RS_Wow64Detect.ps1` | Detect / clear `msiserver\Wow64` | `scanner.rs`, `service.rs` |
| `TS_/RS_MissingPatchCache.ps1` | Detect / repair LocalPackage + patches | `scanner.rs`, `cleaner.rs` |
| `shim.xml` | LPR per-product rules | embedded `assets/shim.xml` via `include_str!` + `quick-xml` |
| `DiagPackage.diagpkg` | Flow XML (3 root causes) | CLI subcommand mapping (`diagnose` / `uninstall` / `repair-patches` / `fix-wow64`) |
| `MF_WindowsInstaller.ps1`, `Win8GlobalDetector.ps1`, `Win8RC.*.ps1` | Orchestration | `main.rs` only as needed; no dialog layer |

---

## 3. Architecture

### 3.1 Crates

| Crate | Purpose | Notes |
|-------|---------|-------|
| `windows` | MSI APIs, services, COM | Features: `Win32_System_ApplicationInstallationAndServicing`, `Win32_System_Services`, `Win32_System_Com` |
| `windows-sys` | `SRSetRestorePointW` + structs | Feature: `Win32_System_Restore`; dynamic `srclient.dll` load still required at runtime |
| `winreg` | Registry open/read/delete | `delete_subkey_all` = `RegDeleteTreeW`; `KEY_WOW64_64KEY` flags |
| `clap` | CLI | |
| `anyhow` | Error propagation | |
| `quick-xml` | `shim.xml` parse only (LPR rules) | backup XML records are hand-emitted, not parsed |
| `log` + `env_logger` | Logging | every non-zero `nStatus` / MSI return logged |

**Forbidden:** `winapi` (abandoned upstream).

### 3.2 Module layout

```
msi-cleaner/
  Cargo.toml
  src/
    guid.rs      # CompressGUID + unit tests (no decompress: all boundaries stay compressed)
    msi_api.rs   # thin unsafe wrappers over msi.dll (no policy logic)
    backup.rs    # restore point, registry/file XML backup, recovery script
    scanner.rs   # read-only detection (3 root causes) + shim config load
    cleaner.rs   # ordered repair/uninstall; abort if backup incomplete
    service.rs   # msiserver\Wow64 read/delete only (OQ-3: no service stop)
    main.rs      # clap CLI
  tests/         # integration fixtures (GUID pairs, XML schema)
```

### 3.3 Data flow

```mermaid
flowchart LR
  CLI[main.rs CLI] --> SC[scanner.rs]
  CLI --> CL[cleaner.rs]
  SC --> MA[msi_api.rs]
  SC --> SR[service.rs]
  CL --> MA
  CL --> BK[backup.rs]
  CL --> G[guid.rs]
  BK --> RS[SRSetRestorePointW]
  BK --> REG[winreg XML export]
  MA --> MSI[msi.dll]
```

---

## 4. Module specifications

### 4.1 `src/guid.rs`

| Function | Spec |
|----------|------|
| `compress_guid(&str) -> String` | Brace input, length 38: `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}`. Per `MSIMATSFN.ps1:459-471`: `Reverse(s[1..9]) + Reverse(s[10..14]) + Reverse(s[15..19]) + Reverse` of 2-char pairs `s[20..36]`. Output = 32 hex chars, no dashes/braces (registry `Products\<CGUID>` key form). |

**Tests:** ≥4 fixed pairs; substring-slice semantics; bad-input rejection. No decompress: registry/API boundaries all stay in compressed form (braced form in, compressed out).

### 4.2 `src/msi_api.rs`

Thin `unsafe` wrappers only — no business logic. All functions return `Result<T, MsiError>` with `UINT` code preserved.

| Wrapper | Underlying |
|---------|------------|
| `set_internal_ui_none()` | `MsiSetInternalUI(INSTALLUILEVEL_NONE, null_mut())` |
| `configure_product_uninstall(product_code)` | `MsiConfigureProductW(code, 1, 2)` — see invariant I1 |
| `enum_products()` | `MsiEnumProducts` |
| `get_product_info(product, property)` | `MsiGetProductInfo` (`ProductName`, `LocalPackage`, …) |
| `enum_components(product)` | `MsiEnumComponents` |
| `get_component_path(component)` | `MsiGetComponentPath` |
| `enum_clients(component)` | `MsiEnumClients` — shared-component check |
| `extract_patch_guid(msp_path)` | `MsiExtractPatchXMLData` + parse `PatchGUID` attr |
| `open_product_code(msi_path)` | `MsiOpenDatabase` → `MsiDatabaseOpenViewW` → `MsiViewExecute` → `MsiViewFetch` → `MsiRecordGetStringW` (`SELECT Value FROM Property WHERE Property='ProductCode'`) |

### 4.3 `src/backup.rs`

Original format parity (not `.reg`): recovery must re-apply through the same XML templates the PS tool emits.

| Item | Spec |
|------|------|
| Restore point | `RestorePoint::create(description) -> Result<i64 seq>` — COM security init, dynamic `srclient.dll`, log `nStatus`, throttle detection (I4); failure modes per §5 |
| Registry backup | Stamp `RPRTAG=Backup` on target key → export tree to `registryBackupTemplate.xml` record under `%SystemDrive%\MATS\<ProductCode>\` |
| File backup | Copy to `%SystemDrive%\MATS\<ProductCode>\FileBackup\` + emit `FileBackupTemplate.xml` |
| Recovery script | Copy `templates/RestoreYourFilesAndRegistry.ps1` (`build.rs` ships it; `__MATS_DIR__` substituted) — emitted **RPR/force path only**, original parity (`MSIMATSFN.ps1:1391`) |
| Completeness check | `assert_backup_complete(product)` — cleaner refuses deletes unless backup artifacts exist and parse |

### 4.4 `src/scanner.rs` (read-only)

| Check | Source logic |
|-------|--------------|
| `list_products()` | `MsiEnumProducts` + `MsiGetProductInfo` → `{code, name, local_package, healthy}` |
| `detect_local_package_missing()` | `FixMSITSRS` TS branch: `LocalPackage` value points at missing `C:\Windows\Installer\*.msi`/`.msp` |
| `detect_patch_cache_issues()` | `FixPatchTSRS` TS branch: `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\Userdata\*\Patches` + `...\AllPatches` vs on-disk cache |
| `detect_wow64_flag()` | `HKLM\SYSTEM\CurrentControlSet\Services\msiserver` value `Wow64 == "1"` |
| `load_shim_rules()` | `include_str!("../assets/shim.xml")` → `quick-xml` → typed rules; `resolve_shim_for(product)` applies current OS Build/Language |

### 4.5 `src/cleaner.rs`

Strict ordering; **abort if backup fails or is incomplete** (I5).

**Uninstall flow:**

```mermaid
flowchart TD
  A[MsiSetInternalUI INSTALLUILEVEL_NONE] --> B[MsiConfigureProductW product 1 2]
  B --> C{rc == 0?}
  C -->|yes| D[Emit recovery artifacts]
  D --> E[LPR]
  C -->|no| F{--no-restore?}
  F -->|no| G[Create restore point]
  F -->|yes| H[Log warning: proceeding without restore point]
  G --> R[RapidProductRegistryRemove]
  H --> R
  R --> E
```

**`rapid_product_registry_remove(cguid)`** — three explicit locations, backup-then-delete each (never bare HKCR, I2):

1. Per-SID: `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\Userdata\<SID>\Products\<CGUID>`
2. `HKLM\SOFTWARE\Classes\Installer\Products\<CGUID>` (machine; `KEY_WOW64_64KEY`)
3. `HKCU\Software\Microsoft\Installer\Products\<CGUID>`

**`lpr(product)`** (port of `MSIMATSFN.ps1:1788-1809`):

1. Build delete list: `MsiEnumComponents` + `MsiGetComponentPath`; skip component if `MsiEnumClients` shows any other client (shared rule I3); apply `shim.xml` rules; apply ARP entry rules.
2. Enable System Restore (best-effort, log).
3. Backup files + registry (required).
4. Restore point (unless `--no-restore`).
5. `DeleteFilesFromXML` → `DeleteRegistryKeysFromXML`.
6. Emit `RestoreYourFilesAndRegistry.ps1` — **RPR/force path only** (original emits at `MSIMATSFN.ps1:1391`; success-path uninstall skips it).

**Repair flows:** `repair_local_package()` / `repair_patch_cache()` — full `FixMSITSRS` / `FixPatchTSRS` TS-detect + RS-repair bodies: `Enable-ComputerRestore` first, restore point (unless `--no-restore`), then SID × product × Patches walk, `CleanUpPatches` multistring rewrite, `CheckandFixHKCR` (shallow + deep), dead `AllPatches` key removal, `LocalPackage` rebuild from `check_cache_files_msi`. Registry deletes/backups recorded under `%SystemDrive%\MATS\_patch_repair\`.

### 4.6 `src/service.rs`

- Read/delete `Wow64` under `HKLM\SYSTEM\CurrentControlSet\Services\msiserver` (faithful to cab; RS deletes the value regardless of content, TS gates on `== "1"`).
- No service stop (OQ-3 resolved: not in cab, dropped).

### 4.7 `src/main.rs` — CLI

```
msi-cleaner list
msi-cleaner diagnose [--product GUID]
msi-cleaner uninstall --product GUID [--yes] [--no-restore]
msi-cleaner repair-patches [--yes]
msi-cleaner fix-wow64
```

`--yes` required for mutating commands when not interactive; `--no-restore` gates restore-point skip with explicit warning (I4).

---

## 5. Critical invariants

| ID | Invariant |
|----|-----------|
| **I1** | `MsiConfigureProductW(code, 1, 2)` kept **verbatim**: `1 = INSTALLLEVEL_MINIMUM`, `2 = INSTALLSTATE_ABSENT`. Preceded by `MsiSetInternalUI(INSTALLUILEVEL_NONE, null_mut())`. Level arg ignored by MSI when state ≠ `INSTALLSTATE_DEFAULT`; silent UI comes from `MsiSetInternalUI`, not from `2`. Comment enum names in code so nobody "fixes" the literals. |
| **I2** | **Never mutate/delete through bare `HKCR`.** Reads may use merged view; all deletes open explicit hives with `KEY_WOW64_64KEY`: `HKLM\SOFTWARE\Classes\Installer\Products\<CGUID>`, `HKCU\Software\Microsoft\Installer\Products\<CGUID>`, per-SID `...\Installer\Userdata\<SID>\Products\<CGUID>`. |
| **I3** | **Shared component rule:** LPR skips any component where `MsiEnumClients` reports another product as client. No hardcoded component arrays. |
| **I4** | **Restore point (`SRSetRestorePointW`):** (a) `CoInitializeEx` + `CoInitializeSecurity` allowing NetworkService/LocalService/System callbacks before first call; (b) `LoadLibrary("srclient.dll")` + `GetProcAddress` — no static link; (c) log every non-zero `nStatus` with code (`ERROR_SERVICE_DISABLED`=1058, `ERROR_DISK_FULL`, `ERROR_BAD_ENVIRONMENT`, `ERROR_TIMEOUT`); (d) **Windows 8+ 24h throttle returns TRUE + `ERROR_SUCCESS` + unchanged sequence number** — treat as warning, never silent success; (e) proceeding without a restore point only via `--no-restore` + logged warning. |
| **I5** | Cleaner **aborts** if backup artifacts are missing/incomplete/unparseable. No delete without backup. |
| **I6** | Uninstall order fixed: UI NONE → `MsiConfigureProductW(1,2)` → rc==0: LPR (recovery script is RPR-only) / rc≠0: restore point → RPR (3 hives) → LPR. `Enable-ComputerRestore` runs before any restore point (all paths). |

---

## 6. Registry path inventory (verified)

| Path | Use |
|------|-----|
| `HKLM\SYSTEM\CurrentControlSet\Services\msiserver` → `Wow64` (REG_SZ `"1"`) | Root cause 1 |
| `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\Userdata\<SID>\Products\<CGUID>` | RPR / LPR (machine, per user SID) |
| `HKLM\SOFTWARE\Classes\Installer\Products\<CGUID>` | RPR (machine Classes — explicit, not HKCR) |
| `HKCU\Software\Microsoft\Installer\Products\<CGUID>` | RPR (current user) |
| `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\Userdata\*\Patches` | Root cause 3 |
| `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\AllPatches\<PatchGUID>` | Root cause 3 |
| `...\Installer\Products\<CGUID>` → `LocalPackage` | Root cause 3 (value → `C:\Windows\Installer\<hash>.msi`) |
| ARP keys under `...\Uninstall` (per shim/LPR rules) | LPR cleanup |
| Output: `%SystemDrive%\MATS\<ProductCode>\` | `registryBackupTemplate.xml`, `FileBackup\`, `FileBackupTemplate.xml`, `RestoreYourFilesAndRegistry.ps1` |

Compressed GUID form = `compress_guid(product_code)`; braced form accepted as input only.

---

## 7. Sequence: RapidProductRegistryRemove (per product)

```mermaid
sequenceDiagram
  participant C as cleaner.rs
  participant B as backup.rs
  participant R as winreg
  C->>C: cguid = compress_guid(product)
  loop Each SID under Userdata\
    C->>B: export tree Userdata\SID\Products\cguid
    B-->>C: xml record
    C->>R: delete_subkey_all (explicit hive)
  end
  C->>B: export HKLM\SOFTWARE\Classes\Installer\Products\cguid
  C->>R: delete_subkey_all (KEY_WOW64_64KEY)
  C->>B: export HKCU\Software\Microsoft\Installer\Products\cguid
  C->>R: delete_subkey_all
  C->>C: verify backups complete (I5) else abort remaining
```

---

## 8. Error handling & logging

- `anyhow::Result` at module boundaries; MSI `UINT` and `nStatus` always logged with decimal + symbolic name.
- Restore-point failures: `warn!` with code; `ERROR_SERVICE_DISABLED` → prominent warn "System Restore disabled".
- Throttle: `warn!("restore point skipped (24h throttle), seq={}", seq)`.
- Registry delete miss (key absent): `info!`, not error (idempotent).
- CLI exit codes: `0` ok, `1` detected-but-not-repaired, `2` backup/abort, `3` MSI call failed after repair attempt.

---

## 9. Verification plan

### 9.1 Unit tests

| Target | Cases |
|--------|-------|
| `guid.rs` | fixed-pair compress; substring-slice semantics; bad-input rejection (no decompress) |
| `backup.rs` | StateMgrStatus/RestorePointInfoW `#[repr(C)]` size/offset asserts; recovery-script emit contains recorded paths |
| `shim` config | parse embedded `shim.xml` via `quick-xml`; unknown product → empty rules; rule match by product name |
| `cleaner.rs` (pure) | `parse_reg_item`/`parse_reg_key`/`split_root` (HKCR → explicit Classes, I2); `xml_child` extraction |

### 9.2 VM checklist (disposable VM, System Restore **enabled**)

1. `msi-cleaner diagnose` output vs reference PowerShell TS scripts (diff).
2. Install disposable test MSI → corrupt `LocalPackage` → `repair-patches` restores value + file present.
3. `uninstall` on stuck product: assert 3 hive keys gone; RPR path: `MATS\<guid>\` contains both XML templates + recovery script; recovery script re-applies cleanly.
4. Set `msiserver\Wow64=1` → `fix-wow64` removes value; `diagnose` reports clean.
5. Restore point: confirm seq logged; re-run within 24h → throttle warning appears (not silent success).
6. Shared component: two MSIs sharing a component → LPR leaves shared component files/keys.

---

## 10. Implementation phases (after approval)

| Phase | Deliverable | Gate |
|-------|-------------|------|
| 0 | `cargo new msi-cleaner`; deps as §3.1 | builds |
| 1 | `guid.rs` + tests | tests green; live-key cross-check |
| 2 | `msi_api.rs` wrappers | compiles; smoke `enum_products` on dev box |
| 3 | `backup.rs` | XML fixtures roundtrip |
| 4 | `scanner.rs` + embedded shim config | diagnose matches reference on VM |
| 5 | `cleaner.rs` (RPR + LPR + repair) | VM uninstall checklist |
| 6 | `service.rs` + `main.rs` CLI | end-to-end commands |
| 7 | VM verification pass §9.2 | sign-off |

---

## 11. Open questions / approval gate

| ID | Question | Default if no objection |
|----|----------|-------------------------|
| OQ-1 | Approve this TDD as implementation spec? | **Required yes before Phase 0** |
| OQ-2 | Backup format: original XML templates (parity) vs simpler `.reg`? | **XML parity** (matches I5 + recovery script) |
| OQ-3 | `service.rs`: Wow64 value only (faithful) vs also stop `msiserver` service (extra, not in cab)? | **Wow64 only** — resolved: service stop dropped from port |
| OQ-4 | `shim.xml` parsed directly via `include_str!` + `quick-xml` (no JSON convert) — OK? | **Yes** (rev. after discussion) |
| OQ-5 | Mutating commands require `--yes` when non-interactive? | **Yes** |

---

**Approval:** reply `approve` (optionally with OQ overrides) to start Phase 0. Until then: no application source code.
