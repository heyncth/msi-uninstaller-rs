# msi-cleaner

Standalone Rust port of Microsoft's `MicrosoftProgram_Install_and_Uninstall.meta.diagcab` — the official tool for fixing broken Windows Installer products, stuck uninstalls, and missing patch cache entries.

Windows-only. Requires an x64 host; repair/uninstall commands need an elevated (Administrator) shell.

## What it fixes

| Root cause | Symptom | Command |
|---|---|---|
| `msiserver\Wow64` flag | Installer misbehaves after prior tooling left `Wow64=1` | `msi-cleaner fix-wow64` |
| Rapid product removal | Uninstall fails, product/registry entries left behind | `msi-cleaner uninstall --product <GUID>` |
| Missing patch cache | `LocalPackage` points at missing `.msi`/`.msp`; dead `Patches`/`AllPatches` keys | `msi-cleaner repair-patches` |

## Build

```sh
cargo build --release
```

Binary: `target/release/msi-cleaner.exe`. Unit tests: `cargo test`.

## Usage

```
msi-cleaner list
msi-cleaner diagnose [--product GUID]
msi-cleaner uninstall --product GUID [--yes] [--no-restore]
msi-cleaner repair-patches [--yes] [--no-restore]
msi-cleaner fix-wow64 [--yes]
```

- `diagnose` is read-only.
- Mutating commands prompt for confirmation unless `--yes`.
- `--no-restore` skips the System Restore point (logged warning; restore point creation is throttled to once per 24 h by Windows).

## Safety model

- Every registry delete is preceded by a backup under `%SystemDrive%\MATS\<ProductCode>\` (registry + file XML records, recovery script). Uninstall aborts if backup is incomplete.
- System Restore point before force-uninstall/repair; `Enable-ComputerRestore` runs first.
- Shared MSI components are never deleted (`MsiEnumClients` check) — another product may need them.
- Never mutates through bare `HKCR`; explicit hives with `KEY_WOW64_64KEY` only.
- Success-path uninstall only runs lightweight cleanup (LPR). Full registry removal + recovery script run only on the force path (failed `MsiConfigureProductW`).

## Layout

```
src/
  guid.rs      # compressed-GUID codec (registry Products\ key form)
  msi_api.rs   # thin MSI API wrappers
  backup.rs    # restore point, registry/file backup, recovery script
  scanner.rs   # read-only diagnosis + shim.xml LPR rules
  cleaner.rs   # ordered uninstall / repair flows
  service.rs   # msiserver\Wow64 read/delete
  main.rs      # clap CLI
assets/shim.xml              # per-product LPR rules (from the cab)
templates/*.ps1              # recovery script template
docs/tdd.md                  # full design spec (invariants I1-I6)
```

## Source & fidelity

Logic is a line-referenced port of the cab's `MSIMATSFN.ps1` and TS/RS/VF scripts. Design spec: [`docs/tdd.md`](docs/tdd.md). The original `.diagcab` and its extracted files are not included (Microsoft property) — download from Microsoft if you need them.

## Status

Unit tests green (11). VM verification checklist in `docs/tdd.md` §9.2 not yet run — treat repair/uninstall as untested against live Windows until then.
