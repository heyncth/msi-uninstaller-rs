//! Restore point, registry/file XML backup, recovery script.
//! Format parity with MSIMATSFN.ps1 templates — not .reg.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use log::{info, warn};

// ---------------------------------------------------------------------------
// I4: SRSetRestorePointW
// ---------------------------------------------------------------------------

const ERROR_SUCCESS: i32 = 0;
const ERROR_SERVICE_DISABLED: i32 = 1058;
const ERROR_DISK_FULL: i32 = 112;
const ERROR_BAD_ENVIRONMENT: i32 = 1013;
const ERROR_TIMEOUT: i32 = 1460;

// Match native RESTOREPOINTINFOW / C# LayoutKind.Sequential:
// dwEventType@0, dwRestorePtType@4, llSequenceNumber@8, szDescription@16.
#[repr(C)]
#[derive(Clone, Copy)]
struct RestorePointInfoW {
    dw_event_type: u32,
    dw_restore_pt_type: u32,
    ll_sequence_number: i64,
    sz_description: [u16; 256],
}

impl Default for RestorePointInfoW {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

// Native STATEMGRSTATUS: nStatus@0, pad@4, llSequenceNumber@8 (size 16).
// packed(1) would put i64 at offset 4 — wrong; keep natural C alignment.
#[repr(C)]
#[derive(Default, Clone, Copy)]
struct StateMgrStatus {
    n_status: i32,
    ll_sequence_number: i64,
}

type SrSetRestorePointWFn =
    unsafe extern "system" fn(*const RestorePointInfoW, *mut StateMgrStatus) -> i32;

// BeginSystemChange / APPLICATION_UNINSTALL (=1) — original MSIMATSFN.ps1:671
const RP_BEGIN_SYSTEM_CHANGE: u32 = 100;
const RP_APPLICATION_UNINSTALL: u32 = 1;

pub struct RestorePoint {
    pub sequence: i64,
    pub throttled: bool,
}

fn load_sr_set_restore_point() -> Result<SrSetRestorePointWFn> {
    use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
    use windows::core::{PCSTR, PCWSTR};

    unsafe {
        let module = LoadLibraryW(PCWSTR(wstr("srclient.dll").as_ptr()))?;
        let addr = GetProcAddress(module, PCSTR(b"SRSetRestorePointW\0".as_ptr()))
            .context("GetProcAddress SRSetRestorePointW")?;
        Ok(std::mem::transmute(addr))
    }
}

fn wstr(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Create a system restore point. Logs every non-zero nStatus.
/// Detects Win8+ 24h throttle (TRUE + ERROR_SUCCESS + unchanged seq) as warning.
pub fn create_restore_point(description: &str) -> Result<RestorePoint> {
    unsafe {
        use windows::Win32::System::Com::{
            CoInitializeEx, CoInitializeSecurity, COINIT_MULTITHREADED, EOAC_NONE,
            RPC_C_AUTHN_LEVEL_PKT_PRIVACY, RPC_C_IMP_LEVEL_IMPERSONATE,
        };

        let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
        // windows 0.101: 9-arg form (authn/authz service slots are preserved1/None)
        let sec = CoInitializeSecurity(
            None,
            -1,
            None,
            None,
            RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
            RPC_C_IMP_LEVEL_IMPERSONATE,
            None,
            EOAC_NONE,
            None,
        );
        if let Err(e) = sec {
            warn!("CoInitializeSecurity: {e} (continuing if already set)");
        }
    }

    let f = load_sr_set_restore_point()?;
    let mut info = RestorePointInfoW {
        dw_event_type: RP_BEGIN_SYSTEM_CHANGE,
        dw_restore_pt_type: RP_APPLICATION_UNINSTALL,
        ll_sequence_number: 0,
        sz_description: [0u16; 256],
    };
    let desc: Vec<u16> = description.encode_utf16().take(255).collect();
    for (i, ch) in desc.iter().enumerate() {
        info.sz_description[i] = *ch;
    }

    let mut status = StateMgrStatus::default();
    let ok = unsafe { f(&info, &mut status) };

    let seq = status.ll_sequence_number;
    let nstatus = status.n_status;

    if ok != 0 && nstatus == ERROR_SUCCESS {
        if seq == 0 {
            warn!("restore point skipped (24h throttle or System Restore policy), seq=0");
            return Ok(RestorePoint {
                sequence: 0,
                throttled: true,
            });
        }
        info!("restore point seq={seq}");
        return Ok(RestorePoint {
            sequence: seq,
            throttled: false,
        });
    }

    match nstatus {
        ERROR_SERVICE_DISABLED => {
            warn!("SRSetRestorePointW: ERROR_SERVICE_DISABLED (1058) — System Restore off");
        }
        ERROR_DISK_FULL => warn!("SRSetRestorePointW: ERROR_DISK_FULL (112)"),
        ERROR_BAD_ENVIRONMENT => {
            warn!("SRSetRestorePointW: ERROR_BAD_ENVIRONMENT (1013) — safe mode?")
        }
        ERROR_TIMEOUT => warn!("SRSetRestorePointW: ERROR_TIMEOUT (1460)"),
        code if code != ERROR_SUCCESS => {
            warn!("SRSetRestorePointW: nStatus={code}");
        }
        _ => {}
    }
    if ok == 0 && nstatus == ERROR_SUCCESS {
        warn!("SRSetRestorePointW returned FALSE with ERROR_SUCCESS — not created");
    }
    bail!("restore point failed: ret={ok} nStatus={nstatus} seq={seq}")
}

/// Port of EnableComputerRestore (MSIMATSFN.ps1:1163) / MF_WindowsInstaller.ps1:27.
/// Best-effort: turn System Restore on for the system drive before any SRP call.
pub fn enable_system_restore(drive: &str) {
    let d = drive.trim_end_matches(['\\', '/']);
    if d.is_empty() {
        return;
    }
    let cmd = format!("Enable-ComputerRestore -Drive '{d}\\' -ErrorAction SilentlyContinue");
    let _ = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &cmd])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    info!("Enable-ComputerRestore {d}\\ attempted");
}

/// SystemDrive for restore-point enable (matches MF: `$Env:SystemDrive`).
pub fn system_drive() -> String {
    std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into())
}

// ---------------------------------------------------------------------------
// Paths & XML backup (parity with PS templates)
// ---------------------------------------------------------------------------

pub fn mats_dir(product_code: &str) -> PathBuf {
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    PathBuf::from(drive).join("MATS").join(product_code)
}

/// Stamp RPRTAG=Backup then append value-level records to registryBackupTemplate.xml.
/// Item form matches BackupRegistry/WriteXMLRegistry: path "HKLM:\...\ValueName".
pub fn backup_registry_item(
    hive: winreg::HKEY,
    key_path: &str,
    value_name: &str,
    out_dir: &Path,
    delete_parent: bool,
) -> Result<()> {
    use winreg::enums::{KEY_READ, KEY_WOW64_64KEY, RegType};
    use winreg::RegKey;

    let key = RegKey::predef(hive)
        .open_subkey_with_flags(key_path, KEY_READ | KEY_WOW64_64KEY)
        .with_context(|| format!("open {key_path}"))?;

    let raw = match key.get_raw_value(value_name) {
        Ok(v) => v,
        Err(_) => return Ok(()), // missing value — skip like PS Get-ItemProperty fail
    };

    let type_name = match raw.vtype {
        RegType::REG_SZ => "String",
        RegType::REG_EXPAND_SZ => "ExpandString",
        RegType::REG_MULTI_SZ => "MultiString",
        RegType::REG_BINARY => "Binary",
        RegType::REG_DWORD => "Dword",
        RegType::REG_QWORD => "Qword",
        _ => "String",
    };

    let reg_value = match raw.vtype {
        RegType::REG_MULTI_SZ => {
            let s = String::from_utf16_lossy(
                &raw
                    .bytes
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect::<Vec<_>>(),
            );
            s.trim_end_matches('\0').replace('\0', ";")
        }
        RegType::REG_BINARY => raw
            .bytes
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(","),
        RegType::REG_DWORD => {
            let b = &raw.bytes;
            if b.len() >= 4 {
                format!("{:x}", u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
            } else {
                String::new()
            }
        }
        _ => String::from_utf16_lossy(
            &raw
                .bytes
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect::<Vec<_>>(),
        )
        .trim_end_matches('\0')
        .to_string(),
    };

    let tmpl = out_dir.join("registryBackupTemplate.xml");
    let first = !tmpl.exists();
    let mut f = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&tmpl)?;
    if first {
        writeln!(f, r#"<?xml version="1.0" encoding="utf-8"?>"#)?;
        writeln!(f, "<RegistryBackup>")?;
    }
    let hive_s = hive_display(hive, key_path);
    writeln!(
        f,
        "  <Registry><RegistryHive>{}</RegistryHive><RegistryDeleteParent>{}</RegistryDeleteParent><RegistryType>{}</RegistryType><RegistryName>{}</RegistryName><RegistryValue>{}</RegistryValue></Registry>",
        escape(&hive_s),
        delete_parent,
        type_name,
        escape(value_name),
        escape(&reg_value)
    )?;
    Ok(())
}

/// Close registryBackupTemplate.xml root element after all records.
pub fn finalize_registry_backup(out_dir: &Path) -> Result<()> {
    let tmpl = out_dir.join("registryBackupTemplate.xml");
    if tmpl.exists() {
        let mut f = fs::OpenOptions::new().append(true).open(&tmpl)?;
        writeln!(f, "</RegistryBackup>")?;
    }
    Ok(())
}

fn hive_display(hive: winreg::HKEY, key_path: &str) -> String {
    use winreg::enums::{HKEY_CLASSES_ROOT, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS};
    let root = if hive == HKEY_LOCAL_MACHINE {
        "HKLM:"
    } else if hive == HKEY_CURRENT_USER {
        "HKCU:"
    } else if hive == HKEY_CLASSES_ROOT {
        "HKCR:"
    } else if hive == HKEY_USERS {
        "HKU:"
    } else {
        "HKLM:"
    };
    format!("{root}\\{key_path}")
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Copy file into %SystemDrive%\MATS\<ProductCode>\FileBackup\<mirrored path>
/// + append FileBackupTemplate.xml record (WriteXMLFiles parity).
pub fn backup_file(product_code: &str, src: &str) -> Result<PathBuf> {
    let dir = mats_dir(product_code).join("FileBackup");
    fs::create_dir_all(&dir)?;
    // Mirror path with ':' stripped (original: $Item.Replace(":",""))
    let rel = src.replace(':', "");
    let dst = dir.join(&rel);
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    if Path::new(src).exists() {
        fs::copy(src, &dst).with_context(|| format!("copy {src} → {}", dst.display()))?;
    } else {
        warn!("backup_file: missing source {src}");
    }
    let tmpl = mats_dir(product_code).join("FileBackupTemplate.xml");
    let first = !tmpl.exists();
    let mut f = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&tmpl)?;
    if first {
        writeln!(f, r#"<?xml version="1.0" encoding="utf-8"?>"#)?;
        writeln!(f, "<FileBackup>")?;
    }
    writeln!(
        f,
        "  <File><FileName>{}</FileName><FileVersion></FileVersion><FileBackupLocation>{}</FileBackupLocation><FileDestination>{}</FileDestination></File>",
        escape(src),
        escape(src),
        escape(&dst.to_string_lossy())
    )?;
    Ok(dst)
}

pub fn finalize_file_backup(product_code: &str) -> Result<()> {
    let tmpl = mats_dir(product_code).join("FileBackupTemplate.xml");
    if tmpl.exists() {
        let mut f = fs::OpenOptions::new().append(true).open(&tmpl)?;
        writeln!(f, "</FileBackup>")?;
    }
    Ok(())
}

/// Emit RestoreYourFilesAndRegistry.ps1 from external template
/// `templates/ResolveYourFilesAndRegistry.ps1` (edit that file, not this crate).
/// Placeholder `__MATS_DIR__` → absolute MATS product dir.
pub fn emit_recovery_script(product_code: &str) -> Result<PathBuf> {
    let dir = mats_dir(product_code);
    fs::create_dir_all(&dir)?;
    let out = dir.join("RestoreYourFilesAndRegistry.ps1");
    let template = load_recovery_template()?;
    // Windows path in PS double-quoted strings: escape nothing beyond placeholder
    // (backslashes fine in PS double quotes; $ would be issue — MATS path has none).
    let dir_ps = dir.display().to_string();
    let script = template.replace("__MATS_DIR__", &dir_ps);
    fs::write(&out, script)?;
    info!("recovery script → {}", out.display());
    Ok(out)
}

/// Resolve template: next to exe first (shipped install), then crate manifest (dev).
fn load_recovery_template() -> Result<String> {
    const NAME: &str = "RestoreYourFilesAndRegistry.ps1";
    let mut candidates: Vec<std::path::PathBuf> = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            candidates.push(parent.join("templates").join(NAME));
            candidates.push(parent.join(NAME));
        }
    }
    candidates.push(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("templates").join(NAME));
    for c in &candidates {
        if c.exists() {
            return Ok(fs::read_to_string(c)
                .with_context(|| format!("read template {}", c.display()))?);
        }
    }
    bail!(
        "recovery template {} not found (looked in {} candidates)",
        NAME,
        candidates.len()
    )
}

/// I5: cleaner aborts unless these exist.
pub fn assert_backup_complete(product_code: &str) -> Result<()> {
    let dir = mats_dir(product_code);
    let reg = dir.join("registryBackupTemplate.xml");
    let files = dir.join("FileBackupTemplate.xml");
    if !reg.exists() && !files.exists() {
        bail!(
            "backup incomplete: missing {} and {}",
            reg.display(),
            files.display()
        );
    }
    if reg.exists() {
        let content = fs::read_to_string(&reg)?;
        if !content.contains("<RegistryBackup") {
            bail!("backup incomplete: {} missing root element", reg.display());
        }
    }
    Ok(())
}

pub fn init_backup_dir(product_code: &str) -> Result<PathBuf> {
    let dir = mats_dir(product_code);
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// Stamp RPRTAG=Backup on a key (original RPR/ShimLoop behavior).
pub fn stamp_rprtag(hive: winreg::HKEY, key_path: &str) -> Result<()> {
    use winreg::enums::{KEY_SET_VALUE, KEY_WOW64_64KEY};
    use winreg::RegKey;
    let key = RegKey::predef(hive)
        .open_subkey_with_flags(key_path, KEY_SET_VALUE | KEY_WOW64_64KEY)
        .with_context(|| format!("open {key_path} for RPRTAG"))?;
    let _ = key.set_value("RPRTAG", &"Backup");
    Ok(())
}
