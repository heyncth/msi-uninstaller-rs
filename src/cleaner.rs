//! Ordered repair/uninstall. I5: abort if backup incomplete. I6: fixed flow.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use log::{info, warn};
use winreg::enums::{
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, KEY_WOW64_64KEY,
};
use winreg::RegKey;

use crate::backup;
use crate::guid::compress_guid;
use crate::msi_api;
use crate::scanner::{self, ShimRules};

const USERDATA: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\Userdata";
const CLASSES_PRODUCTS: &str = r"SOFTWARE\Classes\Installer\Products";
const HKCU_PRODUCTS: &str = r"Software\Microsoft\Installer\Products";
const ARP_UNINSTALL: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
const CLASSES_PATCHES: &str = r"SOFTWARE\Classes\Installer\Patches";
const ALL_PATCHES: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\AllPatches";

pub struct UninstallOutcome {
    pub configure_ok: bool,
    pub restore_point: Option<i64>,
    pub rpr_ran: bool,
    pub lpr_ran: bool,
    pub throttled: bool,
}

/// I6 entry: UI NONE → MsiConfigureProductW(1,2) → branch.
pub fn uninstall(product_code: &str, no_restore: bool) -> Result<UninstallOutcome> {
    let product_code = product_code.trim().to_uppercase();
    let cguid = compress_guid(&product_code).context("compress_guid")?;
    info!("uninstall {product_code} cguid={cguid}");

    // MF_WindowsInstaller.ps1:27 — enable SR before any restore point.
    backup::enable_system_restore(&backup::system_drive());

    let configure_ok = match msi_api::configure_product_uninstall(&product_code) {
        Ok(()) => true,
        Err(e) => {
            warn!("MsiConfigureProductW failed: {e} — force path");
            false
        }
    };

    let mut outcome = UninstallOutcome {
        configure_ok,
        restore_point: None,
        rpr_ran: false,
        lpr_ran: false,
        throttled: false,
    };

    let backup_dir = backup::init_backup_dir(&product_code)?;

    if configure_ok {
        // RS success: LPR only (recovery script is RPR-only — original :1391).
        run_lpr(product_code.as_str(), &backup_dir, &scanner::load_shim_rules()?)?;
        outcome.lpr_ran = true;
        return Ok(outcome);
    }

    // force path: restore point (unless --no-restore) → RPR → LPR
    if no_restore {
        warn!("--no-restore: proceeding WITHOUT restore point (I4)");
    } else {
        match backup::create_restore_point(&format!("msi-cleaner uninstall {product_code}")) {
            Ok(rp) => {
                outcome.restore_point = Some(rp.sequence);
                outcome.throttled = rp.throttled;
                if rp.throttled {
                    warn!("restore point throttled — backups still required before delete");
                }
            }
            Err(e) => {
                bail!("restore point failed ({e}); re-run with --no-restore to force (I4)");
            }
        }
    }

    rapid_product_registry_remove(product_code.as_str(), &cguid, &backup_dir)?;
    outcome.rpr_ran = true;

    backup::assert_backup_complete(&product_code)?;
    run_lpr(product_code.as_str(), &backup_dir, &scanner::load_shim_rules()?)?;
    outcome.lpr_ran = true;
    Ok(outcome)
}

/// RPR port (MSIMATSFN.ps1:1388-1501):
/// CreateRegistryFileRecoveryFile FIRST → stamp RPRTAG → backup each value → delete tree.
/// Three explicit hives (I2). Never bare HKCR.
fn rapid_product_registry_remove(product: &str, cguid: &str, out_dir: &Path) -> Result<()> {
    // Recovery script first (original line 1391)
    backup::emit_recovery_script(product)?;

    // 1) per-SID Userdata\SID\Products\<cguid>
    let ud = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(USERDATA, KEY_READ | KEY_WOW64_64KEY)
        .context("open Userdata")?;
    let sids: Vec<String> = ud.enum_keys().flatten().collect();
    for sid in sids {
        let path = format!(r"{USERDATA}\{sid}\Products\{cguid}");
        if RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey_with_flags(&path, KEY_READ | KEY_WOW64_64KEY)
            .is_ok()
        {
            backup_value_tree(HKEY_LOCAL_MACHINE, &path, out_dir)?;
            delete_tree(HKEY_LOCAL_MACHINE, &path)?;
            info!("RPR deleted {path}");
        } else {
            info!("RPR skip (absent) {path}");
        }
    }

    // 2) HKLM\SOFTWARE\Classes\Installer\Products\<cguid> (I2: not bare HKCR)
    let path = format!(r"{CLASSES_PRODUCTS}\{cguid}");
    if RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(&path, KEY_READ | KEY_WOW64_64KEY)
        .is_ok()
    {
        backup_value_tree(HKEY_LOCAL_MACHINE, &path, out_dir)?;
        delete_tree(HKEY_LOCAL_MACHINE, &path)?;
        info!("RPR deleted {path}");
    } else {
        info!("RPR skip (absent) {path}");
    }

    // 3) HKCU\Software\Microsoft\Installer\Products\<cguid>
    let path = format!(r"{HKCU_PRODUCTS}\{cguid}");
    if RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(&path, KEY_READ | KEY_WOW64_64KEY)
        .is_ok()
    {
        backup_value_tree(HKEY_CURRENT_USER, &path, out_dir)?;
        delete_tree(HKEY_CURRENT_USER, &path)?;
        info!("RPR deleted {path}");
    } else {
        info!("RPR skip (absent) {path}");
    }

    backup::finalize_registry_backup(out_dir)?;
    Ok(())
}

/// Stamp RPRTAG, walk tree, backup every value into shared registryBackupTemplate.xml.
fn backup_value_tree(hive: winreg::HKEY, key_path: &str, out_dir: &Path) -> Result<()> {
    backup::stamp_rprtag(hive, key_path)?;
    backup::backup_registry_item(hive, key_path, "RPRTAG", out_dir, false)?;
    walk_values(hive, key_path, out_dir)?;
    Ok(())
}

fn walk_values(hive: winreg::HKEY, key_path: &str, out_dir: &Path) -> Result<()> {
    let key =
        match RegKey::predef(hive).open_subkey_with_flags(key_path, KEY_READ | KEY_WOW64_64KEY) {
            Ok(k) => k,
            Err(_) => return Ok(()),
        };
    for val in key.enum_values().flatten() {
        backup::backup_registry_item(hive, key_path, &val.0, out_dir, false)?;
    }
    for sub in key.enum_keys().flatten() {
        let child = format!(r"{key_path}\{sub}");
        walk_values(hive, &child, out_dir)?;
    }
    Ok(())
}

fn delete_tree(hive: winreg::HKEY, path: &str) -> Result<()> {
    // Parent needs READ|WRITE|WOW64_64KEY for RegDeleteTreeW (audit fix).
    const PARENT_FLAGS: u32 = winreg::enums::KEY_READ
        | winreg::enums::KEY_WRITE
        | winreg::enums::KEY_WOW64_64KEY;
    let parent = path.rfind('\\').map(|i| &path[..i]).unwrap_or("");
    let name = path.rfind('\\').map(|i| &path[i + 1..]).unwrap_or(path);
    if parent.is_empty() {
        RegKey::predef(hive)
            .open_subkey_with_flags("", PARENT_FLAGS)
            .context("open hive root")?
            .delete_subkey_all(name)
            .with_context(|| format!("delete {path}"))?;
    } else {
        let pk = RegKey::predef(hive)
            .open_subkey_with_flags(parent, PARENT_FLAGS)
            .with_context(|| format!("open parent {parent}"))?;
        pk.delete_subkey_all(name)
            .with_context(|| format!("delete {path}"))?;
    }
    Ok(())
}

/// LPR port (MSIMATSFN.ps1:1788-1809):
/// build delete list (components + shims + ARP) → CheckRestorePoint → BackupFiles
/// → StartRestore → DeleteFilesFromXML → DeleteRegistryKeysFromXML.
fn run_lpr(product: &str, backup_dir: &Path, shims: &ShimRules) -> Result<()> {
    info!("LPR start {product}");

    // 1) component paths (I3 shared skip; product-first MsiGetComponentPath)
    let mut items: Vec<String> = Vec::new();
    let components = msi_api::enum_components().unwrap_or_default();
    let mut skipped_shared = 0usize;
    for comp in components {
        let clients = msi_api::enum_clients(&comp).unwrap_or_default();
        if clients.iter().any(|c| !c.eq_ignore_ascii_case(product)) {
            skipped_shared += 1;
            continue;
        }
        let Ok(Some(path)) = msi_api::get_component_path(product, &comp) else {
            continue;
        };
        items.push(path);
    }

    // 2) shim.xml rules: ADD expand/force-delete items + stop services (ShimXML port)
    let (shim_items, shim_services) = scanner::resolve_shim_for(shims, product);
    for svc in &shim_services {
        info!("shim stop service {svc}");
        let _ = std::process::Command::new("sc")
            .args(["stop", svc])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
    items.extend(shim_items);

    // 3) ARP entries (ProductName search + ProductCode + ShimRegistryCollection expand)
    let product_name = msi_api::get_product_info(product, "ProductName").unwrap_or_default();
    items.extend(arp_entries(product, &product_name));

    if items.is_empty() {
        info!("LPR empty delete list — nothing to do");
        return Ok(());
    }

    // CheckRestorePoint equivalent: enable SR on drives holding files (original :1190-1228)
    backup::enable_system_restore(&backup::system_drive());

    // 4) backup all items (files + registry) then delete (I5 before any delete)
    let mut files: Vec<String> = Vec::new();
    let mut regs: Vec<String> = Vec::new();
    for item in &items {
        if item.starts_with("HK") || item.starts_with("00:") || item.starts_with("01:")
            || item.starts_with("02:")
        {
            regs.push(item.clone());
        } else if Path::new(item).exists() {
            files.push(item.clone());
        } else if item.contains('\\') {
            regs.push(item.clone());
        } else {
            files.push(item.clone());
        }
    }

    for f in &files {
        backup::backup_file(product, f)?;
    }
    backup::finalize_file_backup(product)?;

    for r in &regs {
        if let Some((hive, path, val)) = parse_reg_item(r) {
            let _ = backup::backup_registry_item(hive, &path, &val, backup_dir, false);
        }
    }
    backup::finalize_registry_backup(backup_dir)?;

    backup::assert_backup_complete(product)?;

    // StartRestore (final restore point before delete — original line 1803)
    if let Ok(rp) = backup::create_restore_point(&format!(
        "msi-cleaner LPR final {product}"
    )) {
        info!("LPR final restore point seq={}", rp.sequence);
    } else {
        warn!("LPR final restore point failed — continue (backups already done)");
    }

    // DeleteFilesFromXML → DeleteRegistryKeysFromXML
    delete_files_from_xml(product)?;
    delete_registry_keys_from_xml(backup_dir)?;

    info!(
        "LPR done {product}: shared_skipped={skipped_shared} dir={}",
        backup_dir.display()
    );
    // No recovery script here — original LPR does not call CreateRegistryFileRecoveryFile.
    Ok(())
}

/// DeleteFilesFromXML (MSIMATSFN.ps1:1260-1274).
fn delete_files_from_xml(product: &str) -> Result<()> {
    let file_tmpl = backup::mats_dir(product).join("FileBackupTemplate.xml");
    if !file_tmpl.exists() {
        return Ok(());
    }
    let content = std::fs::read_to_string(&file_tmpl)?;
    let mut rest = content.as_str();
    while let Some(s) = rest.find("<FileBackupLocation>") {
        let start = s + "<FileBackupLocation>".len();
        if let Some(e) = rest[start..].find("</FileBackupLocation>") {
            let path = unescape(&rest[start..start + e]);
            if Path::new(&path).exists() {
                match std::fs::remove_file(&path) {
                    Ok(()) => info!("LPR removed file {path}"),
                    Err(e) => warn!("LPR file delete failed {path}: {e}"),
                }
            }
            rest = &rest[start + e + "</FileBackupLocation>".len()..];
        } else {
            break;
        }
    }
    Ok(())
}

/// DeleteRegistryKeysFromXML (MSIMATSFN.ps1:1232-1259):
/// DeleteParent=true → del key -recurse; else remove-itemproperty (value only).
fn delete_registry_keys_from_xml(backup_dir: &Path) -> Result<()> {
    let reg_tmpl = backup_dir.join("registryBackupTemplate.xml");
    if !reg_tmpl.exists() {
        return Ok(());
    }
    let content = std::fs::read_to_string(&reg_tmpl)?;
    let mut rest = content.as_str();
    while let Some(s) = rest.find("<Registry>") {
        let start = s + "<Registry>".len();
        let Some(end) = rest[start..].find("</Registry>") else {
            break;
        };
        let rec = &rest[start..start + end];
        let hive_path = xml_child(rec, "RegistryHive").unwrap_or_default();
        let delete_parent = xml_child(rec, "RegistryDeleteParent")
            .map(|v| v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let val = xml_child(rec, "RegistryName").unwrap_or_default();

        if delete_parent {
            // RegistryHive for DeleteParent records is the key path (ShimLoop RPRTAG).
            if let Some((hive, key_path, _)) = parse_reg_key(&hive_path) {
                if RegKey::predef(hive)
                    .open_subkey_with_flags(&key_path, KEY_READ | KEY_WOW64_64KEY)
                    .is_ok()
                {
                    match delete_tree(hive, &key_path) {
                        Ok(()) => info!("LPR deleted key {hive_path}"),
                        Err(e) => warn!("LPR key delete failed {hive_path}: {e}"),
                    }
                }
            }
        } else if let Some((hive, path, _)) = parse_reg_item(&hive_path) {
            // hive_path in XML is key path only (hive_display); value is RegistryName.
            // Original remove-itemproperty -path RegistryHive -name RegistryName —
            // but our hive_display omits the value, so path is the key.
            let _ = val;
            if let Ok(key) = RegKey::predef(hive)
                .open_subkey_with_flags(&path, KEY_SET_VALUE | KEY_WOW64_64KEY)
            {
                // Prefer exact value from record when present as trailing component.
                let _ = key.delete_value(&val);
                info!("LPR deleted value {hive_path}\\{val}");
            }
        } else if let Some((hive, key_path, value)) = parse_reg_item(&hive_path) {
            // Fallback: if hive_path still carries \ValueName form.
            if let Ok(key) =
                RegKey::predef(hive).open_subkey_with_flags(&key_path, KEY_SET_VALUE | KEY_WOW64_64KEY)
            {
                let name = if val.is_empty() { value } else { val };
                let _ = key.delete_value(&name);
                info!("LPR deleted value {key_path}\\{name}");
            }
        }
        rest = &rest[start + end + "</Registry>".len()..];
    }
    Ok(())
}

fn xml_child(rec: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let s = rec.find(&open)? + open.len();
    let e = rec[s..].find(&close)?;
    Some(unescape(&rec[s..s + e]))
}

fn unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&amp;", "&")
}

/// Split `HKLM:\path\to\key\ValueName` → (hive, key_path, value_name).
fn parse_reg_item(item: &str) -> Option<(winreg::HKEY, String, String)> {
    let (root, rest) = split_root(item)?;
    let idx = rest.rfind('\\')?;
    let path = rest[..idx].to_string();
    let val = rest[idx + 1..].to_string();
    if path.is_empty() {
        return None;
    }
    Some((root, path, val))
}

/// Split `HKLM:\path\to\key` (no value) → (hive, key_path, "").
fn parse_reg_key(item: &str) -> Option<(winreg::HKEY, String, String)> {
    let (root, rest) = split_root(item)?;
    Some((root, rest, String::new()))
}

/// Returns owned (hive, path-after-root). Maps HKCR/00: → explicit Classes (I2).
fn split_root(item: &str) -> Option<(winreg::HKEY, String)> {
    if let Some(r) = item.strip_prefix("HKLM:\\") {
        Some((HKEY_LOCAL_MACHINE, r.to_string()))
    } else if let Some(r) = item.strip_prefix("HKLM:") {
        Some((HKEY_LOCAL_MACHINE, r.to_string()))
    } else if let Some(r) = item.strip_prefix("HKCU:\\") {
        Some((HKEY_CURRENT_USER, r.to_string()))
    } else if let Some(r) = item.strip_prefix("HKCU:") {
        Some((HKEY_CURRENT_USER, r.to_string()))
    } else if let Some(r) = item.strip_prefix("HKCR:\\") {
        Some((HKEY_LOCAL_MACHINE, format!(r"SOFTWARE\Classes\{r}")))
    } else if let Some(r) = item.strip_prefix("HKCR:") {
        Some((HKEY_LOCAL_MACHINE, format!(r"SOFTWARE\Classes\{r}")))
    } else if let Some(r) = item.strip_prefix("02:") {
        Some((HKEY_LOCAL_MACHINE, r.to_string()))
    } else if let Some(r) = item.strip_prefix("01:") {
        Some((HKEY_CURRENT_USER, r.to_string()))
    } else if let Some(r) = item.strip_prefix("00:") {
        Some((HKEY_LOCAL_MACHINE, format!(r"SOFTWARE\Classes\{r}")))
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// ARPEntries (MSIMATSFN.ps1:1667-1720) + ShimRegistryCollection expand
// ---------------------------------------------------------------------------

fn arp_entries(product: &str, product_name: &str) -> Vec<String> {
    let mut out = Vec::new();
    if product_name.is_empty() {
        // Still try ProductCode path
        let by_code = format!(r"{ARP_UNINSTALL}\{product}");
        if key_exists(HKEY_LOCAL_MACHINE, &by_code) {
            out.extend(shim_registry_collection(&by_code));
        }
        return out;
    }

    let by_name = format!(r"{ARP_UNINSTALL}\{product_name}");
    if key_exists(HKEY_LOCAL_MACHINE, &by_name) {
        out.extend(shim_registry_collection(&by_name));
    } else if let Some(found) = arp_find_display_name(product_name) {
        out.extend(shim_registry_collection(&found));
    }

    let by_code = format!(r"{ARP_UNINSTALL}\{product}");
    if key_exists(HKEY_LOCAL_MACHINE, &by_code) {
        out.extend(shim_registry_collection(&by_code));
    }
    out
}

fn key_exists(hive: winreg::HKEY, path: &str) -> bool {
    RegKey::predef(hive)
        .open_subkey_with_flags(path, KEY_READ | KEY_WOW64_64KEY)
        .is_ok()
}

/// ARPFindDisplayName: walk Uninstall for DisplayName == product_name (original :1695-1720).
fn arp_find_display_name(product_name: &str) -> Option<String> {
    let root = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(ARP_UNINSTALL, KEY_READ | KEY_WOW64_64KEY)
        .ok()?;
    for sub in root.enum_keys().flatten() {
        let path = format!(r"{ARP_UNINSTALL}\{sub}");
        if let Ok(k) = RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey_with_flags(&path, KEY_READ | KEY_WOW64_64KEY)
        {
            if let Ok(dn) = k.get_value::<String, _>("DisplayName") {
                if dn == product_name {
                    return Some(path);
                }
            }
        }
    }
    None
}

/// ShimRegistryCollection (MSIMATSFN.ps1:1762-1787): expand key + WOW6432Node twin
/// into value-level delete items (ShimLoop).
fn shim_registry_collection(registry_key: &str) -> Vec<String> {
    let mut out = Vec::new();
    // Normalize to 02: form for expansion
    let encoded = scanner::encode_hive_for_arp(registry_key);
    expand_shim_loop(&encoded, &mut out);
    // WOW6432Node twin (original :1775-1784)
    let lower = encoded.to_lowercase();
    if lower.starts_with("02:software\\") {
        if let Some(orig) = encoded.find("software\\").or_else(|| encoded.find("Software\\")) {
            let suffix = &encoded[orig + "software\\".len()..];
            let wow = format!("02:Software\\Wow6432Node\\{suffix}");
            expand_shim_loop(&wow, &mut out);
        }
    } else if lower.starts_with("00:") {
        let wow = format!("00:Wow6432Node\\{}", &encoded[3..]);
        expand_shim_loop(&wow, &mut out);
    }
    out
}

/// ShimLoop (MSIMATSFN.ps1:1721-1761): parent values + recursive subkey values.
fn expand_shim_loop(encoded: &str, out: &mut Vec<String>) {
    let Some((hive, key_path, _)) = split_encoded_root(encoded) else {
        return;
    };
    let Ok(key) = RegKey::predef(hive).open_subkey_with_flags(&key_path, KEY_READ | KEY_WOW64_64KEY)
    else {
        return;
    };
    for val in key.enum_values().flatten() {
        if !val.0.is_empty() {
            out.push(format!("{encoded}\\{}", val.0));
        }
    }
    for sub in key.enum_keys().flatten() {
        let child = format!("{encoded}\\{sub}");
        expand_shim_loop(&child, out);
    }
}

fn split_encoded_root(s: &str) -> Option<(winreg::HKEY, String, String)> {
    use winreg::enums::{HKEY_CLASSES_ROOT, HKEY_CURRENT_USER, HKEY_USERS};
    let (root, rest): (winreg::HKEY, String) = if let Some(r) = s.strip_prefix("00:") {
        (HKEY_CLASSES_ROOT, r.to_string())
    } else if let Some(r) = s.strip_prefix("01:") {
        (HKEY_CURRENT_USER, r.to_string())
    } else if let Some(r) = s.strip_prefix("02:") {
        (HKEY_LOCAL_MACHINE, r.to_string())
    } else if let Some(r) = s.strip_prefix("03:") {
        (HKEY_USERS, r.to_string())
    } else if let Some(r) = s.strip_prefix("HKLM:") {
        (HKEY_LOCAL_MACHINE, r.to_string())
    } else if let Some(r) = s.strip_prefix("HKCR:") {
        (HKEY_LOCAL_MACHINE, format!(r"SOFTWARE\Classes\{r}"))
    } else if let Some(r) = s.strip_prefix("HKCU:") {
        (HKEY_CURRENT_USER, r.to_string())
    } else {
        return None;
    };
    Some((root, rest, String::new()))
}

// ---------------------------------------------------------------------------
// FixMSITSRS (MSIMATSFN.ps1:1910-1991) — rebuild missing LocalPackage from cache
// ---------------------------------------------------------------------------

/// RS branch: rebuild dead InstallProperties\LocalPackage from on-disk .msi cache.
/// Returns count of products repaired.
pub fn repair_local_package(product: &str) -> Result<usize> {
    backup::enable_system_restore(&backup::system_drive());
    let master = check_cache_files_msi()?;
    let products = if product.is_empty() {
        scanner::list_products()?
    } else {
        let list = scanner::list_products()?;
        let Some(p) = list.iter().find(|p| p.code.eq_ignore_ascii_case(product)) else {
            bail!("product not found: {product}");
        };
        vec![p.clone()]
    };

    let mut fixed = 0usize;
    let installer_dir = PathBuf::from(std::env::var("WinDir").unwrap_or_else(|_| r"C:\Windows".into()))
        .join("Installer");

    let ud = match RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(USERDATA, KEY_READ | KEY_WOW64_64KEY)
    {
        Ok(k) => k,
        Err(_) => {
            warn!("FixMSITSRS: Userdata hive empty/absent");
            return Ok(0);
        }
    };
    let sids: Vec<String> = ud.enum_keys().flatten().collect();

    for sid in sids {
        for p in &products {
            let Ok(cguid) = compress_guid(&p.code) else {
                continue;
            };
            let install_props =
                format!(r"{USERDATA}\{sid}\Products\{cguid}\InstallProperties");
            let key = match RegKey::predef(HKEY_LOCAL_MACHINE)
                .open_subkey_with_flags(&install_props, KEY_READ | KEY_WOW64_64KEY)
            {
                Ok(k) => k,
                Err(_) => continue,
            };
            let lp = key.get_value::<String, _>("LocalPackage").unwrap_or_default();
            let healthy = !lp.is_empty()
                && PathBuf::from(&lp).extension().map(|e| e.eq_ignore_ascii_case("msi")).unwrap_or(false)
                && PathBuf::from(&lp).exists();
            if healthy {
                continue;
            }
            // RebuildInstallerCacheOnDrive
            if let Some(filename) = master.get(&p.code.to_uppercase()) {
                let value = installer_dir.join(filename).to_string_lossy().to_string();
                let _ = key.set_value("LocalPackage", &value);
                info!("FixMSITSRS: rebuilt LocalPackage for {} → {value}", p.code);
                fixed += 1;
            } else {
                warn!(
                    "FixMSITSRS: cannot recreate LocalPackage for {} (not in Installer cache)",
                    p.code
                );
            }
        }
    }
    Ok(fixed)
}

/// CheckCacheFilesMSI (MSIMATSFN.ps1:424-441): ProductCode → *.msi filename under Installer.
fn check_cache_files_msi() -> Result<HashMap<String, String>> {
    let dir = PathBuf::from(std::env::var("WinDir").unwrap_or_else(|_| r"C:\Windows".into()))
        .join("Installer");
    let mut map = HashMap::new();
    if !dir.is_dir() {
        return Ok(map);
    }
    let entries = match std::fs::read_dir(&dir) {
        Ok(e) => e,
        Err(_) => return Ok(map),
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let is_msi = path
            .extension()
            .map(|e| e.eq_ignore_ascii_case("msi"))
            .unwrap_or(false);
        if !is_msi {
            continue;
        }
        let path_s = path.to_string_lossy().to_string();
        if let Ok(code) = msi_api::open_product_code(&path_s) {
            let upper = code.to_uppercase();
            map.entry(upper).or_insert_with(|| {
                entry.file_name().to_string_lossy().to_string()
            });
        }
    }
    Ok(map)
}

/// CheckCacheFiles (MSIMATSFN.ps1:405-422): compressed PatchGUID → *.msp filename.
fn check_cache_files() -> Result<HashMap<String, String>> {
    let dir = PathBuf::from(std::env::var("WinDir").unwrap_or_else(|_| r"C:\Windows".into()))
        .join("Installer");
    let mut map = HashMap::new();
    if !dir.is_dir() {
        return Ok(map);
    }
    let entries = match std::fs::read_dir(&dir) {
        Ok(e) => e,
        Err(_) => return Ok(map),
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let is_msp = path
            .extension()
            .map(|e| e.eq_ignore_ascii_case("msp"))
            .unwrap_or(false);
        if !is_msp {
            continue;
        }
        let path_s = path.to_string_lossy().to_string();
        if let Ok(guid) = msi_api::extract_patch_guid(&path_s) {
            if let Ok(cguid) = compress_guid(&guid) {
                map.entry(cguid).or_insert_with(|| {
                    entry.file_name().to_string_lossy().to_string()
                });
            }
        }
    }
    Ok(map)
}

// ---------------------------------------------------------------------------
// FixPatchTSRS (MSIMATSFN.ps1:1992-2144) — full RS repair
// ---------------------------------------------------------------------------

/// RS_FixPatchTSRS: recreate/delete SID\Patches entries, CleanUpPatches multistring,
/// CheckandFixHKCR, plus dead AllPatches key removal (detect subset).
/// Returns number of repair actions performed.
pub fn repair_patch_cache(no_restore: bool) -> Result<usize> {
    backup::enable_system_restore(&backup::system_drive());
    let master = check_cache_files()?;
    let products = scanner::list_products()?;
    let product_codes: Vec<String> = products.iter().map(|p| p.code.clone()).collect();

    if !no_restore {
        match backup::create_restore_point("msi-cleaner repair-patches") {
            Ok(rp) => info!("restore point seq={}", rp.sequence),
            Err(e) => bail!("restore point failed ({e}); --no-restore to force"),
        }
    }

    let out = backup::init_backup_dir("_patch_repair")?;
    let mut fixed = 0usize;

    // --- FixPatchTSRS body: SID × product × Patches walk ---
    let installer_dir = PathBuf::from(std::env::var("WinDir").unwrap_or_else(|_| r"C:\Windows".into()))
        .join("Installer");
    let ud = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(USERDATA, KEY_READ | KEY_WOW64_64KEY)
        .context("open Userdata")?;
    let sids: Vec<String> = ud.enum_keys().flatten().collect();

    // PatchHKLMList: compressed guids that still have a live SID\Patches entry
    let mut patch_hklm_list: Vec<String> = Vec::new();

    for sid in &sids {
        let sid_key_path = format!(r"{USERDATA}\{sid}");
        for code in &product_codes {
            let Ok(cguid) = compress_guid(code) else { continue };
            let product_patches = format!(r"{sid_key_path}\Products\{cguid}\Patches");
            let Ok(pp_key) = RegKey::predef(HKEY_LOCAL_MACHINE)
                .open_subkey_with_flags(&product_patches, KEY_READ | KEY_WOW64_64KEY)
            else {
                continue;
            };
            let patch_children: Vec<String> = pp_key.enum_keys().flatten().collect();
            for patch_child in patch_children {
                // $PatchGUID = last path segment (compressed form in registry)
                let patch_guid = patch_child.clone();
                let sid_patches_guid = format!(r"{sid_key_path}\Patches\{patch_guid}");

                if key_exists(HKEY_LOCAL_MACHINE, &sid_patches_guid) {
                    // LocalPackage on SID\Patches\{guid}
                    let sid_pk = RegKey::predef(HKEY_LOCAL_MACHINE)
                        .open_subkey_with_flags(&sid_patches_guid, KEY_READ | KEY_WOW64_64KEY)
                        .ok();
                    let local_pkg = sid_pk
                        .and_then(|k| k.get_value::<String, _>("LocalPackage").ok())
                        .unwrap_or_default();

                    if local_pkg.is_empty() {
                        // Delete dead key + CleanUpPatches
                        backup_value_tree(HKEY_LOCAL_MACHINE, &sid_patches_guid, &out)?;
                        let _ = delete_tree(HKEY_LOCAL_MACHINE, &sid_patches_guid);
                        clean_up_patches(&product_patches, &patch_guid, &patch_child, &out)?;
                        info!("FixPatchTSRS: deleted {sid_patches_guid} (no LocalPackage)");
                        fixed += 1;
                    } else if !PathBuf::from(&local_pkg).exists() {
                        if let Some(filename) = master.get(&patch_guid) {
                            // Recreate with known-good path
                            backup_value_tree(HKEY_LOCAL_MACHINE, &sid_patches_guid, &out)?;
                            let _ = delete_tree(HKEY_LOCAL_MACHINE, &sid_patches_guid);
                            recreate_patch_key(&sid_patches_guid, &installer_dir, filename)?;
                            info!(
                                "FixPatchTSRS: recreated {sid_patches_guid} → {}\\{filename}",
                                installer_dir.display()
                            );
                            fixed += 1;
                        } else {
                            backup_value_tree(HKEY_LOCAL_MACHINE, &sid_patches_guid, &out)?;
                            let _ = delete_tree(HKEY_LOCAL_MACHINE, &sid_patches_guid);
                            clean_up_patches(&product_patches, &patch_guid, &patch_child, &out)?;
                            info!("FixPatchTSRS: deleted {sid_patches_guid} (cache missing)");
                            fixed += 1;
                        }
                    } else {
                        patch_hklm_list.push(patch_guid.clone());
                    }
                } else {
                    // No SID key — maybe file exists on drive (original :2067-2103)
                    if let Some(filename) = master.get(&patch_guid) {
                        recreate_patch_key(&sid_patches_guid, &installer_dir, filename)?;
                        info!(
                            "FixPatchTSRS: created {sid_patches_guid} → {}\\{filename}",
                            installer_dir.display()
                        );
                        patch_hklm_list.push(patch_guid.clone());
                        fixed += 1;
                    } else {
                        clean_up_patches(&product_patches, &patch_guid, &patch_child, &out)?;
                        fixed += 1;
                    }
                }
            }
        }
    }

    // --- CheckandFixHKCR (original :2115-2139) ---
    fixed += check_and_fix_hkcr(&patch_hklm_list, false, &out)?;
    fixed += check_and_fix_hkcr(&patch_hklm_list, true, &out)?;

    // --- Dead AllPatches keys (detect subset from scanner) ---
    for issue in scanner::detect_patch_cache_issues()? {
        info!("AllPatches issue: {} — {}", issue.product_or_patch, issue.detail);
        let path = format!(r"{ALL_PATCHES}\{}", issue.product_or_patch);
        if key_exists(HKEY_LOCAL_MACHINE, &path) {
            backup_value_tree(HKEY_LOCAL_MACHINE, &path, &out)?;
            let _ = delete_tree(HKEY_LOCAL_MACHINE, &path);
            fixed += 1;
        }
    }

    backup::finalize_registry_backup(&out)?;
    info!("repair-patches: {fixed} actions (backed up under {})", out.display());
    Ok(fixed)
}

/// CleanUpPatches (MSIMATSFN.ps1:384-403): drop patch GUID from product Patches\AllPatches
/// multi-string, delete child key under product Patches.
fn clean_up_patches(
    product_patches: &str,
    patch_guid: &str,
    patch_child_path: &str,
    out: &Path,
) -> Result<()> {
    let key = match RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(product_patches, KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY)
    {
        Ok(k) => k,
        Err(_) => return Ok(()),
    };
    // AllPatches multi-string on product Patches key (original reads .AllPatches)
    let all: Vec<String> = key
        .get_value::<Vec<String>, _>("AllPatches")
        .unwrap_or_default();
    let filtered: Vec<String> = all
        .iter()
        .filter(|g| !g.is_empty() && !g.eq_ignore_ascii_case(patch_guid))
        .cloned()
        .collect();

    // Backup the AllPatches value before rewrite
    let _ = backup::backup_registry_item(
        HKEY_LOCAL_MACHINE,
        product_patches,
        "AllPatches",
        out,
        false,
    );
    let _ = key.set_value("AllPatches", &filtered);

    // del child under product Patches (if present)
    if key_exists(HKEY_LOCAL_MACHINE, patch_child_path) {
        let _ = delete_tree(HKEY_LOCAL_MACHINE, patch_child_path);
    }
    // Also delete SID-level child path form used by caller
    info!("CleanUpPatches: rewrote AllPatches under {product_patches}, dropped {patch_guid}");
    Ok(())
}

fn recreate_patch_key(sid_patches_guid: &str, installer_dir: &Path, filename: &str) -> Result<()> {
    let value = installer_dir.join(filename).to_string_lossy().to_string();
    // Create key path
    let parent = sid_patches_guid
        .rfind('\\')
        .map(|i| &sid_patches_guid[..i])
        .unwrap_or("");
    let name = sid_patches_guid
        .rfind('\\')
        .map(|i| &sid_patches_guid[i + 1..])
        .unwrap_or(sid_patches_guid);
    if !parent.is_empty() && key_exists(HKEY_LOCAL_MACHINE, parent) {
        let pk = RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey_with_flags(parent, KEY_SET_VALUE | KEY_WOW64_64KEY)?;
        let _ = pk.create_subkey(name);
    }
    if let Ok(k) = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(sid_patches_guid, KEY_SET_VALUE | KEY_WOW64_64KEY)
    {
        k.set_value("LocalPackage", &value)?;
    }
    Ok(())
}

/// CheckandFixHKCR (MSIMATSFN.ps1:1836-1909).
/// deep=false → HKCR\Installer\Patches; deep=true → per-product Patches multistring.
fn check_and_fix_hkcr(patch_hklm_list: &[String], deep: bool, out: &Path) -> Result<usize> {
    let mut fixed = 0usize;
    if !deep {
        // Enumerate HKCR\Installer\Patches → explicit Classes
        let base = CLASSES_PATCHES;
        let Ok(root) = RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey_with_flags(&base, KEY_READ | KEY_WOW64_64KEY)
        else {
            return Ok(0);
        };
        let guids: Vec<String> = root.enum_keys().flatten().collect();
        for g in guids {
            if !patch_hklm_list.iter().any(|h| h.eq_ignore_ascii_case(&g)) {
                let path = format!(r"{base}\{g}");
                if key_exists(HKEY_LOCAL_MACHINE, &path) {
                    backup_value_tree(HKEY_LOCAL_MACHINE, &path, out)?;
                    let _ = delete_tree(HKEY_LOCAL_MACHINE, &path);
                    info!("CheckandFixHKCR: deleted {path}");
                    fixed += 1;
                }
            }
        }
    } else {
        // Deep: HKCR\Installer\Products\*\Patches multistring vs PatchHKLMList
        let base = CLASSES_PRODUCTS;
        let Ok(root) = RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey_with_flags(base, KEY_READ | KEY_WOW64_64KEY)
        else {
            return Ok(0);
        };
        for prod in root.enum_keys().flatten() {
            let patches_path = format!(r"{base}\{prod}\Patches");
            let Ok(pk) = RegKey::predef(HKEY_LOCAL_MACHINE)
                .open_subkey_with_flags(&patches_path, KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY)
            else {
                continue;
            };
            let entries: Vec<String> = pk
                .get_value::<Vec<String>, _>("Patches")
                .unwrap_or_default();
            if entries.is_empty() {
                continue;
            }
            let filtered: Vec<String> = entries
                .iter()
                .filter(|g| {
                    g.is_empty()
                        || patch_hklm_list
                            .iter()
                            .any(|h| h.eq_ignore_ascii_case(g))
                })
                .cloned()
                .collect();
            if filtered.len() != entries.len() {
                let _ = backup::backup_registry_item(
                    HKEY_LOCAL_MACHINE,
                    &patches_path,
                    "Patches",
                    out,
                    false,
                );
                let _ = pk.set_value("Patches", &filtered);
                info!(
                    "CheckandFixHKCR(deep): rewrote {patches_path}\\Patches ({} → {})",
                    entries.len(),
                    filtered.len()
                );
                fixed += 1;
            }
        }
    }
    Ok(fixed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_reg_item_splits_value() {
        let (h, p, v) = parse_reg_item(r"HKLM:\SOFTWARE\X\Value").unwrap();
        assert_eq!(h, HKEY_LOCAL_MACHINE);
        assert_eq!(p, r"SOFTWARE\X");
        assert_eq!(v, "Value");
    }

    #[test]
    fn parse_reg_key_no_value() {
        let (h, p, v) = parse_reg_key(r"HKLM:\SOFTWARE\X").unwrap();
        assert_eq!(h, HKEY_LOCAL_MACHINE);
        assert_eq!(p, r"SOFTWARE\X");
        assert!(v.is_empty());
    }

    #[test]
    fn split_root_maps_hkcr_to_classes() {
        let (h, rest) = split_root(r"HKCR:\Installer\Patches").unwrap();
        assert_eq!(h, HKEY_LOCAL_MACHINE);
        assert_eq!(rest, r"SOFTWARE\Classes\Installer\Patches");
    }

    #[test]
    fn xml_child_parses() {
        let rec = "<RegistryHive>HKLM:\\X</RegistryHive><RegistryDeleteParent>true</RegistryDeleteParent><RegistryName>N</RegistryName>";
        assert_eq!(xml_child(rec, "RegistryHive").unwrap(), r"HKLM:\X");
        assert_eq!(xml_child(rec, "RegistryDeleteParent").unwrap(), "true");
        assert_eq!(xml_child(rec, "RegistryName").unwrap(), "N");
    }
}
