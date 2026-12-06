//! Read-only detection for the three root causes + embedded shim.xml rules.

use std::path::PathBuf;

use anyhow::{Context, Result};
use quick_xml::events::Event;
use quick_xml::Reader;
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY};
use winreg::RegKey;

use crate::msi_api;

#[derive(Debug, Clone)]
pub struct Product {
    pub code: String,
    pub name: String,
    pub local_package: Option<String>,
    pub local_package_healthy: bool,
}

#[derive(Debug, Clone)]
pub struct Wow64Flag {
    pub present: bool,
    pub value: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PatchIssue {
    pub product_or_patch: String,
    pub detail: String,
}

/// Parsed `shim.xml` (source of truth — no JSON convert).
#[derive(Debug, Default, Clone)]
pub struct ShimRules {
    pub products: Vec<ShimProduct>,
}

#[derive(Debug, Clone)]
pub struct ShimProduct {
    /// Braced ProductCode
    pub guid: String,
    pub name: String,
    pub os_rules: Vec<OsRule>,
}

#[derive(Debug, Clone, Default)]
pub struct OsRule {
    /// OS `Build` attr: "ALL" or version substring (PS `-match`)
    pub build: String,
    /// Language `Code` attr: "ALL" or decimal LANGID
    pub language: String,
    /// Action="*": expand live registry → value-level delete items
    pub registry_star: Vec<String>,
    /// Action="-": force-delete key paths (hive encoded at resolve)
    pub registry_dash: Vec<String>,
    pub files: Vec<String>,
    pub services: Vec<String>,
}

/// Embed cab shim.xml — edit `assets/shim.xml`, not this parse logic.
const SHIM_XML: &str = include_str!("../assets/shim.xml");

pub fn load_shim_rules() -> Result<ShimRules> {
    parse_shim_xml(SHIM_XML)
}

/// Port of ShimXML (MSIMATSFN.ps1:1556) resolve step for current OS.
/// Returns delete-list additions + services to stop.
pub fn resolve_shim_for(rules: &ShimRules, product: &str) -> (Vec<String>, Vec<String>) {
    let build = current_os_version();
    let lang = current_os_lang();
    let mut deletes = Vec::new();
    let mut services = Vec::new();

    let Some(p) = rules
        .products
        .iter()
        .find(|p| p.guid.eq_ignore_ascii_case(product))
    else {
        return (deletes, services);
    };

    for rule in &p.os_rules {
        if !build_matches(&rule.build, &build) {
            continue;
        }
        if !lang_matches(&rule.language, lang) {
            continue;
        }
        for path in &rule.registry_star {
            deletes.extend(expand_registry_star(path));
        }
        for path in &rule.registry_dash {
            if !path.is_empty() {
                deletes.push(encode_hive(path));
            }
        }
        for f in &rule.files {
            let expanded = expand_file_token(f);
            if !expanded.is_empty() {
                deletes.push(expanded);
            }
        }
        services.extend(rule.services.iter().cloned());
    }
    (deletes, services)
}

fn build_matches(pattern: &str, current: &str) -> bool {
    if pattern.eq_ignore_ascii_case("ALL") {
        return true;
    }
    // PS `-match` = regex substring; versions are plain dots — substring is enough
    current.contains(pattern)
}

fn lang_matches(pattern: &str, current: u32) -> bool {
    if pattern.eq_ignore_ascii_case("ALL") {
        return true;
    }
    pattern.parse::<u32>().map(|p| p == current).unwrap_or(false)
}

/// WMI Win32_OperatingSystem.Version equivalent: major.minor.build
fn current_os_version() -> String {
    let Ok(key) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        KEY_READ,
    ) else {
        return String::new();
    };
    let major = key
        .get_value::<u32, _>("CurrentMajorVersionNumber")
        .unwrap_or(0);
    let minor = key
        .get_value::<u32, _>("CurrentMinorVersionNumber")
        .unwrap_or(0);
    let build = key
        .get_value::<String, _>("CurrentBuildNumber")
        .unwrap_or_default();
    if major == 0 && build.is_empty() {
        // fallback ProductVersion (e.g. "6.1.7601")
        return key.get_value::<String, _>("CurrentVersion").unwrap_or_default();
    }
    if major == 0 {
        return build;
    }
    format!("{major}.{minor}.{build}")
}

/// WMI OSLanguage: user default LANGID as decimal (1033 = en-US).
fn current_os_lang() -> u32 {
    use windows::Win32::Globalization::GetUserDefaultLangID;
    unsafe { GetUserDefaultLangID() as u32 }
}

/// Action="*": walk key + WOW6432Node twin; emit value-level `00:/01:/02:\key\value`.
fn expand_registry_star(path: &str) -> Vec<String> {
    let mut out = Vec::new();
    let encoded = encode_hive(path);
    expand_walk(&encoded, &mut out);
    // ShimRegistryCollection WOW6432Node twin (MSIMATSFN.ps1:1775-1784)
    let lower = encoded.to_lowercase();
    if let Some(rest) = lower.strip_prefix("02:software\\") {
        let wow = format!("02:software\\wow6432node\\{rest}");
        // preserve original case of rest from encoded
        if let Some(orig) = encoded.find("software\\").or_else(|| encoded.find("Software\\")) {
            let suffix = &encoded[orig + "software\\".len()..];
            let wow = format!("02:Software\\Wow6432Node\\{suffix}");
            expand_walk(&wow, &mut out);
        } else {
            expand_walk(&wow, &mut out);
        }
    } else if lower.starts_with("00:") {
        let wow = format!("00:Wow6432Node\\{}", &encoded[3..]);
        expand_walk(&wow, &mut out);
    }
    out
}

fn expand_walk(encoded_path: &str, out: &mut Vec<String>) {
    let Some((hive, key_path, _)) = split_encoded(encoded_path) else {
        return;
    };
    let Ok(key) = RegKey::predef(hive).open_subkey_with_flags(key_path, KEY_READ | KEY_WOW64_64KEY)
    else {
        return;
    };
    // parent values
    for val in key.enum_values().flatten() {
        if !val.0.is_empty() {
            out.push(format!("{encoded_path}\\{}", val.0));
        }
    }
    for sub in key.enum_keys().flatten() {
        let child = format!("{encoded_path}\\{sub}");
        expand_walk(&child, out);
    }
}

fn split_encoded(s: &str) -> Option<(winreg::HKEY, String, String)> {
    use winreg::enums::{HKEY_CLASSES_ROOT, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS};
    let (root, rest) = if let Some(r) = s.strip_prefix("00:") {
        (HKEY_CLASSES_ROOT, r)
    } else if let Some(r) = s.strip_prefix("01:") {
        (HKEY_CURRENT_USER, r)
    } else if let Some(r) = s.strip_prefix("02:") {
        (HKEY_LOCAL_MACHINE, r)
    } else if let Some(r) = s.strip_prefix("03:") {
        (HKEY_USERS, r)
    } else if let Some(r) = s.strip_prefix("HKLM:") {
        (HKEY_LOCAL_MACHINE, r)
    } else if let Some(r) = s.strip_prefix("HKCR:") {
        (HKEY_CLASSES_ROOT, r)
    } else if let Some(r) = s.strip_prefix("HKCU:") {
        (HKEY_CURRENT_USER, r)
    } else {
        return None;
    };
    Some((root, rest.to_string(), String::new()))
}

/// RegistryHiveReplaceShim (MSIMATSFN.ps1:1519-1533).
fn encode_hive(path: &str) -> String {
    let u = path.to_uppercase();
    let u = u
        .replace("HKEY_CLASSES_ROOT", "00:")
        .replace("HKEY_CURRENT_USER", "01:")
        .replace("HKEY_LOCAL_MACHINE", "02:")
        .replace("HKEY_USERS", "03:")
        .replace("HKCR:", "00:")
        .replace("HKCU:", "01:")
        .replace("HKLM:", "02:")
        .replace("HKU:", "03:");
    // original uppercases entire key — restore practical case for reg APIs
    // (winreg paths are case-insensitive; keep upper for parity with PS)
    u
}

/// File path tokens (MSIMATSFN.ps1:1562-1646). Only tokens present in cab.
fn expand_file_token(path: &str) -> String {
    let mut s = path.to_string();
    if s.contains("%5%") {
        let root = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
        s = s.replace("%5%", &root);
    }
    if s.contains("%10%") {
        let windir = std::env::var("WinDir").unwrap_or_else(|_| r"C:\Windows".into());
        s = s.replace("%10%", &windir);
    }
    if s.contains("%16627%") {
        let appdata = std::env::var("APPDATA").unwrap_or_default();
        s = s.replace("%16627%", &appdata);
    }
    s
}

/// Parse embedded cab shim.xml (flat ProductCode/ProductName/OS siblings).
pub fn parse_shim_xml(xml: &str) -> Result<ShimRules> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);

    let mut rules = ShimRules::default();
    let mut product: Option<ShimProduct> = None;
    let mut os: Option<OsRule> = None;
    // which list RegistryValue appends to: true = star (*), false = dash (-)
    let mut hive_action_star: Option<bool> = None;
    let mut text = String::new();
    let mut in_product_code = false;
    let mut in_product_name = false;
    let mut in_os = false;
    let mut in_language = false;
    let mut in_registry_value = false;
    let mut in_file_name = false;
    let mut in_service = false;

    loop {
        match reader.read_event().context("shim.xml read") {
            Ok(Event::Start(e)) | Ok(Event::Empty(e)) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).to_string();
                match name.as_str() {
                    "ProductCode" => {
                        in_product_code = true;
                        text.clear();
                    }
                    "ProductName" => {
                        in_product_name = true;
                        text.clear();
                    }
                    "OS" => {
                        in_os = true;
                        let build = e
                            .attributes()
                            .flatten()
                            .find(|a| a.key.as_ref() == b"Build")
                            .map(|a| String::from_utf8_lossy(&a.value).to_string())
                            .unwrap_or_else(|| "ALL".into());
                        os = Some(OsRule {
                            build,
                            ..Default::default()
                        });
                    }
                    "Language" => {
                        in_language = true;
                        if let Some(rule) = os.as_mut() {
                            rule.language = e
                                .attributes()
                                .flatten()
                                .find(|a| a.key.as_ref() == b"Code")
                                .map(|a| String::from_utf8_lossy(&a.value).to_string())
                                .unwrap_or_else(|| "ALL".into());
                        }
                    }
                    "RegistryHive" => {
                        let action = e
                            .attributes()
                            .flatten()
                            .find(|a| a.key.as_ref() == b"Action")
                            .map(|a| String::from_utf8_lossy(&a.value).to_string())
                            .unwrap_or_default();
                        hive_action_star = Some(action == "*");
                    }
                    "RegistryValue" => {
                        in_registry_value = true;
                        text.clear();
                    }
                    "FileName" => {
                        in_file_name = true;
                        text.clear();
                    }
                    "Service" => {
                        in_service = true;
                        text.clear();
                    }
                    _ => {}
                }
            }
            Ok(Event::Text(t)) => {
                text.push_str(&t.unescape().unwrap_or_default());
            }
            Ok(Event::End(e)) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).to_string();
                match name.as_str() {
                    "ProductCode" => {
                        in_product_code = false;
                        let code = text.trim().to_string();
                        if !code.is_empty() {
                            if let Some(prev) = product.take() {
                                rules.products.push(prev);
                            }
                            product = Some(ShimProduct {
                                guid: code,
                                name: String::new(),
                                os_rules: Vec::new(),
                            });
                        }
                        text.clear();
                    }
                    "ProductName" => {
                        in_product_name = false;
                        if let Some(p) = product.as_mut() {
                            p.name = text.trim().to_string();
                        }
                        text.clear();
                    }
                    "OS" => {
                        in_os = false;
                        if let (Some(p), Some(rule)) = (product.as_mut(), os.take()) {
                            p.os_rules.push(rule);
                        }
                    }
                    "Language" => {
                        in_language = false;
                    }
                    "RegistryHive" => {
                        hive_action_star = None;
                    }
                    "RegistryValue" => {
                        in_registry_value = false;
                        let val = text.trim().to_string();
                        if !val.is_empty() {
                            if let Some(rule) = os.as_mut() {
                                if hive_action_star == Some(true) {
                                    rule.registry_star.push(val);
                                } else if hive_action_star == Some(false) {
                                    rule.registry_dash.push(val);
                                }
                            }
                        }
                        text.clear();
                    }
                    "FileName" => {
                        in_file_name = false;
                        let val = text.trim().to_string();
                        if !val.is_empty() {
                            if let Some(rule) = os.as_mut() {
                                rule.files.push(val);
                            }
                        }
                        text.clear();
                    }
                    "Service" => {
                        in_service = false;
                        let val = text.trim().to_string();
                        if !val.is_empty() {
                            if let Some(rule) = os.as_mut() {
                                rule.services.push(val);
                            }
                        }
                        text.clear();
                    }
                    _ => {}
                }
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(e) => return Err(e).context("shim.xml parse"),
        }
        let _ = (in_product_code, in_product_name, in_os, in_language, in_registry_value, in_file_name, in_service);
    }
    if let Some(prev) = product.take() {
        rules.products.push(prev);
    }
    Ok(rules)
}

pub fn list_products() -> Result<Vec<Product>> {
    let mut out = Vec::new();
    for code in msi_api::enum_products()? {
        let name = msi_api::get_product_info(&code, "ProductName").unwrap_or_default();
        let lp = msi_api::get_product_info(&code, "LocalPackage").ok();
        let healthy = match &lp {
            Some(p) if !p.is_empty() => PathBuf::from(p).exists(),
            _ => false,
        };
        out.push(Product {
            code,
            name,
            local_package: lp,
            local_package_healthy: healthy,
        });
    }
    Ok(out)
}

/// Root cause 3a: LocalPackage points at missing C:\Windows\Installer file.
pub fn detect_local_package_missing() -> Result<Vec<PatchIssue>> {
    let mut issues = Vec::new();
    for p in list_products()? {
        if !p.local_package_healthy {
            issues.push(PatchIssue {
                product_or_patch: p.code,
                detail: match &p.local_package {
                    Some(lp) if !lp.is_empty() => format!("LocalPackage missing on disk: {lp}"),
                    _ => "LocalPackage value absent".into(),
                },
            });
        }
    }
    Ok(issues)
}

/// Root cause 3b: Patches / AllPatches entries vs on-disk cache.
pub fn detect_patch_cache_issues() -> Result<Vec<PatchIssue>> {
    let mut issues = Vec::new();
    let installer = PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()))
        .join("Installer");

    let base = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer",
        KEY_READ | KEY_WOW64_64KEY,
    );
    if let Ok(base) = base {
        if let Ok(all) = base.open_subkey_with_flags("AllPatches", KEY_READ | KEY_WOW64_64KEY) {
            for guid in all.enum_keys().flatten() {
                if let Ok(pk) = all.open_subkey_with_flags(&guid, KEY_READ | KEY_WOW64_64KEY) {
                    let cached = pk
                        .get_value::<String, _>("Cached")
                        .ok()
                        .or_else(|| pk.get_value::<String, _>("LocalPackage").ok());
                    if let Some(c) = cached {
                        if !c.is_empty() && !PathBuf::from(&c).exists() {
                            let short = installer.join(
                                PathBuf::from(&c)
                                    .file_name()
                                    .map(|n| n.to_string_lossy().to_string())
                                    .unwrap_or_default(),
                            );
                            if !PathBuf::from(&c).exists() && !short.exists() {
                                issues.push(PatchIssue {
                                    product_or_patch: guid,
                                    detail: format!("AllPatches cache file missing: {c}"),
                                });
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(issues)
}

/// Root cause 1: msiserver\Wow64 == "1" (TS gate: TS_Wow64Detect.ps1:23).
/// `present` is true only when value equals "1"; `value` keeps raw for RS diagnostics.
pub fn detect_wow64_flag() -> Result<Wow64Flag> {
    let key = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(
        r"SYSTEM\CurrentControlSet\Services\msiserver",
        KEY_READ | KEY_WOW64_64KEY,
    )?;
    let value: Option<String> = key.get_value("Wow64").ok();
    let present = value.as_deref() == Some("1");
    Ok(Wow64Flag {
        present,
        value,
    })
}

/// RegistryHiveReplaceShim form for ARP paths (02:\...).
/// Exposed for cleaner ARP expansion (ShimRegistryCollection).
pub fn encode_hive_for_arp(path: &str) -> String {
    encode_hive(path)
}

/// Full diagnose snapshot.
#[derive(Debug)]
pub struct Diagnosis {
    pub wow64: Wow64Flag,
    pub local_package: Vec<PatchIssue>,
    pub patch_cache: Vec<PatchIssue>,
    pub products: Vec<Product>,
}

pub fn diagnose(product_filter: Option<&str>) -> Result<Diagnosis> {
    let mut d = Diagnosis {
        wow64: detect_wow64_flag()?,
        local_package: detect_local_package_missing()?,
        patch_cache: detect_patch_cache_issues()?,
        products: list_products()?,
    };
    if let Some(f) = product_filter {
        let f = f.to_uppercase();
        d.local_package
            .retain(|i| i.product_or_patch.eq_ignore_ascii_case(&f));
        d.patch_cache
            .retain(|i| i.product_or_patch.eq_ignore_ascii_case(&f));
        d.products.retain(|p| p.code.eq_ignore_ascii_case(&f));
    }
    Ok(d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_embedded_shim_products() {
        let rules = load_shim_rules().expect("parse");
        assert!(!rules.products.is_empty());
        let p = rules
            .products
            .iter()
            .find(|p| p.guid.contains("CE2CDD62"))
            .expect("first product");
        assert_eq!(p.name, "Microsoft .NET Framework 3.5 SP1");
        assert!(p.os_rules.iter().any(|o| o.build == "5.1.2600"));
        let star = p
            .os_rules
            .iter()
            .find(|o| o.build == "5.1.2600")
            .unwrap();
        assert!(star.registry_star.iter().any(|r| r.contains("NDP\\v3.5")));
    }

    #[test]
    fn parses_antimalware_services() {
        let rules = load_shim_rules().unwrap();
        let p = rules
            .products
            .iter()
            .find(|p| p.guid.contains("774088D4"))
            .expect("antimalware");
        assert!(p.os_rules[0]
            .services
            .iter()
            .any(|s| s == "Microsoft Antimalware Service"));
        assert!(p.os_rules[0]
            .registry_star
            .iter()
            .any(|r| r.contains("UpgradeCodes")));
    }

    #[test]
    fn build_and_lang_match_all() {
        assert!(build_matches("ALL", "10.0.22621"));
        assert!(build_matches("10.0.22621", "10.0.22621"));
        assert!(!build_matches("5.1.2600", "10.0.22621"));
        assert!(lang_matches("ALL", 1033));
        assert!(lang_matches("1033", 1033));
        assert!(!lang_matches("1041", 1033));
    }

    #[test]
    fn encode_hive_maps_long_forms() {
        assert_eq!(
            encode_hive("HKEY_LOCAL_MACHINE\\SOFTWARE\\X"),
            "02:\\SOFTWARE\\X"
        );
        assert_eq!(encode_hive("HKCU:\\Software\\Y"), "01:\\SOFTWARE\\Y");
    }
}
