//! msiserver Wow64 value.
//! Faithful to cab: read/delete Wow64 only (OQ-3: no service stop).

use anyhow::Result;
use log::{info, warn};
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY};
use winreg::RegKey;

const MSISERVER_PATH: &str = r"SYSTEM\CurrentControlSet\Services\msiserver";

fn open_key(write: bool) -> Result<RegKey> {
    let flags = if write {
        winreg::enums::KEY_READ | winreg::enums::KEY_SET_VALUE | winreg::enums::KEY_WOW64_64KEY
    } else {
        KEY_READ | KEY_WOW64_64KEY
    };
    Ok(RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(MSISERVER_PATH, flags)?)
}

/// Read Wow64 value (raw).
pub fn read_wow64() -> Result<Option<String>> {
    let key = open_key(false)?;
    Ok(key.get_value::<String, _>("Wow64").ok())
}

/// Delete Wow64 value (RS_Wow64Detect.ps1:21 — deletes regardless of value).
/// No-op if absent.
pub fn delete_wow64() -> Result<bool> {
    let current = read_wow64()?;
    match current.as_deref() {
        None => {
            info!("Wow64 value absent — nothing to delete");
            Ok(false)
        }
        Some(v) if v != "1" => {
            // RS deletes any value; TS only detects == "1" (scanner gates present)
            warn!("Wow64={v:?} (not \"1\") — deleting anyway per RS_Wow64Detect");
            let key = open_key(true)?;
            key.delete_value("Wow64")?;
            Ok(true)
        }
        Some(_) => {
            let key = open_key(true)?;
            key.delete_value("Wow64")?;
            info!("deleted msiserver\\Wow64");
            Ok(true)
        }
    }
}
