//! Thin unsafe wrappers over msi.dll. No policy logic — callers own ordering.

use windows::Win32::Foundation::{ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
use windows::Win32::System::ApplicationInstallationAndServicing::*;
use windows::core::{PCWSTR, PWSTR};

// MsiViewClose is available under the same feature module.

#[derive(Debug)]
pub struct MsiError {
    pub api: &'static str,
    pub code: u32,
}

impl std::fmt::Display for MsiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} failed: {}", self.api, self.code)
    }
}

impl std::error::Error for MsiError {}

fn msi_err(api: &'static str, code: u32) -> MsiError {
    MsiError { api, code }
}

fn w(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// I1: INSTALLUILEVEL_NONE before uninstall; MsiConfigureProductW(code, 1, 2)
/// where 1 = INSTALLLEVEL_MINIMUM, 2 = INSTALLSTATE_ABSENT.
/// Level is ignored by MSI when state != INSTALLSTATE_DEFAULT; silent UI comes
/// from this call, not from literal 2. Do not "fix" these literals.
pub fn configure_product_uninstall(product_code: &str) -> Result<(), MsiError> {
    unsafe {
        let _ = MsiSetInternalUI(INSTALLUILEVEL_NONE, None);
        // (INSTALLLEVEL_MINIMUM, INSTALLSTATE_ABSENT)
        let rc = MsiConfigureProductW(
            PCWSTR(w(product_code).as_ptr()),
            INSTALLLEVEL_MINIMUM,
            INSTALLSTATE_ABSENT,
        );
        if rc != ERROR_SUCCESS.0 {
            return Err(msi_err("MsiConfigureProductW", rc));
        }
        Ok(())
    }
}

pub fn enum_products() -> Result<Vec<String>, MsiError> {
    let mut out = Vec::new();
    let mut buf = [0u16; 39];
    let mut idx = 0u32;
    loop {
        let rc = unsafe { MsiEnumProductsW(idx, PWSTR(buf.as_mut_ptr())) };
        if rc == ERROR_SUCCESS.0 {
            let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            out.push(String::from_utf16_lossy(&buf[..len]));
            idx += 1;
        } else if rc == ERROR_NO_MORE_ITEMS.0 {
            break;
        } else {
            return Err(msi_err("MsiEnumProductsW", rc));
        }
    }
    Ok(out)
}

pub fn get_product_info(product: &str, property: &str) -> Result<String, MsiError> {
    let mut buf = vec![0u16; 1024];
    let mut len = buf.len() as u32;
    let rc = unsafe {
        MsiGetProductInfoW(
            PCWSTR(w(product).as_ptr()),
            PCWSTR(w(property).as_ptr()),
            Some(PWSTR(buf.as_mut_ptr())),
            Some(&mut len),
        )
    };
    if rc != ERROR_SUCCESS.0 {
        return Err(msi_err("MsiGetProductInfoW", rc));
    }
    Ok(String::from_utf16_lossy(&buf[..len as usize]))
}

pub fn enum_components() -> Result<Vec<String>, MsiError> {
    let mut out = Vec::new();
    let mut buf = [0u16; 39];
    let mut idx = 0u32;
    loop {
        let rc = unsafe { MsiEnumComponentsW(idx, PWSTR(buf.as_mut_ptr())) };
        if rc == ERROR_SUCCESS.0 {
            let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            out.push(String::from_utf16_lossy(&buf[..len]));
            idx += 1;
        } else if rc == ERROR_NO_MORE_ITEMS.0 {
            break;
        } else {
            return Err(msi_err("MsiEnumComponentsW", rc));
        }
    }
    Ok(out)
}

/// Port of ProductLPRMain.GetComponentPath path lookup:
/// MsiGetComponentPath(szProduct, szComponent, ...). Product code is required.
/// Original filter: iError != -1 && path non-empty && does not end with '\'.
pub fn get_component_path(product: &str, component: &str) -> Result<Option<String>, MsiError> {
    let mut buf = vec![0u16; 1024];
    let mut len = buf.len() as u32;
    let state = unsafe {
        MsiGetComponentPathW(
            PCWSTR(w(product).as_ptr()),
            PCWSTR(w(component).as_ptr()),
            Some(PWSTR(buf.as_mut_ptr())),
            Some(&mut len),
        )
    };
    // INSTALLSTATE_UNKNOWN = -1 in original (iError != -1 filter)
    let raw = state.0;
    if raw == INSTALLSTATE_UNKNOWN.0 {
        return Ok(None);
    }
    let path = String::from_utf16_lossy(&buf[..len as usize]);
    if path.is_empty() || path.ends_with('\\') {
        return Ok(None);
    }
    Ok(Some(path))
}

/// I3: other product clients of a component. Empty vec = unshared (safe to delete).
pub fn enum_clients(component: &str) -> Result<Vec<String>, MsiError> {
    let mut out = Vec::new();
    let mut buf = [0u16; 39];
    let mut idx = 0u32;
    loop {
        let rc =
            unsafe { MsiEnumClientsW(PCWSTR(w(component).as_ptr()), idx, PWSTR(buf.as_mut_ptr())) };
        if rc == ERROR_SUCCESS.0 {
            let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            out.push(String::from_utf16_lossy(&buf[..len]));
            idx += 1;
        } else if rc == ERROR_NO_MORE_ITEMS.0 {
            break;
        } else {
            return Err(msi_err("MsiEnumClientsW", rc));
        }
    }
    Ok(out)
}

/// PatchGUID from .msp via MsiExtractPatchXMLData.
pub fn extract_patch_guid(msp_path: &str) -> Result<String, MsiError> {
    let mut xml_len: u32 = 0;
    let rc = unsafe {
        MsiExtractPatchXMLDataW(PCWSTR(w(msp_path).as_ptr()), None, None, Some(&mut xml_len))
    };
    if rc != ERROR_SUCCESS.0 {
        return Err(msi_err("MsiExtractPatchXMLDataW(size)", rc));
    }
    let mut buf = vec![0u16; xml_len as usize + 1];
    let rc = unsafe {
        MsiExtractPatchXMLDataW(
            PCWSTR(w(msp_path).as_ptr()),
            None,
            Some(PWSTR(buf.as_mut_ptr())),
            Some(&mut xml_len),
        )
    };
    if rc != ERROR_SUCCESS.0 {
        return Err(msi_err("MsiExtractPatchXMLDataW", rc));
    }
    let xml = String::from_utf16_lossy(&buf[..xml_len as usize]);
    // C# PatchExtendedInfo: root.GetAttribute("PatchGUID") → attribute form.
    for id in ["PatchGUID=\"", "PatchGUID\" Value=\""] {
        if let Some(p) = xml.find(id) {
            let rest = &xml[p + id.len()..];
            if let Some(end) = rest.find('"') {
                let v = &rest[..end];
                if !v.is_empty() {
                    return Ok(v.to_string());
                }
            }
        }
    }
    Err(MsiError {
        api: "PatchGUID parse",
        code: 0,
    })
}

/// ProductCode property from .msi path (MsiOpenDatabase + SQL view).
pub fn open_product_code(msi_path: &str) -> Result<String, MsiError> {
    unsafe {
        let mut h_db = MSIHANDLE(0);
        let rc = MsiOpenDatabaseW(PCWSTR(w(msi_path).as_ptr()), PCWSTR(w("\0").as_ptr()), &mut h_db);
        if rc != ERROR_SUCCESS.0 {
            return Err(msi_err("MsiOpenDatabaseW", rc));
        }
        let sql = w("SELECT `Value` FROM `Property` WHERE `Property` = 'ProductCode'");
        let mut h_view = MSIHANDLE(0);
        let rc = MsiDatabaseOpenViewW(h_db, PCWSTR(sql.as_ptr()), &mut h_view);
        if rc != ERROR_SUCCESS.0 {
            return Err(msi_err("MsiDatabaseOpenViewW", rc));
        }
        let rc = MsiViewExecute(h_view, MSIHANDLE(0));
        if rc != ERROR_SUCCESS.0 {
            return Err(msi_err("MsiViewExecute", rc));
        }
        let mut h_rec = MSIHANDLE(0);
        let rc = MsiViewFetch(h_view, &mut h_rec);
        if rc != ERROR_SUCCESS.0 {
            let _ = MsiCloseHandle(h_view);
            let _ = MsiCloseHandle(h_db);
            return Err(msi_err("MsiViewFetch", rc));
        }
        let mut buf = vec![0u16; 256];
        let mut len = buf.len() as u32;
        let rc = MsiRecordGetStringW(h_rec, 1, Some(PWSTR(buf.as_mut_ptr())), Some(&mut len));
        let _ = MsiCloseHandle(h_rec);
        let _ = MsiViewClose(h_view);
        let _ = MsiCloseHandle(h_view);
        let _ = MsiCloseHandle(h_db);
        if rc != ERROR_SUCCESS.0 {
            return Err(msi_err("MsiRecordGetStringW", rc));
        }
        Ok(String::from_utf16_lossy(&buf[..len as usize]))
    }
}
