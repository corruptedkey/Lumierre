use sha2::{Digest, Sha256};
use std::ffi::c_void;
use std::fs::File;
use std::io::Read;
use std::ptr;

use crate::patch::{find_all_strings, read_string};

#[link(name = "user32")]
unsafe extern "system" {
    fn MessageBoxW(hWnd: *mut c_void, lpText: *const u16, lpCaption: *const u16, uType: u32)
    -> i32;
}

#[derive(Debug, Clone, Copy)]
pub struct VersionProfile {
    pub version: &'static str,
    pub sha256: &'static str,
    pub url_rva: usize,
    pub pb_rva: usize,
}

#[derive(Debug, Clone)]
pub struct ResolvedVersion {
    pub version: String,
    pub url_rva: usize,
    pub pb_rva: usize,
    pub autoscanned: bool,
}

pub const SUPPORTED_VERSIONS: &[VersionProfile] = &[
    VersionProfile {
        version: "1.2.40",
        sha256: "1c22b9e93782853c3a8c6bbbc35d1abc53e206947333c16eead20302d75f6431",
        url_rva: 0x1559496,
        pb_rva: 0x1558a12,
    },
    VersionProfile {
        version: "1.2.39",
        sha256: "0653579d95c324b1ee3df869c7ec333110ee55e1b86791c7b2fa051834fc8ee8",
        url_rva: 0x154b986,
        pb_rva: 0x154b0fa,
    },
    VersionProfile {
        version: "1.2.38",
        sha256: "7005338494c3b7b2ac6e4c01c90894001ff381fe13e059557066f32f710fd26a",
        url_rva: 0x14d79c6,
        pb_rva: 0x14d713c,
    },
    VersionProfile {
        version: "1.2.37",
        sha256: "7a201097959383133eceda9c0aa698120cac3f5ecc3c7e0b9382d647cbb5b73d",
        url_rva: 0x14d4236,
        pb_rva: 0x14d39ac,
    },
    VersionProfile {
        version: "1.2.36",
        sha256: "f76d94163d16ec0ab0251e5c795638ad28d3d0a2727fddf2ef16f77268a9f143",
        url_rva: 0x1485f7e,
        pb_rva: 0x148572c,
    },
    VersionProfile {
        version: "1.2.35",
        sha256: "fa22cca93df5a4dff8c9f3d74d6f141bbdab83253b354b7e2a02016ea98cd246",
        url_rva: 0x1463a6e,
        pb_rva: 0x146321c,
    },
    VersionProfile {
        version: "1.2.34",
        sha256: "d2506b893cb83fa31ac5c59a3277d478520a1f49f3824d3bae79d0ec409f4c3f",
        url_rva: 0x14551b6,
        pb_rva: 0x1454964,
    },
    VersionProfile {
        version: "1.2.33-beta",
        sha256: "af2439d19663cdc09a52a004e42bc803d3067a81b5c693eb3b5501d47cc2fc58",
        url_rva: 0x1455276,
        pb_rva: 0x1454a24,
    },
    VersionProfile {
        version: "1.2.32-beta",
        sha256: "0f8eed9561ac8659c3cdc9fdafa4151257069c2133e3a42a69d7ef9cb1f02353",
        url_rva: 0x14167de,
        pb_rva: 0x1415f8c,
    },
    VersionProfile {
        version: "1.2.31",
        sha256: "8966864d67e9575fceb3bad550c300147c4518aa0c218391c175e8b90cafa079",
        url_rva: 0x13e7140,
        pb_rva: 0x13e6af0,
    },
    VersionProfile {
        version: "1.2.30",
        sha256: "0e79109155125a8640d7dcdb48bd619f7d43a26142c465e31bdd02ae8906eb02",
        url_rva: 0x13a3a3e,
        pb_rva: 0x13a364e,
    },
    VersionProfile {
        version: "1.2.28",
        sha256: "484ce4e160a42a5883cee2c8f51d384a5922595846178fb2429455b689bc250f",
        url_rva: 0x135a47e,
        pb_rva: 0x135a093,
    },
    VersionProfile {
        version: "1.2.27",
        sha256: "ef04fee14877329f8c1f351c8dea8de2ae50656e0915f5c4cc5560b21c5eeaab",
        url_rva: 0x13565BE,
        pb_rva: 0x13561D3,
    },
];

pub fn show_error_box(title: &str, message: &str) {
    let wtitle: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
    let wmsg: Vec<u16> = message.encode_utf16().chain(std::iter::once(0)).collect();
    const MB_OK: u32 = 0x00000000;
    const MB_ICONERROR: u32 = 0x00000010;
    unsafe {
        MessageBoxW(
            ptr::null_mut(),
            wmsg.as_ptr(),
            wtitle.as_ptr(),
            MB_OK | MB_ICONERROR,
        );
    }
}

pub fn show_info_box(title: &str, message: &str) {
    let wtitle: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
    let wmsg: Vec<u16> = message.encode_utf16().chain(std::iter::once(0)).collect();
    const MB_OK: u32 = 0x00000000;
    const MB_ICONINFORMATION: u32 = 0x00000040;
    unsafe {
        MessageBoxW(
            ptr::null_mut(),
            wmsg.as_ptr(),
            wtitle.as_ptr(),
            MB_OK | MB_ICONINFORMATION,
        );
    }
}

pub fn compute_current_exe_sha256() -> Result<(String, String), String> {
    let exe_path = std::env::current_exe()
        .map_err(|e| format!("Failed to get current executable path: {e}"))?;
    let exe_name = exe_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("unknown")
        .to_string();

    let mut file = File::open(&exe_path)
        .map_err(|e| format!("Failed to open executable {}: {e}", exe_path.display()))?;

    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 65536];
    loop {
        let n = file
            .read(&mut buffer)
            .map_err(|e| format!("Failed reading executable: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buffer[..n]);
    }

    let hash_hex = format!("{:x}", hasher.finalize());
    Ok((exe_name, hash_hex))
}

fn detect_build_version() -> String {
    for rva in unsafe { find_all_strings("build ") } {
        if let Some(text) = unsafe { read_string(rva, 64) } {
            if let Some(rest) = text.strip_prefix("build ") {
                let raw: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_digit() || *c == '.')
                    .collect();
                let candidate = raw.trim_end_matches('.');

                let is_version =
                    candidate.contains('.') && candidate.split('.').all(|part| !part.is_empty());

                if is_version {
                    return format!("v{}", candidate);
                }
            }
        }
    }
    "unknown".to_string()
}

pub fn detect_version(show_dialog: bool) -> Result<ResolvedVersion, String> {
    let (exe_name, current_hash) = compute_current_exe_sha256()?;

    if !exe_name.eq_ignore_ascii_case("lumabar.exe") {
        return Err(format!(
            "Loaded into non-target executable: {exe_name}. Skipping patches."
        ));
    }

    for profile in SUPPORTED_VERSIONS {
        if current_hash.eq_ignore_ascii_case(profile.sha256) {
            return Ok(ResolvedVersion {
                version: format!("v{}", profile.version),
                url_rva: profile.url_rva,
                pb_rva: profile.pb_rva,
                autoscanned: false,
            });
        }
    }

    let version = detect_build_version();
    if let Some((url_rva, pb_rva)) = unsafe { crate::patch::autoscan_offsets(&version) } {
        return Ok(ResolvedVersion {
            version,
            url_rva,
            pb_rva,
            autoscanned: true,
        });
    }

    let supported_info = SUPPORTED_VERSIONS
        .iter()
        .map(|v| format!("  - v{}", v.version))
        .collect::<Vec<_>>()
        .join("\n");

    let error_msg = format!(
        "Unsupported Lumabar version detected!\n\n\
         Executable: {}\n\n\
         Current version: {}\n\n\
         Supported versions:\n{}\n\n\
         Autoscan failed and Lumierre initialization has been aborted.",
        exe_name, version, supported_info
    );

    if show_dialog {
        show_error_box("Lumabar", &error_msg);
    }
    Err(error_msg)
}
