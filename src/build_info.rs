use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::sync::OnceLock;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuildInfo {
    pub version: String,
    pub git_sha: String,
    pub git_dirty: bool,
    pub build_time: String,
    pub target: String,
    pub profile: String,
    pub binary_path: String,
    pub binary_sha256: String,
}

fn compute_exe_info() -> (String, String) {
    let Ok(path) = std::env::current_exe() else {
        return ("unknown".to_string(), "unknown".to_string());
    };
    let path_str = path.to_string_lossy().into_owned();
    let hash = File::open(&path)
        .ok()
        .and_then(|mut f| {
            let mut hasher = Sha256::new();
            let mut buf = [0u8; 16384];
            loop {
                match f.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => hasher.update(&buf[..n]),
                    Err(_) => return None,
                }
            }
            Some(hex::encode(hasher.finalize()))
        })
        .unwrap_or_else(|| "unknown".to_string());
    (path_str, hash)
}

pub fn build_info() -> &'static BuildInfo {
    static INFO: OnceLock<BuildInfo> = OnceLock::new();
    INFO.get_or_init(|| {
        let (binary_path, binary_sha256) = compute_exe_info();
        BuildInfo {
            version: env!("CARGO_PKG_VERSION").to_string(),
            git_sha: option_env!("NP_GIT_SHA").unwrap_or("unknown").to_string(),
            git_dirty: option_env!("NP_GIT_DIRTY").unwrap_or("false") == "true",
            build_time: option_env!("NP_BUILD_TIME").unwrap_or("unknown").to_string(),
            target: option_env!("NP_TARGET").unwrap_or("unknown").to_string(),
            profile: option_env!("NP_PROFILE").unwrap_or("unknown").to_string(),
            binary_path,
            binary_sha256,
        }
    })
}
