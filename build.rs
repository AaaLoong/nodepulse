use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn mime_for_extension(ext: &str) -> &'static str {
    match ext.to_ascii_lowercase().as_str() {
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "html" | "htm" => "text/html; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        "ttf" => "font/ttf",
        "otf" => "font/otf",
        "json" | "map" => "application/json; charset=utf-8",
        "txt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn collect_files(root: &Path, dir: &Path, out: &mut Vec<(String, PathBuf)>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    println!("cargo:rerun-if-changed={}", dir.display());
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for path in paths {
        if path.is_dir() {
            collect_files(root, &path, out);
        } else if path.is_file() {
            println!("cargo:rerun-if-changed={}", path.display());
            if let Ok(rel) = path.strip_prefix(root) {
                let rel_unix = rel
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/");
                out.push((rel_unix, path));
            }
        }
    }
}

fn generate_embedded_dist_assets(manifest_dir: &Path, out_dir: &Path) {
    let assets_root = manifest_dir.join("web").join("dist").join("assets");
    let mut files = Vec::new();
    collect_files(&assets_root, &assets_root, &mut files);
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut code = String::from(
        "pub fn mime_for_asset_path(rel_path: &str) -> &'static str {\n\
         \x20   let ext = rel_path.rsplit('.').next().unwrap_or(\"\");\n\
         \x20   match ext.to_ascii_lowercase().as_str() {\n\
         \x20       \"js\" | \"mjs\" => \"application/javascript; charset=utf-8\",\n\
         \x20       \"css\" => \"text/css; charset=utf-8\",\n\
         \x20       \"html\" | \"htm\" => \"text/html; charset=utf-8\",\n\
         \x20       \"svg\" => \"image/svg+xml\",\n\
         \x20       \"png\" => \"image/png\",\n\
         \x20       \"jpg\" | \"jpeg\" => \"image/jpeg\",\n\
         \x20       \"webp\" => \"image/webp\",\n\
         \x20       \"ico\" => \"image/x-icon\",\n\
         \x20       \"woff2\" => \"font/woff2\",\n\
         \x20       \"woff\" => \"font/woff\",\n\
         \x20       \"ttf\" => \"font/ttf\",\n\
         \x20       \"otf\" => \"font/otf\",\n\
         \x20       \"json\" | \"map\" => \"application/json; charset=utf-8\",\n\
         \x20       \"txt\" => \"text/plain; charset=utf-8\",\n\
         \x20       _ => \"application/octet-stream\",\n\
         \x20   }\n\
         }\n\n\
         pub const DIST_ASSET_PATHS: &[&str] = &[\n",
    );

    for (rel_unix, _) in &files {
        code.push_str(&format!("    {:?},\n", rel_unix));
    }
    code.push_str("];\n\n");

    code.push_str(
        "pub fn get_dist_asset(rel_path: &str) -> Option<(&'static str, &'static [u8])> {\n    match rel_path {\n",
    );
    for (rel_unix, full_path) in files {
        let ext = full_path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        let mime = mime_for_extension(ext);
        let suffix = format!("/web/dist/assets/{}", rel_unix);
        code.push_str(&format!(
            "        {:?} => Some(({:?}, include_bytes!(concat!(env!(\"CARGO_MANIFEST_DIR\"), {:?})))),\n",
            rel_unix, mime, suffix
        ));
    }
    code.push_str("        _ => None,\n    }\n}\n");

    let target_file = out_dir.join("embedded_dist_assets.rs");
    fs::write(&target_file, code).expect("failed to write embedded_dist_assets.rs");
}

fn main() {
    println!("cargo:rerun-if-changed=src");
    println!("cargo:rerun-if-changed=Cargo.toml");
    println!("cargo:rerun-if-changed=Cargo.lock");
    println!("cargo:rerun-if-changed=.git/index");
    println!("cargo:rerun-if-env-changed=SOURCE_DATE_EPOCH");
    println!("cargo:rerun-if-changed=.git/HEAD");
    println!("cargo:rerun-if-changed=.git/refs/heads");
    println!("cargo:rerun-if-changed=web/dist");
    println!("cargo:rerun-if-changed=web/dist/index.html");
    println!("cargo:rerun-if-changed=web/legacy");
    println!("cargo:rerun-if-changed=web/legacy/index.html");
    println!("cargo:rerun-if-changed=web/legacy/access-analytics.js");
    println!("cargo:rerun-if-env-changed=NODEPULSE_UI");

    let manifest_dir =
        PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR missing"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR missing"));
    generate_embedded_dist_assets(&manifest_dir, &out_dir);

    let git_sha = Command::new("git")
        .args(["rev-parse", "--short=12", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string());

    let git_dirty = Command::new("git")
        .args(["status", "--porcelain"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| !o.stdout.is_empty())
        .unwrap_or(false);

    let mut date = Command::new("date");
    date.arg("-u");
    if let Ok(epoch) = env::var("SOURCE_DATE_EPOCH") {
        if epoch.bytes().all(|b| b.is_ascii_digit()) && !epoch.is_empty() {
            date.args(["-d", &format!("@{}", epoch)]);
        }
    }
    let build_time = date
        .arg("+%Y-%m-%dT%H:%M:%SZ")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string());

    let target = env::var("TARGET").unwrap_or_else(|_| "unknown".to_string());
    let profile = env::var("PROFILE").unwrap_or_else(|_| "unknown".to_string());

    println!("cargo:rustc-env=NP_GIT_SHA={}", git_sha);
    println!("cargo:rustc-env=NP_GIT_DIRTY={}", if git_dirty { "true" } else { "false" });
    println!("cargo:rustc-env=NP_BUILD_TIME={}", build_time);
    println!("cargo:rustc-env=NP_TARGET={}", target);
    println!("cargo:rustc-env=NP_PROFILE={}", profile);
}
