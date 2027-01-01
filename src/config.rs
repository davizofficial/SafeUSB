use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

const EMBEDDED_EXTENSIONS: &str = include_str!("../config/suspicious_ext.txt");

const DECOY_EXTENSIONS: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "jpg", "jpeg", "png",
    "gif", "bmp", "mp3", "mp4", "avi", "mkv", "zip", "rar", "7z",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalRiskKind {
    AutorunInf,
    DoubleExtension,
    RiskyExtension,
}

pub fn parse_extensions(raw: &str) -> HashSet<String> {
    raw.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_lowercase)
        .collect()
}

pub fn load_extensions() -> HashSet<String> {
    if let Some(path) = external_config_path() {
        if let Ok(content) = fs::read_to_string(path) {
            return parse_extensions(&content);
        }
    }
    parse_extensions(EMBEDDED_EXTENSIONS)
}

pub fn classify_local_risk(path: &Path, extensions: &HashSet<String>) -> Option<LocalRiskKind> {
    let file_name = path.file_name()?.to_str()?;
    if file_name.eq_ignore_ascii_case("autorun.inf") {
        return Some(LocalRiskKind::AutorunInf);
    }

    let ext = path.extension().and_then(|e| e.to_str())?;
    let dotted = format!(".{}", ext.to_lowercase());
    if !extensions.contains(&dotted) {
        return None;
    }

    if has_decoy_stem_extension(path) {
        return Some(LocalRiskKind::DoubleExtension);
    }

    Some(LocalRiskKind::RiskyExtension)
}

fn has_decoy_stem_extension(path: &Path) -> bool {
    let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
        return false;
    };
    let Some(inner_ext) = Path::new(stem).extension().and_then(|e| e.to_str()) else {
        return false;
    };
    let lower = inner_ext.to_lowercase();
    DECOY_EXTENSIONS.contains(&lower.as_str())
}

fn external_config_path() -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let candidate = dir.join("config").join("suspicious_ext.txt");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    let cwd_candidate = PathBuf::from("config").join("suspicious_ext.txt");
    if cwd_candidate.is_file() {
        return Some(cwd_candidate);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_ignores_comments() {
        let raw = "# High risk\n.EXE\n\n  .bat \n# Medium\n.js\n";
        let exts = parse_extensions(raw);
        assert!(exts.contains(".exe"));
        assert!(exts.contains(".bat"));
        assert!(exts.contains(".js"));
        assert_eq!(exts.len(), 3);
    }

    #[test]
    fn classifies_risky_double_ext_and_autorun() {
        let exts = parse_extensions(".exe\n.scr\n");
        assert_eq!(
            classify_local_risk(Path::new("payload.EXE"), &exts),
            Some(LocalRiskKind::RiskyExtension)
        );
        assert_eq!(
            classify_local_risk(Path::new("invoice.pdf.exe"), &exts),
            Some(LocalRiskKind::DoubleExtension)
        );
        assert_eq!(
            classify_local_risk(Path::new("photo.jpg.scr"), &exts),
            Some(LocalRiskKind::DoubleExtension)
        );
        assert_eq!(
            classify_local_risk(Path::new("Autorun.INF"), &exts),
            Some(LocalRiskKind::AutorunInf)
        );
        assert_eq!(classify_local_risk(Path::new("readme.txt"), &exts), None);
        assert_eq!(classify_local_risk(Path::new("no_extension"), &exts), None);
    }
}
