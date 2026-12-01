//! High-level `play` preparation: open archive/volumes, bind Upper, apply RPG Maker repairs.
use crate::{
    archive::{Archive, Limits},
    repair::{
        RepairReport, archive_relative_name, corrected_previous_pixi_damage, fix_mpp_color_index,
        fix_package_name, fix_plugins_js, is_apple_double, previous_pixi_sourcemap_repair,
        remove_pixi_sourcemap, strip_achievement_calls_json,
    },
    runtime,
    save::Store,
    vfs::Overlay,
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

type Result<T> = std::result::Result<T, String>;

#[derive(Debug)]
pub struct PlaySummary {
    pub archive_display: String,
    pub wal_path: PathBuf,
    pub engine: Option<String>,
    pub game_root: Option<String>,
    pub repairs: RepairReport,
    pub mount_ready: bool,
}

fn archive_identity_token(archive: &Path) -> String {
    let paths =
        crate::volumes::resolve_archive(archive).unwrap_or_else(|_| vec![archive.to_path_buf()]);
    let mut hash = Sha256::new();
    for path in paths {
        hash.update(path.as_os_str().as_encoded_bytes());
        hash.update([0u8]);
    }
    hash.finalize()
        .iter()
        .take(8)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn sanitize_wal_label(label: &str) -> String {
    let mut safe: String = label
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if safe.is_empty() {
        safe.push_str("archive");
    }
    safe
}

fn user_local_wal_dir() -> PathBuf {
    if let Ok(data_home) = std::env::var("XDG_DATA_HOME")
        && !data_home.is_empty()
    {
        return PathBuf::from(data_home).join("rpg-archive-launcher");
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home)
            .join(".local")
            .join("share")
            .join("rpg-archive-launcher");
    }
    PathBuf::from(".rpg-archive-launcher")
}

fn parent_allows_wal_dir(parent: &Path) -> bool {
    if parent.as_os_str().is_empty() {
        return true;
    }
    if !parent.exists() {
        return parent.parent().is_none_or(parent_allows_wal_dir);
    }
    if std::fs::symlink_metadata(parent)
        .map(|meta| meta.file_type().is_symlink())
        .unwrap_or(true)
    {
        return false;
    }
    if !parent.is_dir() {
        return false;
    }
    directory_is_writable(parent)
}

/// Probe create/delete in the directory — opening a directory with `O_WRONLY` returns `EISDIR`.
fn directory_is_writable(dir: &Path) -> bool {
    let probe = dir.join(format!(
        ".rpg-archive-launcher-write-probe-{}",
        std::process::id()
    ));
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
        .and_then(|_| std::fs::remove_file(probe))
        .is_ok()
}

fn beside_archive_wal_usable(archive: &Path) -> bool {
    let archive_parent = archive.parent().unwrap_or_else(|| Path::new("."));
    if !parent_allows_wal_dir(archive_parent) {
        return false;
    }
    let launcher_dir = archive_parent.join(".rpg-archive-launcher");
    if !launcher_dir.exists() {
        return true;
    }
    if std::fs::symlink_metadata(&launcher_dir)
        .map(|meta| meta.file_type().is_symlink())
        .unwrap_or(true)
    {
        return false;
    }
    if !launcher_dir.is_dir() {
        return false;
    }
    directory_is_writable(&launcher_dir)
}

/// Default WAL path: archive-adjacent when writable, otherwise a per-user local directory.
pub fn default_wal_path(archive: &Path) -> PathBuf {
    let label = crate::volumes::volume_set_label(archive);
    let filename = format!(
        "{}-{}.wal",
        sanitize_wal_label(&label),
        archive_identity_token(archive)
    );
    let beside_parent = archive
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(".rpg-archive-launcher");
    if beside_archive_wal_usable(archive) {
        beside_parent.join(filename)
    } else {
        user_local_wal_dir().join(filename)
    }
}

pub fn ensure_wal_parent(dir: &Path) -> Result<()> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }
    if dir.is_dir() {
        let meta = std::fs::symlink_metadata(dir).map_err(|e| e.to_string())?;
        if meta.file_type().is_symlink() {
            return Err(format!("refusing symlink WAL directory: {}", dir.display()));
        }
    } else if dir.exists() {
        return Err(format!("WAL parent is not a directory: {}", dir.display()));
    } else {
        if let Some(parent) = dir.parent()
            && !parent.as_os_str().is_empty()
        {
            ensure_wal_parent(parent)?;
        }
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        let meta = std::fs::symlink_metadata(dir).map_err(|e| e.to_string())?;
        if meta.file_type().is_symlink() {
            return Err(format!("refusing symlink WAL directory: {}", dir.display()));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
                .map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

pub fn prepare(
    archive_path: &Path,
    wal: &Path,
    password: &str,
    limits: Limits,
) -> Result<PlaySummary> {
    if let Some(parent) = wal.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_wal_parent(parent)?;
    }
    let archive = Archive::open(archive_path, password, limits).map_err(|e| e.to_string())?;
    let names = archive.names();
    let candidates = runtime::detect(&names);
    if candidates.len() > 1 {
        let roots: BTreeSet<String> = candidates
            .iter()
            .map(|c| c.root.trim_end_matches('/').to_owned())
            .collect();
        if roots.len() > 1 {
            return Err(
                "multiple distinct RPG Maker game roots detected; inspect the archive and pass --wal for a single game"
                    .into(),
            );
        }
    }
    let store = Store::open(wal).map_err(|e| e.to_string())?;
    let mut overlay = Overlay::new(archive, store).map_err(|e| e.to_string())?;
    let (engine, game_root, package_root) = candidates.first().map_or((None, None, None), |c| {
        let package_root = c.root.trim_end_matches('/').to_string();
        let root = effective_root(&c.root, &names);
        (Some(c.engine.to_string()), Some(root), Some(package_root))
    });
    let repairs = apply_repairs(
        &mut overlay,
        game_root.as_deref(),
        package_root.as_deref(),
        &names,
    )?;
    let archive_display = crate::volumes::resolve_archive(archive_path)
        .map(|v| {
            v.iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(" + ")
        })
        .unwrap_or_else(|_| archive_path.display().to_string());
    Ok(PlaySummary {
        archive_display,
        wal_path: wal.to_path_buf(),
        engine,
        game_root,
        repairs,
        mount_ready: false,
    })
}

fn effective_root(candidate_root: &str, names: &[String]) -> String {
    let root = candidate_root.trim_end_matches('/');
    let has_engine_under = |prefix: &str| {
        let prefix = prefix.trim_end_matches('/');
        let (mv, mz) = if prefix.is_empty() {
            ("js/rpg_core.js".to_owned(), "js/rmmz_core.js".to_owned())
        } else {
            (
                format!("{prefix}/js/rpg_core.js"),
                format!("{prefix}/js/rmmz_core.js"),
            )
        };
        names.iter().any(|n| n == &mv || n == &mz)
    };
    if has_engine_under(root) {
        return root.to_owned();
    }
    let www = if root.is_empty() {
        "www".to_owned()
    } else {
        format!("{root}/www")
    };
    if has_engine_under(&www) {
        return www;
    }
    root.to_owned()
}

pub fn apply_repairs(
    overlay: &mut Overlay,
    game_root: Option<&str>,
    package_root: Option<&str>,
    names: &[String],
) -> Result<RepairReport> {
    let Some(game_root) = game_root else {
        return Ok(RepairReport::default());
    };
    let mut report = RepairReport::default();
    if let Some(pkg_root) = package_root {
        let path = archive_relative_name(pkg_root, "package.json");
        if names.iter().any(|n| n == &path)
            && let Some(original) = read_repair_source(overlay, &path)
            && let Ok(text) = std::str::from_utf8(&original)
            && let Some(patched) = fix_package_name(text)
        {
            report.package_name_set_www = true;
            let bytes = patched.into_bytes();
            if bytes != original {
                overlay.replace_file(&path, &bytes)?;
            }
        }
    }
    let rel_targets = [
        ("js/plugins.js", RepairKind::Plugins),
        ("js/plugins/MPP_MessageEX.js", RepairKind::Mpp),
        ("js/libs/pixi.js", RepairKind::Pixi),
    ];
    for (rel, kind) in rel_targets {
        let path = archive_relative_name(game_root, rel);
        if !names.iter().any(|n| n == &path) {
            continue;
        }
        // Bytes produced by the current repair stay in Upper until the user
        // edits them. Later launches do not decode the archive member again.
        if kind == RepairKind::Pixi && overlay.upper_is_current_repair(&path)? {
            continue;
        }
        let Some(original) = read_repair_source(overlay, &path) else {
            continue;
        };
        let Ok(text) = std::str::from_utf8(&original) else {
            continue;
        };
        // Legacy migration is once per archive binding. After it has been
        // committed, an edit only loses a final annotation, even when the new
        // bytes match the old repair output. That decision does not read the
        // archive member.
        if kind == RepairKind::Pixi && overlay.legacy_migration_done()? {
            let (patched, count) = remove_pixi_sourcemap(text);
            report.pixi_sourcemap_strips += count;
            if patched.as_bytes() != original.as_slice() {
                overlay.replace_current_repair(&path, patched.as_bytes())?;
            } else {
                overlay.note_current_repair(&path)?;
            }
            continue;
        }
        let pixi_choice = if kind == RepairKind::Pixi {
            Some(pixi_archive_choice(overlay, &path, &original)?)
        } else {
            None
        };
        match &pixi_choice {
            Some(PixiArchiveChoice::Preserve | PixiArchiveChoice::FinishedPending) => {
                overlay.note_current_repair(&path)?;
                continue;
            }
            Some(PixiArchiveChoice::Restore(corrected, count)) => {
                report.pixi_sourcemap_strips += *count;
                if corrected.as_bytes() != original.as_slice() {
                    overlay.replace_current_repair(&path, corrected.as_bytes())?;
                }
                continue;
            }
            Some(PixiArchiveChoice::HoldStripped) => continue,
            Some(PixiArchiveChoice::RepairVisible { .. }) | None => {}
        }
        let compared = matches!(
            pixi_choice,
            Some(PixiArchiveChoice::RepairVisible { compared: true, .. })
        );
        let provisional = matches!(
            pixi_choice,
            Some(PixiArchiveChoice::RepairVisible {
                provisional: true,
                ..
            })
        );
        let (patched, count) = match kind {
            RepairKind::Plugins => fix_plugins_js(text),
            RepairKind::Mpp => fix_mpp_color_index(text),
            RepairKind::Pixi => remove_pixi_sourcemap(text),
        };
        match kind {
            RepairKind::Plugins => report.plugins_greenworks_disabled += count,
            RepairKind::Mpp => report.mpp_color_index_moves += count,
            RepairKind::Pixi => report.pixi_sourcemap_strips += count,
        }
        if patched.as_bytes() != original.as_slice() {
            if kind == RepairKind::Pixi && provisional {
                let prior: [u8; 32] = Sha256::digest(original.as_slice()).into();
                overlay.record_pending_strip(&path, prior, patched.as_bytes())?;
            } else if kind == RepairKind::Pixi {
                overlay.replace_current_repair(&path, patched.as_bytes())?;
            } else {
                overlay.replace_file(&path, patched.as_bytes())?;
            }
        } else if compared {
            overlay.note_current_repair(&path)?;
        }
    }
    let data_prefix = archive_relative_name(game_root, "data/");
    for name in names {
        if !name.starts_with(&data_prefix) || !name.ends_with(".json") || is_apple_double(name) {
            continue;
        }
        let Some(original) = read_repair_source(overlay, name) else {
            continue;
        };
        let Ok(text) = std::str::from_utf8(&original) else {
            continue;
        };
        let (patched, count) = strip_achievement_calls_json(text);
        report.data_achievement_strips += count;
        if patched.as_bytes() != original.as_slice() {
            overlay.replace_file(name, patched.as_bytes())?;
        }
    }
    Ok(report)
}

fn read_repair_source(overlay: &mut Overlay, path: &str) -> Option<Vec<u8>> {
    match overlay.try_read_file(path) {
        Ok(Some(bytes)) => Some(bytes),
        Ok(None) | Err(_) => None,
    }
}

enum PixiArchiveChoice {
    /// Visible bytes already equal the corrected archive output.
    Preserve,
    /// Replace the legacy repair output with the corrected archive text.
    Restore(String, usize),
    /// Repair the visible script.
    /// `compared` is set after the archive member was read.
    /// `provisional` is a failed read: remember the pre-strip bytes and do not
    /// record the result as the current repair.
    RepairVisible { compared: bool, provisional: bool },
    /// The visible bytes were already stripped once and the archive still
    /// cannot be read. Leave them, and the WAL, unchanged.
    HoldStripped,
    /// A pending comparison finished without restoring archive text.
    /// The visible bytes were already stripped once; mark them and stop.
    FinishedPending,
}

/// Compare a live Upper Pixi entry with the bound archive member.
/// A member that cannot be read leaves the visible script to the normal repair.
fn pixi_archive_choice(
    overlay: &mut Overlay,
    path: &str,
    visible: &[u8],
) -> Result<PixiArchiveChoice> {
    let Some(upper) = overlay.live_upper_file(path)? else {
        return Ok(PixiArchiveChoice::RepairVisible {
            compared: false,
            provisional: false,
        });
    };
    if upper.as_slice() != visible {
        return Ok(PixiArchiveChoice::RepairVisible {
            compared: false,
            provisional: false,
        });
    }
    let pending = overlay.pending_comparison(path)?;
    let member = match overlay.archive_member(path) {
        Ok(Some(bytes)) => bytes,
        Ok(None) | Err(_) if pending.is_some() => return Ok(PixiArchiveChoice::HoldStripped),
        Ok(None) => {
            return Ok(PixiArchiveChoice::RepairVisible {
                compared: false,
                provisional: false,
            });
        }
        Err(_) => {
            return Ok(PixiArchiveChoice::RepairVisible {
                compared: false,
                provisional: true,
            });
        }
    };
    let Ok(archive_text) = std::str::from_utf8(&member) else {
        if pending.is_some() {
            return Ok(PixiArchiveChoice::FinishedPending);
        }
        return Ok(PixiArchiveChoice::RepairVisible {
            compared: true,
            provisional: false,
        });
    };
    if let Some(prior) = pending {
        return Ok(choice_from_prior(prior, archive_text, &upper));
    }
    let (corrected, _) = remove_pixi_sourcemap(archive_text);
    if upper.as_slice() == corrected.as_bytes() {
        return Ok(PixiArchiveChoice::Preserve);
    }
    if let Some((restored, count)) = corrected_previous_pixi_damage(&upper, &member) {
        return Ok(PixiArchiveChoice::Restore(restored, count));
    }
    Ok(PixiArchiveChoice::RepairVisible {
        compared: true,
        provisional: false,
    })
}

/// Retry a provisional strip against the archive using the pre-strip digest.
fn choice_from_prior(prior: [u8; 32], archive_text: &str, visible: &[u8]) -> PixiArchiveChoice {
    let legacy = previous_pixi_sourcemap_repair(archive_text);
    let (corrected, count) = remove_pixi_sourcemap(archive_text);
    let legacy_hash: [u8; 32] = Sha256::digest(legacy.as_bytes()).into();
    let corrected_hash: [u8; 32] = Sha256::digest(corrected.as_bytes()).into();
    if prior == legacy_hash && corrected.as_bytes() != legacy.as_bytes() {
        return PixiArchiveChoice::Restore(corrected, count);
    }
    if prior == corrected_hash {
        if visible == corrected.as_bytes() {
            return PixiArchiveChoice::Preserve;
        }
        return PixiArchiveChoice::Restore(corrected, 0);
    }
    PixiArchiveChoice::FinishedPending
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RepairKind {
    Plugins,
    Mpp,
    Pixi,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive::Limits;
    use sevenz_rust2::{ArchiveEntry, ArchiveWriter, encoder_options::Lzma2Options};
    use std::path::Path;

    fn fixture_archive(dir: &Path) -> PathBuf {
        let path = dir.join("game.7z");
        let mut writer = ArchiveWriter::create(&path).unwrap();
        let files: &[(&str, &[u8])] = &[
            (
                "Game/package.json",
                br#"{"name":"","main":"www/index.html"}"#,
            ),
            ("Game/www/js/rpg_core.js", b"// mv core"),
            (
                "Game/www/js/plugins.js",
                br#"{ "name":"OrangeGreenworks", "status":true }"#,
            ),
            (
                "Game/www/js/plugins/MPP_MessageEX.js",
                b"Window_Base.prototype.initialize.call(this);\nthis._colorIndex = 0;\n",
            ),
            (
                "Game/www/js/libs/pixi.js",
                b"const example = \"//# sourceMappingURL=pixi.js.map\";\n//# sourceMappingURL=pixi.js.map\n",
            ),
            (
                "Game/www/data/Map001.json",
                br#"{"list":[{"parameters":["OrangeGreenworks.activateAchievement('a');"]}]}"#,
            ),
            (
                "Game/www/data/._Map002.json",
                br#"{"parameters":["OrangeGreenworks.activateAchievement('b');"]}"#,
            ),
        ];
        for (name, body) in files {
            writer
                .push_archive_entry(ArchiveEntry::new_file(name), Some(*body))
                .unwrap();
        }
        writer.finish().unwrap();
        path
    }

    #[test]
    fn play_applies_repairs_into_upper() {
        let temp = tempfile::tempdir().unwrap();
        let archive = fixture_archive(temp.path());
        let wal = temp.path().join("play.wal");
        let opened = Archive::open_fixture(&archive, "", Limits::default()).unwrap();
        let names = opened.names();
        let candidates = runtime::detect(&names);
        let candidate = candidates.first().unwrap();
        let game_root = effective_root(&candidate.root, &names);
        let package_root = candidate.root.trim_end_matches('/').to_string();
        let mut overlay = Overlay::new(opened, Store::open(&wal).unwrap()).unwrap();
        let report =
            apply_repairs(&mut overlay, Some(&game_root), Some(&package_root), &names).unwrap();
        assert!(report.plugins_greenworks_disabled >= 1);
        assert!(report.mpp_color_index_moves >= 1);
        assert_eq!(report.pixi_sourcemap_strips, 1);
        assert_eq!(
            overlay.read_file("Game/www/js/libs/pixi.js").unwrap(),
            b"const example = \"//# sourceMappingURL=pixi.js.map\";\n"
        );
        assert!(report.data_achievement_strips >= 1);
        assert!(report.package_name_set_www);
        let plugins = overlay.read_file("Game/www/js/plugins.js").unwrap();
        assert!(std::str::from_utf8(&plugins).unwrap().contains("false"));
        let map = overlay.read_file("Game/www/data/Map001.json").unwrap();
        assert!(
            !std::str::from_utf8(&map)
                .unwrap()
                .contains("activateAchievement")
        );
        let apple = overlay.read_file("Game/www/data/._Map002.json").unwrap();
        assert!(
            std::str::from_utf8(&apple)
                .unwrap()
                .contains("activateAchievement('b')")
        );
    }

    fn replay(archive: &Path, wal: &Path) -> (Overlay, RepairReport) {
        replay_limits(archive, wal, Limits::default())
    }

    fn replay_limits(archive: &Path, wal: &Path, limits: Limits) -> (Overlay, RepairReport) {
        let opened = Archive::open_fixture(archive, "", limits).unwrap();
        let names = opened.names();
        let candidates = runtime::detect(&names);
        let candidate = candidates.first().unwrap();
        let game_root = effective_root(&candidate.root, &names);
        let package_root = candidate.root.trim_end_matches('/').to_string();
        let mut overlay = Overlay::new(opened, Store::open(wal).unwrap()).unwrap();
        let report =
            apply_repairs(&mut overlay, Some(&game_root), Some(&package_root), &names).unwrap();
        (overlay, report)
    }

    #[test]
    fn reopens_previous_pixi_damage_without_replacing_other_upper_bytes() {
        let pixi = "Game/www/js/libs/pixi.js";
        let save = "save/slot1.rpgsave";
        let damaged = b"const example = \"\";\n";
        let corrected = b"const example = \"//# sourceMappingURL=pixi.js.map\";\n";

        let temp = tempfile::tempdir().unwrap();
        let archive = fixture_archive(temp.path());
        let archive_before = std::fs::read(&archive).unwrap();
        let wal = temp.path().join("play.wal");
        let mut opened = Archive::open_fixture(&archive, "", Limits::default()).unwrap();
        let revision = opened.revision_sha256().unwrap();
        drop(opened);
        let mut store = Store::open(&wal).unwrap();
        store.bind_archive(revision).unwrap();
        store.put(pixi, damaged).unwrap();
        store.put(save, b"player progress").unwrap();
        drop(store);

        let (mut overlay, report) = replay(&archive, &wal);
        assert_eq!(overlay.read_file(pixi).unwrap(), corrected);
        assert_eq!(report.pixi_sourcemap_strips, 1);
        assert_eq!(overlay.read_file(save).unwrap(), b"player progress");
        assert_eq!(std::fs::read(&archive).unwrap(), archive_before);
        drop(overlay);
        let wal_after = std::fs::read(&wal).unwrap();
        let (mut overlay, report) = replay(&archive, &wal);
        assert_eq!(report.pixi_sourcemap_strips, 0);
        assert_eq!(overlay.read_file(pixi).unwrap(), corrected);
        assert_eq!(overlay.read_file(save).unwrap(), b"player progress");
        assert_eq!(std::fs::read(&wal).unwrap(), wal_after);

        let edited = tempfile::tempdir().unwrap();
        let archive = fixture_archive(edited.path());
        let wal = edited.path().join("play.wal");
        let mut opened = Archive::open_fixture(&archive, "", Limits::default()).unwrap();
        let revision = opened.revision_sha256().unwrap();
        drop(opened);
        let mut store = Store::open(&wal).unwrap();
        store.bind_archive(revision).unwrap();
        store.put(pixi, b"const example = \"edited\";\n").unwrap();
        store.put(save, b"keep save").unwrap();
        drop(store);
        let (mut overlay, report) = replay(&archive, &wal);
        assert_eq!(
            overlay.read_file(pixi).unwrap(),
            b"const example = \"edited\";\n"
        );
        assert_eq!(report.pixi_sourcemap_strips, 0);
        assert_eq!(overlay.read_file(save).unwrap(), b"keep save");

        let kept_edit = tempfile::tempdir().unwrap();
        let archive = fixture_archive(kept_edit.path());
        let wal = kept_edit.path().join("play.wal");
        let mut opened = Archive::open_fixture(&archive, "", Limits::default()).unwrap();
        let revision = opened.revision_sha256().unwrap();
        drop(opened);
        let mut store = Store::open(&wal).unwrap();
        store.bind_archive(revision).unwrap();
        store
            .put(
                pixi,
                b"const example = \"edited\";\n//# sourceMappingURL=pixi.js.map\n",
            )
            .unwrap();
        drop(store);
        let (mut overlay, _) = replay(&archive, &wal);
        assert_eq!(
            overlay.read_file(pixi).unwrap(),
            b"const example = \"edited\";\n"
        );

        let removed = tempfile::tempdir().unwrap();
        let archive = fixture_archive(removed.path());
        let wal = removed.path().join("play.wal");
        let mut opened = Archive::open_fixture(&archive, "", Limits::default()).unwrap();
        let revision = opened.revision_sha256().unwrap();
        drop(opened);
        let mut store = Store::open(&wal).unwrap();
        store.bind_archive(revision).unwrap();
        store.delete(pixi).unwrap();
        drop(store);
        let (mut overlay, _) = replay(&archive, &wal);
        assert!(overlay.try_read_file(pixi).unwrap().is_none());
    }

    fn seed_wal(archive: &Path, wal: &Path, writes: &[(&str, &[u8])]) {
        let mut opened = Archive::open_fixture(archive, "", Limits::default()).unwrap();
        let revision = opened.revision_sha256().unwrap();
        drop(opened);
        let mut store = Store::open(wal).unwrap();
        store.bind_archive(revision).unwrap();
        for (path, bytes) in writes {
            store.put(path, bytes).unwrap();
        }
    }

    #[test]
    fn cleared_pixi_string_survives_two_reopens() {
        let pixi = "Game/www/js/libs/pixi.js";
        let edited = b"const example = \"\";\n//# sourceMappingURL=pixi.js.map\n";
        let kept = b"const example = \"\";\n";
        let temp = tempfile::tempdir().unwrap();
        let archive = fixture_archive(temp.path());
        let wal = temp.path().join("play.wal");
        seed_wal(&archive, &wal, &[(pixi, edited)]);

        let (mut overlay, _) = replay(&archive, &wal);
        assert_eq!(overlay.read_file(pixi).unwrap(), kept);
        drop(overlay);
        let wal_after = std::fs::read(&wal).unwrap();
        let (mut overlay, report) = replay(&archive, &wal);
        assert_eq!(overlay.read_file(pixi).unwrap(), kept);
        assert_eq!(report.pixi_sourcemap_strips, 0);
        assert_eq!(std::fs::read(&wal).unwrap(), wal_after);
    }

    #[test]
    fn consecutive_pixi_trailers_stay_stable_without_rereading_archive() {
        let pixi = "Game/www/js/libs/pixi.js";
        let legacy = b"const example = \"keep\";\n";
        let corrected = b"const example = \"keep\";\n//# sourceMappingURL=pixi.js.map\n";
        let temp = tempfile::tempdir().unwrap();
        let archive = temp.path().join("game.7z");
        let mut writer = ArchiveWriter::create(&archive).unwrap();
        let big = vec![b'x'; 1 << 20];
        writer
            .push_archive_entries(
                vec![
                    ArchiveEntry::new_file("big.bin"),
                    ArchiveEntry::new_file("Game/package.json"),
                    ArchiveEntry::new_file("Game/www/js/rpg_core.js"),
                    ArchiveEntry::new_file("Game/www/js/libs/pixi.js"),
                ],
                vec![
                    big.as_slice().into(),
                    br#"{"name":"","main":"www/index.html"}"#.as_slice().into(),
                    b"// mv core".as_slice().into(),
                    b"const example = \"keep\";\n//# sourceMappingURL=pixi.js.map\n//# sourceMappingURL=pixi.js.map\n"
                        .as_slice()
                        .into(),
                ],
            )
            .unwrap();
        writer.finish().unwrap();
        let wal = temp.path().join("play.wal");
        seed_wal(&archive, &wal, &[(pixi, legacy)]);

        let (mut overlay, _) = replay(&archive, &wal);
        assert_eq!(overlay.read_file(pixi).unwrap(), corrected);
        assert!(overlay.solid_discarded_bytes() >= 1 << 20);
        drop(overlay);
        let wal_after = std::fs::read(&wal).unwrap();
        for _ in 0..3 {
            let (mut overlay, report) = replay(&archive, &wal);
            assert_eq!(report.pixi_sourcemap_strips, 0);
            assert_eq!(overlay.read_file(pixi).unwrap(), corrected);
            assert_eq!(overlay.solid_discarded_bytes(), 0);
            assert_eq!(std::fs::read(&wal).unwrap(), wal_after);
            drop(overlay);
        }
    }

    #[test]
    fn corrected_upper_pixi_is_preserved_without_rewriting_script() {
        let pixi = "Game/www/js/libs/pixi.js";
        let corrected = b"const example = \"keep\";\n//# sourceMappingURL=pixi.js.map\n";
        let temp = tempfile::tempdir().unwrap();
        let archive = temp.path().join("game.7z");
        let mut writer = ArchiveWriter::create(&archive).unwrap();
        writer
            .push_archive_entries(
                vec![
                    ArchiveEntry::new_file("Game/package.json"),
                    ArchiveEntry::new_file("Game/www/js/rpg_core.js"),
                    ArchiveEntry::new_file("Game/www/js/libs/pixi.js"),
                ],
                vec![
                    br#"{"name":"game","main":"www/index.html"}"#
                        .as_slice()
                        .into(),
                    b"// mv core".as_slice().into(),
                    b"const example = \"keep\";\n//# sourceMappingURL=pixi.js.map\n//# sourceMappingURL=pixi.js.map\n"
                        .as_slice()
                        .into(),
                ],
            )
            .unwrap();
        writer.finish().unwrap();
        let wal = temp.path().join("play.wal");
        seed_wal(&archive, &wal, &[(pixi, corrected)]);
        let before = std::fs::read(&wal).unwrap();

        let (mut overlay, report) = replay(&archive, &wal);
        assert_eq!(report.pixi_sourcemap_strips, 0);
        assert_eq!(overlay.read_file(pixi).unwrap(), corrected);
        drop(overlay);
        let noted = std::fs::read(&wal).unwrap();
        let note_payload = 1 + 4 + pixi.len();
        assert_eq!(noted.len() - before.len(), 12 + note_payload);
        for _ in 0..3 {
            let (mut overlay, report) = replay(&archive, &wal);
            assert_eq!(report.pixi_sourcemap_strips, 0);
            assert_eq!(overlay.read_file(pixi).unwrap(), corrected);
            assert_eq!(std::fs::read(&wal).unwrap(), noted);
            drop(overlay);
        }
    }

    #[test]
    fn oversized_archive_pixi_does_not_abort_visible_repair() {
        let pixi = "Game/www/js/libs/pixi.js";
        let visible = b"a();\n//# sourceMappingURL=pixi.js.map\n//# sourceMappingURL=pixi.js.map\n";
        let once = b"a();\n//# sourceMappingURL=pixi.js.map\n";
        let temp = tempfile::tempdir().unwrap();
        let archive = temp.path().join("game.7z");
        let mut writer = ArchiveWriter::create(&archive).unwrap();
        let mut lzma = Lzma2Options::default();
        lzma.set_dictionary_size(1 << 16);
        writer.set_content_methods(vec![lzma.into()]);
        let member = vec![0u8; 16 * 1024 * 1024];
        writer
            .push_archive_entry(
                ArchiveEntry::new_file("Game/package.json"),
                Some(&br#"{"name":"game","main":"www/index.html"}"#[..]),
            )
            .unwrap();
        writer
            .push_archive_entry(
                ArchiveEntry::new_file("Game/www/js/rpg_core.js"),
                Some(&b"// mv core"[..]),
            )
            .unwrap();
        writer
            .push_archive_entry(ArchiveEntry::new_file(pixi), Some(member.as_slice()))
            .unwrap();
        writer.finish().unwrap();
        let wal = temp.path().join("play.wal");
        seed_wal(&archive, &wal, &[(pixi, visible)]);
        let (mut overlay, report) = replay(&archive, &wal);
        assert_eq!(report.pixi_sourcemap_strips, 1);
        assert_eq!(overlay.read_file(pixi).unwrap(), once);
        assert!(!overlay.upper_is_current_repair(pixi).unwrap());
        assert!(!overlay.legacy_migration_done().unwrap());
        drop(overlay);
        let wal_after = std::fs::read(&wal).unwrap();
        let (mut overlay, report) = replay(&archive, &wal);
        assert_eq!(report.pixi_sourcemap_strips, 0);
        assert_eq!(overlay.read_file(pixi).unwrap(), once);
        assert!(!overlay.upper_is_current_repair(pixi).unwrap());
        assert!(!overlay.legacy_migration_done().unwrap());
        assert_eq!(std::fs::read(&wal).unwrap(), wal_after);
    }

    #[test]
    fn failed_archive_read_does_not_restore_a_cleared_pixi_string() {
        let pixi = "Game/www/js/libs/pixi.js";
        let edited = b"const example = \"\";\n//# sourceMappingURL=pixi.js.map\n";
        let stripped = b"const example = \"\";\n";
        let temp = tempfile::tempdir().unwrap();
        let archive = fixture_archive(temp.path());
        let wal = temp.path().join("play.wal");
        seed_wal(&archive, &wal, &[(pixi, edited)]);

        let tight = Limits {
            max_file_bytes: 1,
            ..Limits::default()
        };
        let (mut overlay, report) = replay_limits(&archive, &wal, tight);
        assert_eq!(report.pixi_sourcemap_strips, 1);
        assert_eq!(overlay.read_file(pixi).unwrap(), stripped);
        assert!(!overlay.upper_is_current_repair(pixi).unwrap());
        assert!(!overlay.legacy_migration_done().unwrap());
        drop(overlay);

        let (mut overlay, report) = replay(&archive, &wal);
        assert_eq!(overlay.read_file(pixi).unwrap(), stripped);
        assert_eq!(report.pixi_sourcemap_strips, 0);
        drop(overlay);
        let wal_after = std::fs::read(&wal).unwrap();
        let (mut overlay, report) = replay(&archive, &wal);
        assert_eq!(overlay.read_file(pixi).unwrap(), stripped);
        assert_eq!(report.pixi_sourcemap_strips, 0);
        assert_eq!(std::fs::read(&wal).unwrap(), wal_after);
    }

    #[test]
    fn user_edit_after_provisional_strip_is_not_restored() {
        let pixi = "Game/www/js/libs/pixi.js";
        let kept = b"const example = \"//# sourceMappingURL=pixi.js.map\";\n//# sourceMappingURL=pixi.js.map\n";
        let stripped = b"const example = \"//# sourceMappingURL=pixi.js.map\";\n";
        let edited = b"const example = \"\";\n";
        let temp = tempfile::tempdir().unwrap();
        let archive = fixture_archive(temp.path());
        let wal = temp.path().join("play.wal");
        seed_wal(&archive, &wal, &[(pixi, kept)]);

        let tight = Limits {
            max_file_bytes: 1,
            ..Limits::default()
        };
        let (mut overlay, report) = replay_limits(&archive, &wal, tight);
        assert_eq!(report.pixi_sourcemap_strips, 1);
        assert_eq!(overlay.read_file(pixi).unwrap(), stripped);
        assert!(overlay.pending_comparison(pixi).unwrap().is_some());
        assert!(!overlay.legacy_migration_done().unwrap());
        overlay.replace_file(pixi, edited).unwrap();
        assert_eq!(overlay.read_file(pixi).unwrap(), edited);
        assert!(overlay.pending_comparison(pixi).unwrap().is_none());
        assert!(overlay.legacy_migration_done().unwrap());
        assert!(!overlay.upper_is_current_repair(pixi).unwrap());
        drop(overlay);

        let (mut overlay, report) = replay(&archive, &wal);
        assert_eq!(overlay.read_file(pixi).unwrap(), edited);
        assert_eq!(report.pixi_sourcemap_strips, 0);
        assert!(overlay.legacy_migration_done().unwrap());
        drop(overlay);
        let wal_after = std::fs::read(&wal).unwrap();
        let (mut overlay, report) = replay(&archive, &wal);
        assert_eq!(overlay.read_file(pixi).unwrap(), edited);
        assert_eq!(report.pixi_sourcemap_strips, 0);
        assert_eq!(std::fs::read(&wal).unwrap(), wal_after);
    }

    #[test]
    fn rename_over_pending_pixi_is_not_restored() {
        let pixi = "Game/www/js/libs/pixi.js";
        let temp_path = "Game/www/js/libs/temp.js";
        let kept = b"const example = \"//# sourceMappingURL=pixi.js.map\";\n//# sourceMappingURL=pixi.js.map\n";
        let edited = b"const example = \"\";\n";
        let temp = tempfile::tempdir().unwrap();
        let archive = fixture_archive(temp.path());
        let wal = temp.path().join("play.wal");
        seed_wal(&archive, &wal, &[(pixi, kept), (temp_path, edited)]);

        let tight = Limits {
            max_file_bytes: 1,
            ..Limits::default()
        };
        let (mut overlay, _) = replay_limits(&archive, &wal, tight);
        assert!(overlay.pending_comparison(pixi).unwrap().is_some());
        assert!(!overlay.legacy_migration_done().unwrap());
        overlay.rename(temp_path, pixi).unwrap();
        assert_eq!(overlay.read_file(pixi).unwrap(), edited);
        assert!(overlay.pending_comparison(pixi).unwrap().is_none());
        assert!(overlay.legacy_migration_done().unwrap());
        assert!(!overlay.upper_is_current_repair(pixi).unwrap());
        drop(overlay);

        let store = Store::open(&wal).unwrap();
        assert_eq!(store.get(pixi).unwrap().unwrap(), edited);
        assert!(store.pending_comparison(pixi).unwrap().is_none());
        assert!(store.legacy_migration_done().unwrap());
        assert!(!store.is_current_repair(pixi).unwrap());
        drop(store);

        let (mut overlay, report) = replay(&archive, &wal);
        assert_eq!(overlay.read_file(pixi).unwrap(), edited);
        assert_eq!(report.pixi_sourcemap_strips, 0);
        assert!(overlay.legacy_migration_done().unwrap());
    }

    #[test]
    fn recreate_after_deleting_pending_pixi_is_not_restored() {
        let pixi = "Game/www/js/libs/pixi.js";
        let kept = b"const example = \"//# sourceMappingURL=pixi.js.map\";\n//# sourceMappingURL=pixi.js.map\n";
        let edited = b"const example = \"\";\n";
        let temp = tempfile::tempdir().unwrap();
        let archive = fixture_archive(temp.path());
        let wal = temp.path().join("play.wal");
        seed_wal(&archive, &wal, &[(pixi, kept)]);

        let tight = Limits {
            max_file_bytes: 1,
            ..Limits::default()
        };
        let (mut overlay, _) = replay_limits(&archive, &wal, tight);
        assert!(overlay.pending_comparison(pixi).unwrap().is_some());
        overlay.unlink(pixi).unwrap();
        assert!(overlay.try_read_file(pixi).unwrap().is_none());
        assert!(overlay.pending_comparison(pixi).unwrap().is_none());
        assert!(overlay.legacy_migration_done().unwrap());
        overlay.write_at(pixi, 0, edited).unwrap();
        assert_eq!(overlay.read_file(pixi).unwrap(), edited);
        assert!(!overlay.upper_is_current_repair(pixi).unwrap());
        drop(overlay);

        let store = Store::open(&wal).unwrap();
        assert_eq!(store.get(pixi).unwrap().unwrap(), edited);
        assert!(store.pending_comparison(pixi).unwrap().is_none());
        assert!(store.legacy_migration_done().unwrap());
        drop(store);

        let (mut overlay, report) = replay(&archive, &wal);
        assert_eq!(overlay.read_file(pixi).unwrap(), edited);
        assert_eq!(report.pixi_sourcemap_strips, 0);
        assert!(overlay.legacy_migration_done().unwrap());
    }

    #[test]
    fn opcode1_upgrade_after_pending_strip_is_not_restored() {
        let pixi = "Game/www/js/libs/pixi.js";
        let kept = b"const example = \"//# sourceMappingURL=pixi.js.map\";\n//# sourceMappingURL=pixi.js.map\n";
        let edited = b"const example = \"\";\n";
        let temp = tempfile::tempdir().unwrap();
        let archive = fixture_archive(temp.path());
        let wal = temp.path().join("play.wal");
        seed_wal(&archive, &wal, &[(pixi, kept)]);

        let tight = Limits {
            max_file_bytes: 1,
            ..Limits::default()
        };
        let (overlay, _) = replay_limits(&archive, &wal, tight);
        assert!(overlay.pending_comparison(pixi).unwrap().is_some());
        assert!(!overlay.legacy_migration_done().unwrap());
        drop(overlay);

        let mut payload = vec![1];
        payload.extend_from_slice(&(pixi.len() as u32).to_le_bytes());
        payload.extend_from_slice(pixi.as_bytes());
        payload.extend_from_slice(edited);
        crate::save::append_frame_for_test(&wal, &payload).unwrap();

        let store = Store::open(&wal).unwrap();
        assert_eq!(store.get(pixi).unwrap().unwrap(), edited);
        assert!(store.pending_comparison(pixi).unwrap().is_none());
        assert!(store.legacy_migration_done().unwrap());
        assert!(!store.is_current_repair(pixi).unwrap());
        drop(store);

        let (mut overlay, report) = replay(&archive, &wal);
        assert_eq!(overlay.read_file(pixi).unwrap(), edited);
        assert_eq!(report.pixi_sourcemap_strips, 0);
        assert!(overlay.legacy_migration_done().unwrap());
    }

    #[test]
    fn pending_retry_keeps_the_remaining_trailer() {
        let pixi = "Game/www/js/libs/pixi.js";
        let twice = b"a();\n//# sourceMappingURL=pixi.js.map\n//# sourceMappingURL=pixi.js.map\n";
        let once = b"a();\n//# sourceMappingURL=pixi.js.map\n";
        let temp = tempfile::tempdir().unwrap();
        let archive = minimal_pixi_archive(temp.path(), b"keep();\n");
        let wal = temp.path().join("play.wal");
        seed_wal(&archive, &wal, &[(pixi, twice)]);

        let tight = Limits {
            max_file_bytes: 1,
            ..Limits::default()
        };
        let (mut overlay, report) = replay_limits(&archive, &wal, tight);
        assert_eq!(report.pixi_sourcemap_strips, 1);
        assert_eq!(overlay.read_file(pixi).unwrap(), once);
        assert!(overlay.pending_comparison(pixi).unwrap().is_some());
        assert!(!overlay.upper_is_current_repair(pixi).unwrap());
        drop(overlay);

        let (mut overlay, report) = replay(&archive, &wal);
        assert_eq!(report.pixi_sourcemap_strips, 0);
        assert_eq!(overlay.read_file(pixi).unwrap(), once);
        assert!(overlay.pending_comparison(pixi).unwrap().is_none());
        assert!(overlay.upper_is_current_repair(pixi).unwrap());
        drop(overlay);
        let wal_after = std::fs::read(&wal).unwrap();
        let (mut overlay, report) = replay(&archive, &wal);
        assert_eq!(overlay.read_file(pixi).unwrap(), once);
        assert_eq!(report.pixi_sourcemap_strips, 0);
        assert_eq!(std::fs::read(&wal).unwrap(), wal_after);
    }

    #[test]
    fn pending_retry_of_non_utf8_keeps_the_remaining_trailer() {
        let pixi = "Game/www/js/libs/pixi.js";
        let twice = b"a();\n//# sourceMappingURL=pixi.js.map\n//# sourceMappingURL=pixi.js.map\n";
        let once = b"a();\n//# sourceMappingURL=pixi.js.map\n";
        let temp = tempfile::tempdir().unwrap();
        let archive = minimal_pixi_archive(temp.path(), b"\xff\xfe");
        let wal = temp.path().join("play.wal");
        seed_wal(&archive, &wal, &[(pixi, twice)]);

        let tight = Limits {
            max_file_bytes: 1,
            ..Limits::default()
        };
        let (mut overlay, _) = replay_limits(&archive, &wal, tight);
        assert_eq!(overlay.read_file(pixi).unwrap(), once);
        assert!(overlay.pending_comparison(pixi).unwrap().is_some());
        drop(overlay);

        let (mut overlay, report) = replay(&archive, &wal);
        assert_eq!(report.pixi_sourcemap_strips, 0);
        assert_eq!(overlay.read_file(pixi).unwrap(), once);
        assert!(overlay.pending_comparison(pixi).unwrap().is_none());
        assert!(overlay.upper_is_current_repair(pixi).unwrap());
    }

    #[test]
    fn cleared_string_after_migration_is_not_restored() {
        let pixi = "Game/www/js/libs/pixi.js";
        let legacy = b"const example = \"\";\n";
        let corrected = b"const example = \"//# sourceMappingURL=pixi.js.map\";\n";
        let temp = tempfile::tempdir().unwrap();
        let archive = fixture_archive(temp.path());
        let wal = temp.path().join("play.wal");
        seed_wal(&archive, &wal, &[(pixi, legacy)]);

        let (mut overlay, report) = replay(&archive, &wal);
        assert_eq!(report.pixi_sourcemap_strips, 1);
        assert_eq!(overlay.read_file(pixi).unwrap(), corrected);
        assert!(overlay.legacy_migration_done().unwrap());
        overlay.replace_file(pixi, legacy).unwrap();
        assert!(!overlay.upper_is_current_repair(pixi).unwrap());
        assert!(overlay.legacy_migration_done().unwrap());
        drop(overlay);

        let (mut overlay, report) = replay(&archive, &wal);
        assert_eq!(overlay.read_file(pixi).unwrap(), legacy);
        assert_eq!(report.pixi_sourcemap_strips, 0);
        drop(overlay);
        let wal_after = std::fs::read(&wal).unwrap();
        let (mut overlay, report) = replay(&archive, &wal);
        assert_eq!(overlay.read_file(pixi).unwrap(), legacy);
        assert_eq!(report.pixi_sourcemap_strips, 0);
        assert_eq!(std::fs::read(&wal).unwrap(), wal_after);
    }

    fn minimal_pixi_archive(dir: &Path, member: &[u8]) -> PathBuf {
        let archive = dir.join("game.7z");
        let mut writer = ArchiveWriter::create(&archive).unwrap();
        writer
            .push_archive_entry(
                ArchiveEntry::new_file("Game/package.json"),
                Some(&br#"{"name":"game","main":"www/index.html"}"#[..]),
            )
            .unwrap();
        writer
            .push_archive_entry(
                ArchiveEntry::new_file("Game/www/js/rpg_core.js"),
                Some(&b"// mv core"[..]),
            )
            .unwrap();
        writer
            .push_archive_entry(
                ArchiveEntry::new_file("Game/www/js/libs/pixi.js"),
                Some(member),
            )
            .unwrap();
        writer.finish().unwrap();
        archive
    }

    fn open_repair(archive: &Path, wal: &Path) -> (Overlay, String, String, Vec<String>) {
        let opened = Archive::open_fixture(archive, "", Limits::default()).unwrap();
        let names = opened.names();
        let candidates = runtime::detect(&names);
        let candidate = candidates.first().unwrap();
        let game_root = effective_root(&candidate.root, &names);
        let package_root = candidate.root.trim_end_matches('/').to_string();
        let overlay = Overlay::new(opened, Store::open(wal).unwrap()).unwrap();
        (overlay, game_root, package_root, names)
    }

    #[test]
    fn unchanged_pixi_note_does_not_block_play_when_wal_is_full() {
        let pixi = "Game/www/js/libs/pixi.js";
        let script = b"const example = \"edited\";\n";
        let temp = tempfile::tempdir().unwrap();
        let archive = minimal_pixi_archive(temp.path(), script);
        let wal = temp.path().join("play.wal");
        seed_wal(&archive, &wal, &[(pixi, script)]);
        let (mut overlay, game_root, package_root, names) = open_repair(&archive, &wal);
        let len = overlay.wal_len_for_test().unwrap();
        let note_frame = 12 + 1 + 4 + pixi.len();
        overlay.set_wal_limit_for_test(len + note_frame as u64 - 1);
        let before = std::fs::read(&wal).unwrap();
        let report =
            apply_repairs(&mut overlay, Some(&game_root), Some(&package_root), &names).unwrap();
        assert_eq!(report.pixi_sourcemap_strips, 0);
        assert_eq!(overlay.read_file(pixi).unwrap(), script);
        assert!(!overlay.upper_is_current_repair(pixi).unwrap());
        assert!(!overlay.legacy_migration_done().unwrap());
        assert_eq!(std::fs::read(&wal).unwrap(), before);
    }

    #[test]
    fn unchanged_pixi_note_does_not_block_play_when_live_state_is_full() {
        let pixi = "Game/www/js/libs/pixi.js";
        assert_eq!(pixi.len(), 24);
        let script = b"const example = \"edited\";\n";
        let pad = "save/pad";
        let temp = tempfile::tempdir().unwrap();
        let archive = minimal_pixi_archive(temp.path(), script);
        let wal = temp.path().join("play.wal");
        let room = crate::save::MAX_BYTES
            - 1
            - (pixi.len() * 2 + 256 + script.len())
            - (pad.len() * 2 + 256);
        let pad_bytes = vec![b'z'; room];
        seed_wal(&archive, &wal, &[(pixi, script), (pad, &pad_bytes)]);
        let (mut overlay, game_root, package_root, names) = open_repair(&archive, &wal);
        let before = std::fs::read(&wal).unwrap();
        let report =
            apply_repairs(&mut overlay, Some(&game_root), Some(&package_root), &names).unwrap();
        assert_eq!(report.pixi_sourcemap_strips, 0);
        assert_eq!(overlay.read_file(pixi).unwrap(), script);
        assert!(!overlay.upper_is_current_repair(pixi).unwrap());
        assert!(!overlay.legacy_migration_done().unwrap());
        assert_eq!(std::fs::read(&wal).unwrap(), before);
        let error = overlay
            .replace_file(pad, &vec![b'z'; room + 2])
            .unwrap_err();
        assert!(error.contains("16 MiB"), "{error}");
        assert_eq!(overlay.read_file(pad).unwrap().len(), room);
    }

    #[test]
    fn pixi_byte_write_still_fails_when_wal_is_full() {
        let pixi = "Game/www/js/libs/pixi.js";
        let script = b"const example = \"edited\";\n//# sourceMappingURL=pixi.js.map\n";
        let stripped = b"const example = \"edited\";\n";
        let temp = tempfile::tempdir().unwrap();
        let archive = minimal_pixi_archive(temp.path(), b"const example = \"keep\";\n");
        let wal = temp.path().join("play.wal");
        seed_wal(&archive, &wal, &[(pixi, script)]);
        let (mut overlay, game_root, package_root, names) = open_repair(&archive, &wal);
        let len = overlay.wal_len_for_test().unwrap();
        let frame = 12 + 1 + 4 + pixi.len() + stripped.len();
        overlay.set_wal_limit_for_test(len + frame as u64 - 1);
        let before = std::fs::read(&wal).unwrap();
        let error =
            apply_repairs(&mut overlay, Some(&game_root), Some(&package_root), &names).unwrap_err();
        assert!(error.contains("save WAL is full"), "{error}");
        drop(overlay);
        assert_eq!(std::fs::read(&wal).unwrap(), before);
        let (mut overlay, _, _, _) = open_repair(&archive, &wal);
        assert_eq!(overlay.read_file(pixi).unwrap(), script);
    }

    #[test]
    fn non_utf8_archive_pixi_is_a_finished_comparison() {
        let pixi = "Game/www/js/libs/pixi.js";
        let script = b"const example = \"edited\";\n";
        let temp = tempfile::tempdir().unwrap();
        let archive = temp.path().join("game.7z");
        let mut writer = ArchiveWriter::create(&archive).unwrap();
        let big = vec![b'x'; 1 << 20];
        writer
            .push_archive_entries(
                vec![
                    ArchiveEntry::new_file("big.bin"),
                    ArchiveEntry::new_file("Game/package.json"),
                    ArchiveEntry::new_file("Game/www/js/rpg_core.js"),
                    ArchiveEntry::new_file("Game/www/js/libs/pixi.js"),
                ],
                vec![
                    big.as_slice().into(),
                    br#"{"name":"game","main":"www/index.html"}"#.as_slice().into(),
                    b"// mv core".as_slice().into(),
                    b"\xff\xfe".as_slice().into(),
                ],
            )
            .unwrap();
        writer.finish().unwrap();
        let wal = temp.path().join("play.wal");
        seed_wal(
            &archive,
            &wal,
            &[
                (pixi, script),
                (
                    "Game/package.json",
                    br#"{"name":"game","main":"www/index.html"}"#,
                ),
            ],
        );
        let (mut overlay, report) = replay(&archive, &wal);
        assert_eq!(report.pixi_sourcemap_strips, 0);
        assert_eq!(overlay.read_file(pixi).unwrap(), script);
        assert!(overlay.upper_is_current_repair(pixi).unwrap());
        assert!(overlay.solid_discarded_bytes() >= 1 << 20);
        drop(overlay);
        let wal_after = std::fs::read(&wal).unwrap();
        let (mut overlay, report) = replay(&archive, &wal);
        assert_eq!(report.pixi_sourcemap_strips, 0);
        assert_eq!(overlay.read_file(pixi).unwrap(), script);
        assert_eq!(overlay.solid_discarded_bytes(), 0);
        assert_eq!(std::fs::read(&wal).unwrap(), wal_after);
    }

    #[test]
    fn default_wal_paths_differ_for_distinct_archives() {
        let temp = tempfile::tempdir().unwrap();
        let one = temp.path().join("Game One.7z");
        let two = temp.path().join("Game_One.7z");
        std::fs::write(&one, b"a").unwrap();
        std::fs::write(&two, b"b").unwrap();
        assert_ne!(default_wal_path(&one), default_wal_path(&two));
    }

    #[test]
    fn effective_root_prefers_runtime_js_location() {
        let names = [
            "Game/package.json",
            "Game/js/rpg_core.js",
            "Game/www/readme.txt",
        ]
        .map(str::to_owned);
        assert_eq!(effective_root("Game/", &names), "Game");
    }

    #[test]
    fn effective_root_uses_www_for_rootless_mv_layout() {
        let names = ["package.json", "www/js/rpg_core.js", "www/js/plugins.js"].map(str::to_owned);
        assert_eq!(effective_root("", &names), "www");
    }

    #[test]
    fn default_wal_stays_beside_writable_archive() {
        let temp = tempfile::tempdir().unwrap();
        let archive = temp.path().join("game.7z");
        std::fs::write(&archive, b"x").unwrap();
        let wal = default_wal_path(&archive);
        assert!(wal.starts_with(temp.path()));
        assert!(wal.to_string_lossy().contains(".rpg-archive-launcher"));
    }

    #[cfg(unix)]
    #[test]
    fn default_wal_falls_back_when_launcher_subdir_not_writable() {
        // Effective root can write through 0o555; the probe would not trigger fallback.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let archive = temp.path().join("game.7z");
        std::fs::write(&archive, b"x").unwrap();
        let launcher = temp.path().join(".rpg-archive-launcher");
        std::fs::create_dir(&launcher).unwrap();
        std::fs::set_permissions(&launcher, std::fs::Permissions::from_mode(0o555)).unwrap();
        let wal = default_wal_path(&archive);
        assert!(
            !wal.starts_with(&launcher),
            "expected per-user fallback, got {}",
            wal.display()
        );
    }
}
