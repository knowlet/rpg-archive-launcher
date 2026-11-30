//! Archive keys stay in the spelling stored in the archive. macOS clients
//! send and expect decomposed (NFD) filenames, so the mount maps between them.
use std::borrow::Cow;
use std::collections::BTreeMap;
use unicode_normalization::UnicodeNormalization;

/// NFC form of each archive key and its ancestor prefixes, pointing at the
/// original spelling.
#[derive(Clone, Debug, Default)]
pub struct NameMap {
    by_nfc: BTreeMap<String, String>,
}

impl NameMap {
    pub fn from_paths<'a>(paths: impl IntoIterator<Item = &'a str>) -> Self {
        let mut map = Self::default();
        for path in paths {
            map.insert(path);
            for (index, _) in path.match_indices('/') {
                map.insert(&path[..index]);
            }
        }
        map
    }

    fn insert(&mut self, path: &str) {
        if path.is_empty() {
            return;
        }
        let nfc: String = path.nfc().collect();
        self.by_nfc.entry(nfc).or_insert_with(|| path.to_owned());
    }

    /// Fuse path, including the leading slash, in the archive's spelling.
    pub fn original_path<'a>(&'a self, fuse_path: &'a str) -> Cow<'a, str> {
        let key = fuse_path.trim_start_matches('/');
        if key.is_empty() {
            return Cow::Borrowed(fuse_path);
        }
        let nfc: String = key.nfc().collect();
        match self.by_nfc.get(&nfc) {
            Some(original) => Cow::Owned(format!("/{original}")),
            None => Cow::Borrowed(fuse_path),
        }
    }
}

/// Name to give a client. macFUSE clients, including Finder, require NFD.
pub fn host_filename(name: &str) -> String {
    if cfg!(target_os = "macos") {
        name.nfd().collect()
    } else {
        name.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decomposed_lookup_uses_the_composed_archive_key() {
        let composed = "caf\u{e9}.png";
        let decomposed = "cafe\u{301}.png";
        assert_ne!(composed, decomposed);
        let map = NameMap::from_paths([composed, "dir/caf\u{e9}/nested.txt"]);
        assert_eq!(
            map.original_path(&format!("/{decomposed}")).as_ref(),
            &format!("/{composed}")
        );
        let decomposed_dir: String = "dir/cafe\u{301}".nfd().collect();
        assert_eq!(
            map.original_path(&format!("/{decomposed_dir}")).as_ref(),
            "/dir/caf\u{e9}"
        );
        let shown = "caf\u{e9}.png".nfd().collect::<String>();
        assert_eq!(shown, decomposed);
        if cfg!(target_os = "macos") {
            assert_eq!(host_filename(composed), decomposed);
        } else {
            assert_eq!(host_filename(composed), composed);
        }
    }
}
