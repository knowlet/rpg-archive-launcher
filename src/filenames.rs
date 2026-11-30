//! Archive keys stay in the spelling stored in the archive. macOS clients
//! send and expect decomposed (NFD) filenames, so the mount maps between them.
use std::borrow::Cow;
use std::collections::BTreeMap;
use unicode_normalization::UnicodeNormalization;

/// Same order of magnitude as the filesystem metadata budget.
const NAME_BUDGET: usize = 4 * 1024 * 1024;
/// Each node owns a child map. This admits the 16,384-entry archive cap with
/// several ancestors, and rejects a million short components that would still
/// fit in [`NAME_BUDGET`].
const MAX_TRIE_NODES: usize = 65_536;

#[derive(Debug)]
struct Node {
    spelling: String,
    children: BTreeMap<String, Node>,
}

impl Node {
    fn new(spelling: String) -> Self {
        Self {
            spelling,
            children: BTreeMap::new(),
        }
    }

    fn retained_string_bytes(&self) -> usize {
        self.spelling.len()
            + self
                .children
                .iter()
                .map(|(key, child)| key.len() + child.retained_string_bytes())
                .sum::<usize>()
    }
}

/// Lookup table from a canonically equivalent path back to the archive spelling.
///
/// Linux mounts keep the caller's exact bytes and do not build this table.
/// macOS walks a trie of directory components so implicit ancestors are not
/// stored as repeated full paths.
#[derive(Debug)]
pub struct NameMap {
    root: Node,
    stored_bytes: usize,
    nodes: usize,
    normalizing: bool,
}

impl Default for NameMap {
    fn default() -> Self {
        Self::exact()
    }
}

impl NameMap {
    pub fn exact() -> Self {
        Self {
            root: Node::new(String::new()),
            stored_bytes: 0,
            nodes: 0,
            normalizing: false,
        }
    }

    pub fn from_paths<'a>(paths: impl IntoIterator<Item = &'a str>) -> Result<Self, String> {
        if cfg!(target_os = "macos") {
            Self::normalized(paths)
        } else {
            let _ = paths;
            Ok(Self::exact())
        }
    }

    /// Component trie used on macOS. Rejects two different byte spellings of
    /// one canonically equivalent directory component.
    pub fn normalized<'a>(paths: impl IntoIterator<Item = &'a str>) -> Result<Self, String> {
        let mut map = Self {
            root: Node::new(String::new()),
            stored_bytes: 0,
            nodes: 0,
            normalizing: true,
        };
        for path in paths {
            map.insert_path(path)?;
        }
        Ok(map)
    }

    fn insert_path(&mut self, path: &str) -> Result<(), String> {
        let mut stored = self.stored_bytes;
        let mut nodes = self.nodes;
        {
            let mut node = &mut self.root;
            for component in path.split('/') {
                if component.is_empty() {
                    return Err(format!("empty path component in {path:?}"));
                }
                let nfc: String = component.nfc().collect();
                if let Some(existing) = node.children.get(&nfc) {
                    if existing.spelling != component {
                        return Err(format!(
                            "conflicting directory spelling: {:?} and {:?}",
                            existing.spelling, component
                        ));
                    }
                } else {
                    stored = stored
                        .saturating_add(nfc.len())
                        .saturating_add(component.len());
                    nodes = nodes.saturating_add(1);
                    if stored > NAME_BUDGET || nodes > MAX_TRIE_NODES {
                        return Err("mount filename map exceeds metadata budget".into());
                    }
                    node.children
                        .insert(nfc.clone(), Node::new(component.to_owned()));
                }
                node = node.children.get_mut(&nfc).unwrap();
            }
        }
        self.stored_bytes = stored;
        self.nodes = nodes;
        Ok(())
    }

    pub fn retained_string_bytes(&self) -> usize {
        self.root.retained_string_bytes()
    }

    /// Fuse path, including the leading slash, in the archive's spelling.
    pub fn original_path<'a>(&'a self, fuse_path: &'a str) -> Cow<'a, str> {
        if !self.normalizing {
            return Cow::Borrowed(fuse_path);
        }
        let key = fuse_path.trim_start_matches('/');
        if key.is_empty() {
            return Cow::Borrowed(fuse_path);
        }
        let mut node = &self.root;
        let mut parts = Vec::new();
        for component in key.split('/') {
            if component.is_empty() {
                return Cow::Borrowed(fuse_path);
            }
            let nfc: String = component.nfc().collect();
            match node.children.get(&nfc) {
                Some(child) => {
                    parts.push(child.spelling.as_str());
                    node = child;
                }
                None => return Cow::Borrowed(fuse_path),
            }
        }
        Cow::Owned(format!("/{}", parts.join("/")))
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
        let map = NameMap::normalized([composed, "dir/caf\u{e9}/nested.txt"]).unwrap();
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

    #[test]
    fn ancestor_components_are_stored_once() {
        let path = "abcdefgh/ijklmnop/qrstuvwx/yz012345";
        let map = NameMap::normalized([path]).unwrap();
        assert!(
            map.retained_string_bytes() <= path.len() * 2,
            "retained {} bytes for a {} byte path",
            map.retained_string_bytes(),
            path.len()
        );
    }

    #[test]
    fn conflicting_ancestor_spellings_are_rejected() {
        let icon = "caf\u{e9}/icon";
        let menu = "cafe\u{301}/menu";
        assert_ne!(icon.split('/').next(), menu.split('/').next());
        let built = NameMap::normalized([icon, menu]);
        assert!(built.is_err(), "accepted two spellings of one directory");
    }

    #[test]
    fn linux_lookup_keeps_the_callers_bytes() {
        let composed = "caf\u{e9}.png";
        let decomposed = format!("/{}", "cafe\u{301}.png");
        let map = NameMap::from_paths([composed]).unwrap();
        if cfg!(target_os = "macos") {
            assert_eq!(
                map.original_path(&decomposed).as_ref(),
                &format!("/{composed}")
            );
        } else {
            assert_eq!(map.original_path(&decomposed).as_ref(), decomposed.as_str());
            assert_eq!(map.retained_string_bytes(), 0);
        }
    }

    #[test]
    fn many_short_components_exceed_the_node_budget() {
        let paths: Vec<String> = (0..40_000).map(|i| format!("{i:05}/f")).collect();
        let refs: Vec<&str> = paths.iter().map(String::as_str).collect();
        let string_bytes: usize = refs.iter().map(|path| path.len()).sum();
        assert!(string_bytes < NAME_BUDGET);
        let built = NameMap::normalized(refs);
        assert!(
            built.is_err(),
            "accepted {} short paths under the string budget",
            paths.len()
        );
    }

    #[test]
    fn flat_archive_stays_within_the_node_budget() {
        let paths: Vec<String> = (0..16_384).map(|i| format!("f{i:05}")).collect();
        let refs: Vec<&str> = paths.iter().map(String::as_str).collect();
        NameMap::normalized(refs).expect("16,384 files fit in the trie");
    }
}
