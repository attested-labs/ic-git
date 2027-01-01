//! The bounds a walk of a pushed tree keeps to, whoever walks it.
//!
//! A tree names its directories by id, so a pushed tree can name one
//! directory at many paths: k+1 small trees, each naming the one below
//! twice, are 2^k directories to a walk that follows paths, and one tree
//! of a hundred thousand entries named at many paths is read once at each
//! of them. Nothing a walk lists (files, changes, pages) need be there to
//! count. So every walk here is bounded by what it opens: the
//! directories, the bytes of tree read, and how deep it goes, since a
//! walk is a recursion. Past the depth is an error; past the rest, the
//! walk stops and its caller says what that means (a diff truncated, a
//! site past its cap).
//!
//! Trees are read through a lookup the walker is given, so the walk is
//! the store's only by the closure: `store::get_object_stored` here.

use crate::object::{self, TreeEntry};
use crate::store::{ObjectType, Oid, StoredObject};

/// How deep a walk descends: git's own path limit allows far less, and
/// the walk is a recursion.
pub const MAX_DEPTH: usize = 128;

/// The longest path a walk names, in bytes: Linux's PATH_MAX. A walk
/// builds each entry's path from its directory's, and a chain of
/// directories with names of tens of kilobytes is a path of megabytes
/// inside the bytes bound, copied for every entry under it.
pub const MAX_PATH: usize = 4096;

/// The most tree a walk reads, in bytes of the trees' content, counted
/// at each opening (one tree at two paths is read, and counted, twice).
/// A site at the certifier's cap of files has well under a megabyte of
/// trees.
pub const TREE_BYTES: u64 = 8 << 20;

/// A walk's bounds.
#[derive(Clone, Copy, Debug)]
pub struct Bounds {
    /// Directories opened, each time one is.
    pub dirs: usize,
    /// Bytes of tree content read (`TREE_BYTES`).
    pub bytes: u64,
}

/// Why a walk stopped.
#[derive(Debug, PartialEq, Eq)]
pub enum Stop {
    /// It would descend past `MAX_DEPTH`.
    Deep,
    /// It would open more directories, or read more tree, than its bounds.
    Spent,
}

/// What opening a tree found.
pub enum Opened {
    Tree(Vec<TreeEntry>),
    /// No such object, or not a tree, or a tree that is not in git's
    /// form (`object::tree_entries`: a name twice, entries out of order,
    /// a mode git does not write), which has no entries to any walk:
    /// what the caller makes of it (the site has no directory there,
    /// the diff refuses).
    Not(String),
}

/// One walk's spend against its bounds.
pub struct Walker<L> {
    lookup: L,
    bounds: Bounds,
    dirs: usize,
    bytes: u64,
}

impl<L: Fn(&Oid) -> Option<StoredObject>> Walker<L> {
    pub fn new(lookup: L, bounds: Bounds) -> Self {
        Walker { lookup, bounds, dirs: 0, bytes: 0 }
    }

    /// Open the tree `oid` at `depth` (the root is 0), counting it, and
    /// its size before it is inflated: a tree past the bounds is not read.
    pub fn open(&mut self, oid: &Oid, depth: usize) -> Result<Opened, Stop> {
        if depth > MAX_DEPTH {
            return Err(Stop::Deep);
        }
        self.dirs += 1;
        if self.dirs > self.bounds.dirs {
            return Err(Stop::Spent);
        }
        let Some(stored) = (self.lookup)(oid) else {
            return Ok(Opened::Not("tree object missing".into()));
        };
        if stored.object_type != ObjectType::Tree {
            return Ok(Opened::Not(format!("{} is not a tree", crate::store::oid_hex(oid))));
        }
        self.bytes = self.bytes.saturating_add(u64::from(stored.size));
        if self.bytes > self.bounds.bytes {
            return Err(Stop::Spent);
        }
        Ok(match object::tree_entries(&stored.content()) {
            Ok(entries) => Opened::Tree(entries),
            Err(e) => Opened::Not(e),
        })
    }

    /// The directories opened so far.
    pub fn dirs(&self) -> usize {
        self.dirs
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store;

    fn tree(entries: &[(&str, &str, &Oid)]) -> Oid {
        // In git's order, as a tree is read (`object::tree_entries`).
        let mut entries = entries.to_vec();
        entries.sort_by_key(|(mode, name, _)| format!("{name}{}", if *mode == "40000" { "/" } else { "" }));
        let mut t = Vec::new();
        for (mode, name, oid) in entries {
            t.extend_from_slice(format!("{mode} {name}\0").as_bytes());
            t.extend_from_slice(oid.as_slice());
        }
        store::put_object(ObjectType::Tree, &t)
    }

    #[test]
    fn a_walk_keeps_to_its_bounds() {
        let blob = store::put_object(ObjectType::Blob, b"x");
        let small = tree(&[("100644", "x", &blob)]);
        let names: Vec<String> = (0..100).map(|i| format!("f{i:03}")).collect();
        let entries: Vec<(&str, &str, &Oid)> = names.iter().map(|n| ("100644", n.as_str(), &blob)).collect();
        let wide = tree(&entries);
        let size = store::get_object_stored(&wide).unwrap().size as u64;

        // Directories: each opening counts, the same tree twice too.
        let mut w = Walker::new(store::get_object_stored, Bounds { dirs: 2, bytes: TREE_BYTES });
        assert!(matches!(w.open(&small, 0), Ok(Opened::Tree(e)) if e.len() == 1));
        assert!(w.open(&small, 1).is_ok());
        assert_eq!(w.open(&small, 1).err(), Some(Stop::Spent));

        // Bytes: counted before the tree is read; the same tree twice is
        // twice its size.
        let mut w = Walker::new(store::get_object_stored, Bounds { dirs: 100, bytes: 2 * size });
        assert!(w.open(&wide, 0).is_ok());
        assert!(w.open(&wide, 0).is_ok());
        assert_eq!(w.open(&wide, 0).err(), Some(Stop::Spent));

        // Depth: to MAX_DEPTH and no further.
        let mut w = Walker::new(store::get_object_stored, Bounds { dirs: 100, bytes: TREE_BYTES });
        assert!(w.open(&small, MAX_DEPTH).is_ok());
        assert_eq!(w.open(&small, MAX_DEPTH + 1).err(), Some(Stop::Deep));

        // What is no tree is the caller's to judge, and costs a directory.
        let mut w = Walker::new(store::get_object_stored, Bounds { dirs: 2, bytes: TREE_BYTES });
        assert!(matches!(w.open(&blob, 0), Ok(Opened::Not(e)) if e.contains("is not a tree")));
        assert!(matches!(w.open(&store::parse_oid(&"07".repeat(20)).unwrap(), 0), Ok(Opened::Not(e)) if e.contains("missing")));
        assert_eq!(w.dirs(), 2);
        assert_eq!(w.open(&small, 0).err(), Some(Stop::Spent));
    }
}
