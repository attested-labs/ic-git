//! Git object-format parsers: commit/tag headers and tree entries.
//!
//! Kept separate from the upload-pack service module because later milestones
//! consume the parsed fields directly: the receive-pack fast-forward check
//! walks commit parents, and the deploy hook walks trees with entry names
//! and modes.

use crate::store::{self, Oid};

/// One tree entry: "<mode> <name>\0" + 20-byte sha on the wire.
pub struct TreeEntry {
    /// Octal mode string as stored, e.g. "100644", "40000" (directory).
    pub mode: String,
    /// Entry name; git allows arbitrary bytes except NUL and '/'.
    pub name: Vec<u8>,
    pub oid: Oid,
}

/// Whether a tree entry's mode is a directory's: the one spelling git
/// writes, and the one a tree read here has (`tree_entries`).
pub fn is_tree_mode(mode: &str) -> bool {
    mode == "40000"
}

/// Whether a tree entry's mode is a submodule's (a gitlink): the entry
/// names a commit of another repo, which this one does not hold. The one
/// spelling git writes, as the site walk and the API read it.
pub fn is_gitlink_mode(mode: &str) -> bool {
    mode == "160000"
}

#[cfg(test)]
thread_local! {
    /// The trees held to git's form (`tree_entries`), for the tests.
    static TREE_CHECKS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// How many trees `tree_entries` has held to git's form (tests).
#[cfg(test)]
pub fn tree_checks_for_tests() -> u64 {
    TREE_CHECKS.with(|c| c.get())
}

/// A tree's entries, of a tree in git's form and of no other: each name
/// once, in git's order, each mode one git writes
/// (`ic_git_types::tree::check`). This is the one reading of a tree for
/// everything that is served, listed, compared, proved or depended on
/// from one: a path (`oid_at_path`), the site and its bundle, the API's
/// listing, the diff (`tree_walk`), a deploy's proof (gitproof.rs) and
/// the walk that says a pushed tip is whole (`pack::children`). So no
/// two of them can take different entries of one tree: a tree with a
/// second reading has none, to each.
///
/// The form is asked of the bytes a push or an upload brings as well
/// (pack.rs, upload.rs), but that is not what a reader may rest on. The
/// store is one for every repo and nothing leaves it, and a tree stored
/// before 2026-12 was never asked: one with a name twice was one file to
/// the diff (a map: the last of a name) and another to the site (a
/// search: the first), and a commit pushed later can name it and bring no
/// tree at all. So the form is asked here, of every tree at every
/// reading. It is one pass over bytes already inflated, less than the
/// entries cost to build.
///
/// Only a clone reads a tree otherwise (`tree_ids_as_stored`): it sends
/// what the store holds and chooses between no entries.
pub fn tree_entries(content: &[u8]) -> Result<Vec<TreeEntry>, String> {
    #[cfg(test)]
    TREE_CHECKS.with(|c| c.set(c.get() + 1));
    ic_git_types::tree::check(content).map_err(|e| format!("a tree is not in git's form: {e}"))?;
    let mut out = Vec::new();
    let mut i = 0;
    while i < content.len() {
        let space = content[i..]
            .iter()
            .position(|&b| b == b' ')
            .ok_or("malformed tree mode")?
            + i;
        let nul = content[space..]
            .iter()
            .position(|&b| b == 0)
            .ok_or("malformed tree entry")?
            + space;
        let sha = content.get(nul + 1..nul + 21).ok_or("malformed tree sha")?;
        out.push(TreeEntry {
            mode: std::str::from_utf8(&content[i..space])
                .map_err(|_| "non-ascii tree mode")?
                .to_string(),
            name: content[space + 1..nul].to_vec(),
            oid: Oid::try_from(sha).unwrap(),
        });
        i = nul + 21;
    }
    Ok(out)
}

/// The objects a stored tree names, as it is stored: every entry's but a
/// submodule's, a name twice and all. What a clone sends with a tree, and
/// nothing else reads a tree so: a repo whose history holds a tree from
/// before 2026-12 that is not in git's form is still cloned whole, old
/// commits with new. No entry is chosen over another here, so there is
/// no second reading to take: each id is sent, and git makes of the tree
/// what it does. `Err` only for bytes that are no entries at all.
pub fn tree_ids_as_stored(content: &[u8]) -> Result<Vec<Oid>, String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < content.len() {
        let space = content[i..].iter().position(|&b| b == b' ').ok_or("malformed tree mode")? + i;
        let nul = content[space..].iter().position(|&b| b == 0).ok_or("malformed tree entry")? + space;
        let sha = content.get(nul + 1..nul + 21).ok_or("malformed tree sha")?;
        if &content[i..space] != b"160000" {
            out.push(Oid::try_from(sha).unwrap());
        }
        i = nul + 21;
    }
    Ok(out)
}

pub struct CommitRefs {
    pub tree: Oid,
    pub parents: Vec<Oid>,
}

/// A commit's tree and parents, as git reads them, and the one reading
/// every reader here takes (`ic_git_types::commit`): `Err` for a commit
/// with a `tree` or `parent` line out of its place. No push brings one
/// (`pack::read`); one stored before 2026-12 is read as none.
pub fn commit_refs(content: &[u8]) -> Result<CommitRefs, String> {
    let header = ic_git_types::commit::parse(content)?;
    let oid = |id: [u8; 20]| Oid::try_from(id.as_slice()).expect("20 bytes");
    Ok(CommitRefs {
        tree: oid(header.tree),
        parents: header.parents.into_iter().map(oid).collect(),
    })
}

/// Author, committer and message of a commit, as text. Missing headers are
/// `None` rather than errors: a hand-made commit still has a tree and can be
/// browsed.
pub struct CommitMeta {
    pub author: Option<String>,
    pub committer: Option<String>,
    pub message: String,
}

pub fn commit_meta(content: &[u8]) -> CommitMeta {
    let mut meta = CommitMeta {
        author: None,
        committer: None,
        message: String::new(),
    };
    for line in header_lines(content) {
        let Ok(line) = std::str::from_utf8(line) else { continue };
        if let Some(v) = line.strip_prefix("author ") {
            meta.author = Some(v.to_string());
        } else if let Some(v) = line.strip_prefix("committer ") {
            meta.committer = Some(v.to_string());
        }
    }
    if let Some(pos) = content.windows(2).position(|w| w == b"\n\n") {
        meta.message = String::from_utf8_lossy(&content[pos + 2..]).into_owned();
    }
    meta
}

/// A commit's parents and its committer's time, from its headers alone:
/// the message is not read. The time is 0 where there is none to read (a
/// hand-made commit).
pub fn commit_parents_time(content: &[u8]) -> Result<(Vec<Oid>, u64), String> {
    let parents = commit_refs(content)?.parents;
    let time = header_lines(content)
        .filter_map(|line| std::str::from_utf8(line).ok()?.strip_prefix("committer "))
        .next()
        .and_then(ident_time)
        .unwrap_or(0);
    Ok((parents, time))
}

/// The time in an author or committer line, "Name <email> 1234567890
/// +0000": what follows the address. None where there is none to read.
pub fn ident_time(ident: &str) -> Option<u64> {
    let (_, rest) = ident.split_once('<')?;
    let (_, rest) = rest.split_once('>')?;
    rest.split_whitespace().next()?.parse().ok()
}

/// The object an annotated tag names: the one on its first line, the
/// one reading every reader here takes (`ic_git_types::tag::target`;
/// `StoredObject::tag_target` is the same of a tag not inflated whole).
/// No push brings a tag that is not in git's form (`pack::read`, the
/// upload). `None` for one stored before 2026-12 whose first line is no
/// object line: it names nothing, wherever else in it an `object` line
/// stands, and is an object that leads nowhere.
pub fn tag_target(content: &[u8]) -> Option<Oid> {
    ic_git_types::tag::target(content).map(|id| Oid::try_from(id.as_slice()).expect("20 bytes"))
}

/// Resolve a slash-separated path within a commit's tree to the object at
/// that path: a blob's content, or a tree's raw entries ("" resolves to the
/// root tree). One walk from the root; callers that need "directory ->
/// index.html" semantics look inside the returned tree instead of re-walking.
pub fn node_at_path(commit_oid: &Oid, path: &str) -> Result<(store::ObjectType, Vec<u8>), String> {
    node_at_path_oid(commit_oid, path).map(|(_, ty, content)| (ty, content))
}

/// `node_at_path`, with the object's id as well.
pub fn node_at_path_oid(commit_oid: &Oid, path: &str) -> Result<(Oid, store::ObjectType, Vec<u8>), String> {
    let oid = oid_at_path(commit_oid, path)?;
    let (ty, content) = store::get_object_parsed(&oid).ok_or("object missing")?;
    Ok((oid, ty, content))
}

/// The id of the object at `path` in a commit's tree, from the walk of
/// the trees above it alone: the object itself is not read.
pub fn oid_at_path(commit_oid: &Oid, path: &str) -> Result<Oid, String> {
    let (ty, content) = store::get_object_parsed(commit_oid).ok_or("commit object missing")?;
    if ty != store::ObjectType::Commit {
        return Err("ref tip is not a commit".into());
    }
    let mut oid = commit_refs(&content)?.tree;
    for comp in path.split('/').filter(|s| !s.is_empty()) {
        let (tty, tcontent) = store::get_object_parsed(&oid).ok_or("tree object missing")?;
        if tty != store::ObjectType::Tree {
            return Err(format!("path component '{comp}' is not a directory"));
        }
        let entry = tree_entries(&tcontent)?
            .into_iter()
            .find(|e| e.name == comp.as_bytes())
            .ok_or_else(|| format!("path not found: {comp}"))?;
        // A submodule's entry names a commit of another repo, and no
        // object of this one: the store is one for every repo, so the id
        // may be held there for another, and is not read as this path.
        if is_gitlink_mode(&entry.mode) {
            return Err(format!("'{comp}' is a submodule: what is under it is in another repo"));
        }
        oid = entry.oid;
    }
    Ok(oid)
}

/// Resolve a slash-separated path within a commit's tree to blob content.
pub fn blob_at_path(commit_oid: &Oid, path: &str) -> Result<Vec<u8>, String> {
    Ok(blob_at_path_within(commit_oid, path, usize::MAX)?.expect("no blob is past no bound"))
}

/// `blob_at_path` for a blob of at most `most` bytes, and `None` for a
/// larger one. What is at the path and how large it is are read off its
/// stored value: nothing that is not a blob is inflated to learn it is
/// none, and no blob to learn it is too large to answer with.
pub fn blob_at_path_within(commit_oid: &Oid, path: &str, most: usize) -> Result<Option<Vec<u8>>, String> {
    let oid = oid_at_path(commit_oid, path)?;
    let stored = store::get_object_stored(&oid).ok_or("object missing")?;
    if stored.object_type != store::ObjectType::Blob {
        return Err(format!("'{path}' is not a file"));
    }
    Ok((stored.size as usize <= most).then(|| stored.content()))
}

/// Header lines: everything up to the first empty line.
fn header_lines(content: &[u8]) -> impl Iterator<Item = &[u8]> {
    let header_end = content
        .windows(2)
        .position(|w| w == b"\n\n")
        .unwrap_or(content.len());
    content[..header_end].split(|&b| b == b'\n')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::ObjectType;

    #[test]
    fn parses_commit_tree_and_tag() {
        let blob = store::put_object(ObjectType::Blob, b"x");
        let mut tree = Vec::new();
        tree.extend_from_slice(b"100644 a.txt\0");
        tree.extend_from_slice(blob.as_slice());
        let tree_oid = store::put_object(ObjectType::Tree, &tree);

        let entries = tree_entries(&tree).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].mode, "100644");
        assert_eq!(entries[0].name, b"a.txt");
        assert_eq!(entries[0].oid, blob);

        let commit = format!(
            "tree {}\nparent {}\nauthor a <a@a> 0 +0000\n\nmsg\n",
            store::oid_hex(&tree_oid),
            store::oid_hex(&blob), // any 40-hex works for parsing
        );
        let refs = commit_refs(commit.as_bytes()).unwrap();
        assert_eq!(refs.tree, tree_oid);
        assert_eq!(refs.parents, vec![blob]);

        let tag = format!("object {}\ntype commit\ntag v1\n\nmsg\n", store::oid_hex(&tree_oid));
        assert_eq!(tag_target(tag.as_bytes()), Some(tree_oid));
    }

    /// A commit is read as git reads it, and only so: the tree on its
    /// first line, the parents on the lines right after it. One with a
    /// `tree` or `parent` line anywhere else in its header has a second
    /// reading (until 2026-12 this one took the last tree and every
    /// parent, git the first and the leading ones), and is refused.
    #[test]
    fn a_commit_has_one_reading_or_none() {
        let (t1, t2, p1, p2) = ("11".repeat(20), "22".repeat(20), "33".repeat(20), "44".repeat(20));
        let ok = |c: String| commit_refs(c.as_bytes()).map(|r| (store::oid_hex(&r.tree), r.parents.iter().map(store::oid_hex).collect::<Vec<_>>()));
        assert_eq!(ok(format!("tree {t1}\nparent {p1}\nparent {p2}\nauthor a <a@a> 0 +0000\n\nparent {p2}\ntree {t2}\n")), Ok((t1.clone(), vec![p1.clone(), p2.clone()])));
        for (what, c) in [
            ("a second tree", format!("tree {t1}\nparent {p1}\nauthor a <a@a> 0 +0000\ntree {t2}\n\nmsg\n")),
            ("a tree after the parents", format!("tree {t1}\nparent {p1}\ntree {t2}\n\nmsg\n")),
            ("a parent after the author", format!("tree {t1}\nparent {p1}\nauthor a <a@a> 0 +0000\nparent {p2}\n\nmsg\n")),
            ("a parent before the tree", format!("parent {p1}\ntree {t1}\n\nmsg\n")),
            ("a tree not first", format!("author a <a@a> 0 +0000\ntree {t1}\n\nmsg\n")),
            ("capitals", format!("tree {}\n\nmsg\n", t1.replace('1', "A"))),
            ("more after the id", format!("tree {t1}x\n\nmsg\n")),
            ("a malformed parent", format!("tree {t1}\nparent {}\n\nmsg\n", &p1[..39])),
            ("no newline after the tree", format!("tree {t1}")),
        ] {
            assert!(ok(c).is_err(), "{what}");
        }
    }

    /// Build blob -> subtree -> tree -> commit in the store, then resolve.
    #[test]
    fn resolves_nested_blob_path() {
        let blob = store::put_object(ObjectType::Blob, b"(module)");

        let mut subtree = Vec::new();
        subtree.extend_from_slice(b"100644 app.wat\0");
        subtree.extend_from_slice(blob.as_slice());
        let subtree_oid = store::put_object(ObjectType::Tree, &subtree);

        let mut tree = Vec::new();
        tree.extend_from_slice(b"40000 build\0");
        tree.extend_from_slice(subtree_oid.as_slice());
        let tree_oid = store::put_object(ObjectType::Tree, &tree);

        let commit = format!(
            "tree {}\nauthor a <a@a> 0 +0000\ncommitter a <a@a> 0 +0000\n\nmsg\n",
            store::oid_hex(&tree_oid)
        );
        let commit_oid = store::put_object(ObjectType::Commit, commit.as_bytes());

        assert_eq!(blob_at_path(&commit_oid, "build/app.wat").unwrap(), b"(module)");
        assert_eq!(blob_at_path_within(&commit_oid, "build/app.wat", 8).unwrap().as_deref(), Some(&b"(module)"[..]));
        assert_eq!(blob_at_path_within(&commit_oid, "build/app.wat", 7), Ok(None));
        assert_eq!(blob_at_path_within(&commit_oid, "build", 7), Err("'build' is not a file".to_string()));
        assert_eq!(blob_at_path(&commit_oid, ""), Err("'' is not a file".to_string()));
        assert!(blob_at_path(&commit_oid, "build/missing.wat").is_err());
        assert!(blob_at_path(&commit_oid, "nope").is_err());
        // A file where a directory is expected.
        assert!(blob_at_path(&commit_oid, "build/app.wat/x").is_err());
        // A submodule's entry is no path to an object, though the store
        // holds one of its id.
        let mut with_sub = Vec::new();
        with_sub.extend_from_slice(b"160000 sub\0");
        with_sub.extend_from_slice(blob.as_slice());
        let with_sub = store::put_object(ObjectType::Tree, &with_sub);
        let sub_commit = store::put_object(ObjectType::Commit, format!("tree {}\n\nsub\n", store::oid_hex(&with_sub)).as_bytes());
        for path in ["sub", "sub/app.wat"] {
            assert!(node_at_path(&sub_commit, path).unwrap_err().contains("is a submodule"), "{path}");
        }
        // "" resolves to the root tree; a directory path to its subtree.
        assert!(matches!(
            node_at_path(&commit_oid, "").unwrap(),
            (ObjectType::Tree, _)
        ));
        assert!(matches!(
            node_at_path(&commit_oid, "build").unwrap(),
            (ObjectType::Tree, _)
        ));
    }
}
