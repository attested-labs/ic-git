//! A commit's tree and parents, as git reads them, and one reading only.
//!
//! git takes a commit's tree from its first line, `tree <id>`, and its
//! parents from the `parent <id>` lines right after it, one after another;
//! a `tree` or `parent` line anywhere else in the header is no tree and no
//! parent to git. A reader that took one (the last `tree` line, any
//! `parent` line, as `object::commit_refs` did until 2026-12) sees another
//! history in the same commit: a site serving a tree git does not show
//! its reviewers, a fast-forward check finding a tip in a commit whose
//! history to git does not hold it. So there is one reading, git's, and a
//! commit with a `tree` or `parent` line out of its place has none: no
//! push brings one (the git side's pack read refuses it), and `parse`
//! refuses one already stored. An id is 40 lowercase hex digits ending
//! its line, as git writes it.
//!
//! Pure: the git side's readers, the proof checker and a later git
//! protocol crate read commits through this, and it reads nothing but its
//! argument.

pub const TREE: &[u8] = b"tree ";
pub const PARENT: &[u8] = b"parent ";

/// What a commit names: its tree and its parents, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub tree: [u8; 20],
    pub parents: Vec<[u8; 20]>,
}

/// The id on a line (without its newline) that is `prefix` and 40
/// lowercase hex digits, and nothing else.
pub(crate) fn id_line(line: &[u8], prefix: &[u8]) -> Option<[u8; 20]> {
    let hex = line.strip_prefix(prefix)?;
    if hex.len() != 40 || !hex.iter().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b)) {
        return None;
    }
    let mut id = [0u8; 20];
    hex::decode_to_slice(hex, &mut id).ok()?;
    Some(id)
}

/// A `tree <id>` line, without its newline.
pub fn tree_line(line: &[u8]) -> Option<[u8; 20]> {
    id_line(line, TREE)
}

/// A `parent <id>` line, without its newline.
pub fn parent_line(line: &[u8]) -> Option<[u8; 20]> {
    id_line(line, PARENT)
}

/// A commit's tree and parents, git's reading, and the only one: `Err`
/// for a commit with a `tree` or `parent` line out of its place, or one
/// that is malformed (git refuses such a commit as a "bad tree pointer"
/// or "bad parents").
pub fn parse(content: &[u8]) -> Result<Header, String> {
    // The header: up to the first empty line. Each line keeps its
    // newline, so one that ends the object without one is told apart.
    let mut lines = content.split_inclusive(|&b| b == b'\n').take_while(|l| *l != &b"\n"[..]);
    let first = lines.next().unwrap_or_default();
    let line = first.strip_suffix(b"\n").unwrap_or(first);
    if !line.starts_with(TREE) {
        return Err("a commit does not start with its tree".into());
    }
    let tree = match (tree_line(line), first.ends_with(b"\n")) {
        (Some(tree), true) => tree,
        _ => return Err("a commit's tree id is malformed".into()),
    };
    let mut parents = Vec::new();
    let mut rest = lines.peekable();
    while let Some(l) = rest.peek() {
        let line = l.strip_suffix(b"\n").unwrap_or(l);
        if !line.starts_with(PARENT) {
            break;
        }
        match (parent_line(line), l.ends_with(b"\n")) {
            (Some(p), true) => parents.push(p),
            _ => return Err("a commit's parent id is malformed".into()),
        }
        rest.next();
    }
    for l in rest {
        if l.starts_with(TREE) {
            return Err("a commit names more than one tree".into());
        }
        if l.starts_with(PARENT) {
            return Err("a commit names a parent out of its place, which git does not read as one".into());
        }
    }
    Ok(Header { tree, parents })
}

#[cfg(test)]
mod tests {
    use super::*;

    const T1: &str = "1111111111111111111111111111111111111111";
    const T2: &str = "2222222222222222222222222222222222222222";
    const P1: &str = "3333333333333333333333333333333333333333";
    const P2: &str = "4444444444444444444444444444444444444444";

    fn id(hex: &str) -> [u8; 20] {
        let mut id = [0u8; 20];
        hex::decode_to_slice(hex, &mut id).unwrap();
        id
    }

    #[test]
    fn git_s_reading() {
        let c = format!("tree {T1}\nparent {P1}\nparent {P2}\nauthor a <a@a> 0 +0000\ncommitter a <a@a> 0 +0000\ngpgsig -----BEGIN-----\n tree {T2}\n parent {P2}\n -----END-----\n\nparent {P2}\ntree {T2}\n");
        assert_eq!(parse(c.as_bytes()), Ok(Header { tree: id(T1), parents: vec![id(P1), id(P2)] }));
        // A root commit, with no message, and with no newline after the
        // header's last line but the tree's.
        assert_eq!(parse(format!("tree {T1}\n").as_bytes()), Ok(Header { tree: id(T1), parents: vec![] }));
        assert_eq!(parse(format!("tree {T1}\nauthor a").as_bytes()).map(|h| h.parents.len()), Ok(0));
    }

    #[test]
    fn one_reading_or_none() {
        for (what, c, says) in [
            ("a second tree", format!("tree {T1}\nauthor a <a@a> 0 +0000\ntree {T2}\n\nm\n"), "more than one tree"),
            ("a tree after the parents", format!("tree {T1}\nparent {P1}\ntree {T2}\n\nm\n"), "more than one tree"),
            ("a parent after the author", format!("tree {T1}\nparent {P1}\nauthor a\nparent {P2}\n\nm\n"), "out of its place"),
            ("a parent first", format!("parent {P1}\ntree {T1}\n\nm\n"), "does not start with its tree"),
            ("no tree", "author a\n\nm\n".to_string(), "does not start with its tree"),
            ("empty", String::new(), "does not start with its tree"),
            ("capitals", format!("tree {}\n\nm\n", T1.replace('1', "A")), "tree id is malformed"),
            ("more after the id", format!("tree {T1} \n\nm\n"), "tree id is malformed"),
            ("a short id", format!("tree {}\n\nm\n", &T1[..39]), "tree id is malformed"),
            ("no newline after the tree", format!("tree {T1}"), "tree id is malformed"),
            ("a malformed parent", format!("tree {T1}\nparent {}\n\nm\n", &P1[..39]), "parent id is malformed"),
            ("no newline after a parent", format!("tree {T1}\nparent {P1}"), "parent id is malformed"),
            ("a carriage return", format!("tree {T1}\r\n\nm\n"), "tree id is malformed"),
        ] {
            let e = parse(c.as_bytes()).unwrap_err();
            assert!(e.contains(says), "{what}: {e}");
        }
    }
}
