//! A tree's entries, as git writes them, and one reading only.
//!
//! A tree is a list of `<mode> <name>\0<20-byte id>`, and git writes one
//! in one way: each name once, the entries in its order, each mode one of
//! the few it has. A tree that is not so has more than one reading. With a
//! name twice, a reader that keeps a map takes the last entry of the name
//! (the diff a reviewer reads, and git's own checkout), and one that
//! searches takes the first (the site, its certified answers, the blob
//! API): until 2026-12 a writer could push a commit whose diff showed no
//! change to a page and whose site, once approved, served another file
//! under it. A directory's mode spelled `040000` was a directory to the
//! diff and a file to the site.
//!
//! So a tree has git's form or is not taken: no push brings one that has
//! not (the git side's pack read and its upload refuse it, as they refuse
//! a commit with a second reading, `commit::parse`). These are the errors
//! of git's own `fsck` that change what a tree says: a malformed entry, a
//! mode git does not write (`badFilemode`, `zeroPaddedFilemode`), an empty
//! name or one with a slash (`emptyName`, `fullPathname`), a name twice
//! (`duplicateEntries`), entries out of order (`treeNotSorted`). The hosts
//! that check pushes refuse the same. What a checkout must be kept from
//! (`.git`, `..`) is git's to refuse where it checks out, and is not
//! asked here.
//!
//! Pure: it reads nothing but its argument.

/// The modes git writes: a directory, a file, an executable, a symlink, a
/// submodule; and `100664`, which git wrote before 2005-12 and still
/// reads.
pub const MODES: [&[u8]; 6] = [b"40000", b"100644", b"100755", b"120000", b"160000", b"100664"];

/// A directory's mode.
pub const DIR: &[u8] = b"40000";

/// One entry of a tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry<'a> {
    pub mode: &'a [u8],
    pub name: &'a [u8],
    pub oid: [u8; 20],
}

/// The first entry of `rest`, and what follows it: `Err` for bytes that
/// are no entry.
fn entry(rest: &[u8]) -> Result<(Entry<'_>, &[u8]), String> {
    let space = rest.iter().position(|&b| b == b' ').ok_or("a tree entry has no mode")?;
    let nul = rest[space..].iter().position(|&b| b == 0).ok_or("a tree entry's name does not end")? + space;
    let oid: [u8; 20] = rest.get(nul + 1..nul + 21).ok_or("a tree entry's id is cut short")?.try_into().unwrap();
    Ok((Entry { mode: &rest[..space], name: &rest[space + 1..nul], oid }, &rest[nul + 21..]))
}

/// Where an entry sorts: by its name, a directory's as if a slash ended
/// it (git's `base_name_compare`). A name holds no NUL, so the bytes
/// compare as git's do.
fn before(a: &Entry, b: &Entry) -> bool {
    let key = |e: &Entry| e.name.iter().copied().chain((e.mode == DIR).then_some(b'/')).collect::<Vec<u8>>();
    // Compared without building either key when the names already differ
    // before one ends, which is nearly always.
    let n = a.name.len().min(b.name.len());
    match a.name[..n].cmp(&b.name[..n]) {
        std::cmp::Ordering::Less => true,
        std::cmp::Ordering::Greater => false,
        std::cmp::Ordering::Equal => key(a) < key(b),
    }
}

/// Is `content` a tree as git writes one? `Err` says what is not: the
/// refusal a push is given.
pub fn check(content: &[u8]) -> Result<(), String> {
    let shown = |name: &[u8]| String::from_utf8_lossy(name).chars().take(80).collect::<String>();
    let mut rest = content;
    let mut prev: Option<Entry> = None;
    // The files whose names begin the name being read: one of them is a
    // name a directory after it could repeat. In git's order a file `a`
    // and a directory `a` are not next to each other (`a`, `a.b`, `a/`),
    // and everything between them begins with `a`, so the files that are
    // no beginning of the current name are dropped, and the stack is as
    // deep as names nest by prefix.
    let mut files: Vec<&[u8]> = Vec::new();
    while !rest.is_empty() {
        let (e, after) = entry(rest)?;
        rest = after;
        if !MODES.contains(&e.mode) {
            return Err(format!("the mode of '{}' is {:?}, which git does not write", shown(e.name), String::from_utf8_lossy(e.mode)));
        }
        if e.name.is_empty() {
            return Err("an entry has no name".into());
        }
        if e.name.contains(&b'/') {
            return Err(format!("the name '{}' has a slash in it", shown(e.name)));
        }
        if let Some(p) = &prev {
            if p.name == e.name {
                return Err(format!("it names '{}' twice", shown(e.name)));
            }
            if !before(p, &e) {
                return Err(format!("'{}' is out of git's order after '{}'", shown(e.name), shown(p.name)));
            }
        }
        while files.last().is_some_and(|f| !e.name.starts_with(f)) {
            files.pop();
        }
        if files.last() == Some(&e.name) {
            return Err(format!("it names '{}' twice", shown(e.name)));
        }
        if e.mode != DIR {
            files.push(e.name);
        }
        prev = Some(e);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (mode, name) in entries {
            out.extend_from_slice(mode.as_bytes());
            out.push(b' ');
            out.extend_from_slice(name);
            out.push(0);
            out.extend_from_slice(&[7; 20]);
        }
        out
    }

    #[test]
    fn a_tree_git_writes_is_taken() {
        assert_eq!(check(b""), Ok(()));
        // git's order: a directory sorts as if a slash ended its name.
        let t = tree(&[
            ("100644", b".gitignore"),
            ("100755", b"a-b"),
            ("120000", b"a.txt"),
            ("40000", b"a"),
            ("100664", b"a0"),
            ("160000", b"sub"),
            ("40000", b"z"),
        ]);
        assert_eq!(check(&t), Ok(()));
        // A name of any bytes but NUL and the slash.
        assert_eq!(check(&tree(&[("100644", b"\x01"), ("100644", b"caf\xc3\xa9"), ("100644", b"\xff")])), Ok(()));
    }

    #[test]
    fn a_name_twice_is_refused() {
        // Next to each other, the page of the 2026-12 audit: a reader of
        // the first and a reader of the last would differ.
        let e = check(&tree(&[("100644", b"index.html"), ("100644", b"index.html")])).unwrap_err();
        assert_eq!(e, "it names 'index.html' twice");
        // A file and a directory of one name are not neighbours in git's
        // order, with or without entries between them.
        assert_eq!(check(&tree(&[("100644", b"a"), ("40000", b"a")])).unwrap_err(), "it names 'a' twice");
        assert_eq!(check(&tree(&[("100644", b"a"), ("100644", b"a.b"), ("40000", b"a")])).unwrap_err(), "it names 'a' twice");
        assert_eq!(check(&tree(&[("100644", b"a"), ("100644", b"a!"), ("100644", b"a!!"), ("40000", b"a!")])).unwrap_err(), "it names 'a!' twice");
        // Two directories, and a directory before a file, are out of order
        // or adjacent, and refused either way.
        assert!(check(&tree(&[("40000", b"a"), ("40000", b"a")])).is_err());
        assert!(check(&tree(&[("40000", b"a"), ("100644", b"a")])).is_err());
    }

    #[test]
    fn entries_out_of_order_are_refused() {
        assert_eq!(check(&tree(&[("100644", b"b"), ("100644", b"a")])).unwrap_err(), "'a' is out of git's order after 'b'");
        // A directory `a` comes after `a.txt`, and before `a0`.
        assert!(check(&tree(&[("40000", b"a"), ("100644", b"a.txt")])).is_err());
        assert!(check(&tree(&[("100644", b"a0"), ("40000", b"a")])).is_err());
        assert_eq!(check(&tree(&[("100644", b"a.txt"), ("40000", b"a"), ("100644", b"a0")])), Ok(()));
        // A file `a` comes before `a.txt`.
        assert!(check(&tree(&[("100644", b"a.txt"), ("100644", b"a")])).is_err());
    }

    #[test]
    fn a_mode_git_does_not_write_is_refused() {
        for mode in ["040000", "0100644", "100600", "644", "", "40000x", "1006448", "16000"] {
            let e = check(&tree(&[(mode, b"x")])).unwrap_err();
            assert!(e.contains("which git does not write"), "{mode}: {e}");
        }
    }

    #[test]
    fn a_malformed_entry_is_refused() {
        assert_eq!(check(&tree(&[("100644", b"")])).unwrap_err(), "an entry has no name");
        assert_eq!(check(&tree(&[("100644", b"a/b")])).unwrap_err(), "the name 'a/b' has a slash in it");
        let whole = tree(&[("100644", b"a")]);
        for cut in 1..whole.len() {
            assert!(check(&whole[..cut]).is_err(), "cut at {cut}");
        }
        let mut trailing = whole.clone();
        trailing.push(b'1');
        assert!(check(&trailing).is_err());
    }

    /// Every small tree over a few names, each as a file or a directory,
    /// in every order with repeats: taken exactly when its names are all
    /// different and it is in git's order, as a sort by git's key says.
    #[test]
    fn it_agrees_with_a_sort_and_a_set_on_every_small_tree() {
        let names: [&[u8]; 6] = [b"a", b"a!", b"a.b", b"a0", b"ab", b"b"];
        let kinds = ["100644", "40000"];
        let all: Vec<(&str, &[u8])> = names.iter().flat_map(|n| kinds.iter().map(move |k| (*k, *n))).collect();
        let key = |(mode, name): &(&str, &[u8])| {
            let mut k = name.to_vec();
            if *mode == "40000" {
                k.push(b'/');
            }
            k
        };
        let mut taken = 0;
        for len in 0..=3usize {
            let mut idx = vec![0usize; len];
            loop {
                let entries: Vec<(&str, &[u8])> = idx.iter().map(|&i| all[i]).collect();
                let sorted = entries.windows(2).all(|w| key(&w[0]) < key(&w[1]));
                let distinct = entries.iter().map(|e| e.1).collect::<std::collections::BTreeSet<_>>().len() == entries.len();
                assert_eq!(check(&tree(&entries)).is_ok(), sorted && distinct, "{entries:?}");
                taken += usize::from(sorted && distinct);
                // The next tuple, as an odometer.
                let Some(pos) = idx.iter().rposition(|&i| i + 1 < all.len()) else { break };
                idx[pos] += 1;
                idx[pos + 1..].iter_mut().for_each(|i| *i = 0);
            }
        }
        assert!(taken > 50, "{taken}");
    }
}
