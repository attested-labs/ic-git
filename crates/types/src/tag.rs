//! An annotated tag's object, as git reads it, and one reading only.
//!
//! git takes a tag's object from its first line, `object <id>`, the kind
//! of object from the second, `type <kind>`, and the tag's name from the
//! third, `tag <name>`; a `tagger` line may follow, then an empty line
//! and the message, which is free text (a signature is part of it). An
//! `object` line anywhere else is no object to git. Until 2026-12 there
//! were two readers here: one took the first `object ` line of the
//! header, wherever it stood, and one the first line alone. To the one a
//! tag that began `type commit` and named its object after it pointed at
//! that object, to the other at nothing, and a walk by the one (what a
//! push must bring, what a clone is sent, what a rev peels to) and a walk
//! by the other (what the refs reach) were of two histories.
//!
//! So there is one reading, `target`: the first line, and nothing else.
//! Every reader of a tag reads its object through it, the one that has
//! the tag's whole content in hand and the one that inflates its first
//! bytes alone. And a tag is taken only in git's form, `check`: no push
//! brings one whose first three lines are not these, or whose header has
//! a second `object`, `type` or `tag` line, which a reader elsewhere
//! might take for the first (the git side's pack read and its upload
//! refuse it, as they refuse a commit with a second reading,
//! `commit::parse`). The errors are those git's own reader (`tag.c`) and
//! `fsck` (`missingObject`, `badObjectSha1`, `missingTypeEntry`,
//! `badType`, `missingTagEntry`) stop at. The kind is not held against
//! the object's own: `check` reads nothing but its argument, and the
//! readers here follow an object by the type it is stored as, whatever a
//! tag says of it.
//!
//! A tag stored before the check may not have git's form. It is read by
//! `target` like any other: the object on its first line, if that is an
//! object line, whatever follows; or it names no object, and is an
//! object that leads nowhere.
//!
//! Pure: it reads nothing but its argument.

pub const OBJECT: &[u8] = b"object ";
pub const TYPE: &[u8] = b"type ";
pub const TAG: &[u8] = b"tag ";

/// The kinds of object a tag may say it names.
pub const KINDS: [&[u8]; 4] = [b"commit", b"tree", b"blob", b"tag"];

/// The length of a tag's first line: `object `, 40 hex digits, a newline.
/// A reader with this much of a tag's content has its object.
pub const OBJECT_LINE: usize = 48;

/// What a tag in git's form says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header<'a> {
    pub object: [u8; 20],
    /// The kind of object it says that is: one of `KINDS`.
    pub kind: &'a [u8],
    pub name: &'a [u8],
}

/// The object a tag names: the id on its first line, when that line is
/// `object `, 40 lowercase hex digits and a newline. The one reading of a
/// tag's object, for a tag in git's form and for one stored before the
/// form was asked. `content` is the tag's content or any beginning of it
/// of `OBJECT_LINE` bytes or more.
pub fn target(content: &[u8]) -> Option<[u8; 20]> {
    let line = content.get(..OBJECT_LINE)?;
    match line[OBJECT_LINE - 1] {
        b'\n' => crate::commit::id_line(&line[..OBJECT_LINE - 1], OBJECT),
        _ => None,
    }
}

/// Is `content` a tag as git writes one? What it says, or what is not in
/// git's form: the refusal a push is given. The object is `target`'s.
pub fn check(content: &[u8]) -> Result<Header<'_>, String> {
    // The header: up to the first empty line. Each line keeps its
    // newline, so one that ends the object without one is told apart.
    let mut lines = content.split_inclusive(|&b| b == b'\n').take_while(|l| *l != &b"\n"[..]);
    if !lines.next().unwrap_or_default().starts_with(OBJECT) {
        return Err("a tag does not start with its object".into());
    }
    let object = target(content).ok_or("a tag's object id is malformed")?;
    let kind = match lines.next().and_then(|l| l.strip_prefix(TYPE)) {
        Some(kind) => kind.strip_suffix(b"\n").unwrap_or(kind),
        None => return Err("a tag does not name its object's type after its object".into()),
    };
    if !KINDS.contains(&kind) {
        let shown: String = String::from_utf8_lossy(kind).chars().take(80).collect();
        return Err(format!("a tag's type is '{shown}', which is no type of object"));
    }
    let name = match lines.next().and_then(|l| l.strip_prefix(TAG)).map(|name| name.strip_suffix(b"\n")) {
        Some(Some(name)) => name,
        Some(None) => return Err("a tag's name does not end its line".into()),
        None => return Err("a tag does not give its name after its object's type".into()),
    };
    for l in lines {
        if l.starts_with(OBJECT) {
            return Err("a tag names more than one object".into());
        }
        if l.starts_with(TYPE) {
            return Err("a tag names more than one type".into());
        }
        if l.starts_with(TAG) {
            return Err("a tag gives more than one name".into());
        }
    }
    Ok(Header { object, kind, name })
}

#[cfg(test)]
mod tests {
    use super::*;

    const O1: &str = "1111111111111111111111111111111111111111";
    const O2: &str = "2222222222222222222222222222222222222222";

    fn id(hex: &str) -> [u8; 20] {
        let mut id = [0u8; 20];
        hex::decode_to_slice(hex, &mut id).unwrap();
        id
    }

    /// Tags git 2.50 made (`git tag -a`, `git tag -s` with an SSH key,
    /// `git cat-file tag`): one with a message, and a signed one whose
    /// message holds lines that would be a header's. What follows the
    /// empty line is free text.
    #[test]
    fn tags_git_writes_are_taken() {
        let annotated = "object db4c2b0ce4759d49af2b6963f374c426cdc73d98\ntype commit\ntag v1\ntagger t <t@example.com> 1798657778 -0500\n\nrelease one\n";
        let object = id("db4c2b0ce4759d49af2b6963f374c426cdc73d98");
        assert_eq!(check(annotated.as_bytes()), Ok(Header { object, kind: b"commit", name: b"v1" }));
        let signed = concat!(
            "object db4c2b0ce4759d49af2b6963f374c426cdc73d98\n",
            "type commit\n",
            "tag v2\n",
            "tagger t <t@example.com> 1798657778 -0500\n",
            "\n",
            "signed\n",
            "\n",
            "object 1111111111111111111111111111111111111111\n",
            "type tree\n",
            "-----BEGIN SSH SIGNATURE-----\n",
            "U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgM9+JaRq3OUrdGflUDPuG3UX4qx\n",
            "l2V6Xr3HLpl7bqhVgAAAADZ2l0AAAAAAAAAAZzaGE1MTIAAABTAAAAC3NzaC1lZDI1NTE5\n",
            "AAAAQPXV7+motpIWWS6EIejFTJ9z0Vu6n8Gd51FDw9z4oPO0Z7ulyvRnxNZpLCIvjBs5EP\n",
            "lKADeUWfWjb552tASWOQk=\n",
            "-----END SSH SIGNATURE-----\n",
        );
        assert_eq!(check(signed.as_bytes()), Ok(Header { object, kind: b"commit", name: b"v2" }));
        assert_eq!(target(signed.as_bytes()), Some(object));
        // A PGP signature is the message's last lines likewise.
        let pgp = format!("object {O1}\ntype commit\ntag v3\ntagger t <t@example.com> 0 +0000\n\nm\n-----BEGIN PGP SIGNATURE-----\n\niQEzBAABCAAdFiEE\n=abcd\n-----END PGP SIGNATURE-----\n");
        assert_eq!(check(pgp.as_bytes()).map(|h| h.object), Ok(id(O1)));
        // A tag of each kind of object; one with no tagger (git wrote
        // none before 2005-07), with no message, and with a name of any
        // bytes or none.
        for kind in ["commit", "tree", "blob", "tag"] {
            assert_eq!(check(format!("object {O1}\ntype {kind}\ntag n\n\nm\n").as_bytes()).map(|h| h.kind.to_vec()), Ok(kind.as_bytes().to_vec()));
        }
        assert_eq!(check(format!("object {O1}\ntype commit\ntag v\n").as_bytes()).map(|h| h.name.to_vec()), Ok(b"v".to_vec()));
        assert_eq!(check(format!("object {O1}\ntype commit\ntag \n\n").as_bytes()).map(|h| h.name.to_vec()), Ok(Vec::new()));
        assert!(check(format!("object {O1}\ntype commit\ntag caf\u{e9} 1/2\ntagger x\nother header\n continued\n\n").as_bytes()).is_ok());
    }

    #[test]
    fn one_reading_or_none() {
        for (what, t, says) in [
            ("an object that is not first", format!("type commit\nobject {O1}\ntag v\n\nm\n"), "does not start with its object"),
            ("an object after the tagger", format!("tag v\ntagger x\nobject {O1}\ntype commit\n\nm\n"), "does not start with its object"),
            ("no object", "type commit\ntag v\n\nm\n".to_string(), "does not start with its object"),
            ("empty", String::new(), "does not start with its object"),
            ("a message alone", format!("\nobject {O1}\ntype commit\ntag v\n"), "does not start with its object"),
            ("two objects", format!("object {O1}\ntype commit\ntag v\nobject {O2}\n\nm\n"), "more than one object"),
            ("two objects, one after the other", format!("object {O1}\nobject {O2}\ntype commit\ntag v\n\nm\n"), "does not name its object's type"),
            ("the same object twice", format!("object {O1}\ntype commit\ntag v\ntagger x\nobject {O1}\n"), "more than one object"),
            ("a short id", format!("object {}\ntype commit\ntag v\n\nm\n", &O1[..39]), "object id is malformed"),
            ("a long id", format!("object {O1}1\ntype commit\ntag v\n\nm\n"), "object id is malformed"),
            ("an id that is not hex", format!("object {}\ntype commit\ntag v\n\nm\n", O1.replace('1', "g")), "object id is malformed"),
            ("capitals", format!("object {}\ntype commit\ntag v\n\nm\n", O1.replace('1', "A")), "object id is malformed"),
            ("more after the id", format!("object {O1} \ntype commit\ntag v\n\nm\n"), "object id is malformed"),
            ("a carriage return", format!("object {O1}\r\ntype commit\ntag v\n\nm\n"), "object id is malformed"),
            ("no newline after the id", format!("object {O1}"), "object id is malformed"),
            ("no type", format!("object {O1}\ntag v\n\nm\n"), "does not name its object's type"),
            ("no type and no name", format!("object {O1}\n"), "does not name its object's type"),
            ("the type after the name", format!("object {O1}\ntag v\ntype commit\n\nm\n"), "does not name its object's type"),
            ("the type in the message", format!("object {O1}\n\ntype commit\ntag v\n"), "does not name its object's type"),
            ("a type git has not", format!("object {O1}\ntype branch\ntag v\n\nm\n"), "'branch', which is no type of object"),
            ("a type with more after it", format!("object {O1}\ntype commit \ntag v\n\nm\n"), "which is no type of object"),
            ("an empty type", format!("object {O1}\ntype \ntag v\n\nm\n"), "which is no type of object"),
            ("two types", format!("object {O1}\ntype commit\ntag v\ntype tree\n\nm\n"), "more than one type"),
            ("no name", format!("object {O1}\ntype commit\n\nm\n"), "does not give its name"),
            ("no name, a tagger", format!("object {O1}\ntype commit\ntagger x\n\nm\n"), "does not give its name"),
            ("a name that does not end", format!("object {O1}\ntype commit\ntag v"), "name does not end its line"),
            ("two names", format!("object {O1}\ntype commit\ntag v\ntagger x\ntag w\n\nm\n"), "more than one name"),
        ] {
            let e = check(t.as_bytes()).unwrap_err();
            assert!(e.contains(says), "{what}: {e}");
        }
    }

    /// The object is the first line's, in a tag in git's form and in one
    /// that is not: what `check` takes names the object `target` reads,
    /// and what it refuses is read the same way by every reader.
    #[test]
    fn the_object_is_the_first_lines() {
        let well = format!("object {O1}\ntype commit\ntag v\n\nobject {O2}\n");
        assert_eq!(check(well.as_bytes()).map(|h| h.object).ok(), target(well.as_bytes()));
        assert_eq!(target(well.as_bytes()), Some(id(O1)));
        // The first line alone is enough of it.
        assert_eq!(target(&well.as_bytes()[..OBJECT_LINE]), Some(id(O1)));
        assert_eq!(target(&well.as_bytes()[..OBJECT_LINE - 1]), None);
        // Not in git's form, with an object line first: that object.
        for t in [format!("object {O1}\n"), format!("object {O1}\ntype commit\ntag v\nobject {O2}\n"), format!("object {O1}\nobject {O2}\n")] {
            assert!(check(t.as_bytes()).is_err());
            assert_eq!(target(t.as_bytes()), Some(id(O1)), "{t}");
        }
        // With none first: no object, wherever else one is named.
        for t in [format!("type commit\nobject {O1}\ntag v\n"), format!("object {O1} \n"), format!("object {}\n", O1.replace('1', "A")), format!(" object {O1}\n"), String::new()] {
            assert!(check(t.as_bytes()).is_err());
            assert_eq!(target(t.as_bytes()), None, "{t}");
        }
    }
}
