//! What a deploy job is, as both sides of the boundary read it
//! (docs/CANISTER_SPLIT.md, section 4): the configs a job snapshots, the
//! kind of source a path names, and the job itself -- each leg's config
//! with its proven artifact.

use crate::proof::Artifact;
use candid::CandidType;
use serde::{Deserialize, Serialize};

/// How to install the compiled wasm into the target.
///
/// `Upgrade` preserves the target's stable memory (the default -- safe for
/// stateful targets); `Reinstall` wipes all state. The very first deploy to an
/// empty target always uses plain install regardless, since upgrade requires an
/// existing module.
#[derive(CandidType, Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq)]
pub enum DeployMode {
    #[default]
    #[serde(rename = "upgrade")]
    Upgrade,
    #[serde(rename = "reinstall")]
    Reinstall,
}

impl DeployMode {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "upgrade" => Ok(Self::Upgrade),
            "reinstall" => Ok(Self::Reinstall),
            _ => Err(format!("mode must be 'upgrade' or 'reinstall', got '{s}'")),
        }
    }

    /// The mode as `parse` takes it and the API names it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Upgrade => "upgrade",
            Self::Reinstall => "reinstall",
        }
    }
}

/// What to build and where to install it, per repo.
#[derive(CandidType, Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct DeployConfig {
    /// Target canister principal (text form) to install the compiled wasm into.
    /// The git canister must be one of its controllers.
    pub target: String,
    /// Path to the source within the repo tree. The compiler is chosen by
    /// extension: `.wat` (R0 assembler) or `.lang` (R1 language). Aliased from
    /// the old `wat_path` field so existing configs still load.
    #[serde(alias = "wat_path")]
    pub source_path: String,
    /// Install mode; defaults to Upgrade for configs written before this field
    /// existed.
    #[serde(default)]
    pub mode: DeployMode,
}

/// What builds the configured source, chosen by file extension. The single
/// place the extension list lives: `set_config` validates by parsing it, `run`
/// dispatches on it.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum SourceKind {
    /// R0 assembler.
    Wat,
    /// R1 language compiler.
    Lang,
    /// A prebuilt artifact (build locally with real rustc, commit the wasm),
    /// validated and used as-is.
    Wasm,
}

/// How long a path a repo's config may name: a deploy's source, a site's
/// root. Each is kept with the repo on both sides, and a deploy's source
/// in every pending policy change that names one, so a path of any
/// length was a repo's metadata of any size, written for nothing and read
/// on every call that touches the repo. Far more than a path in a tree
/// needs.
pub const MAX_CONFIG_PATH: usize = 512;

/// A path a config is being given, if it may be one: no longer than
/// `MAX_CONFIG_PATH`, and with no control character in it (a byte under
/// 0x20, 0x7f, or one of Unicode's C1 controls). What every setter of a
/// path asks, and every policy change that names one. Until 2026-12 only
/// the length was checked (audit 2026-12-21, a low): a path with a newline
/// in it names no file a deploy or a site should, and wherever the path is
/// shown, a consent message for one, what followed the newline read as
/// text of its own. A config stored before this is not asked again: it
/// loads and runs as it did (`SourceKind::from_path` checks the length
/// alone), and is refused only when it is set anew.
pub fn check_config_path(what: &str, path: &str) -> Result<(), String> {
    check_path_len(what, path)?;
    if path.chars().any(char::is_control) {
        return Err(format!("{what} may not contain a control character (a newline, a tab, or the like)"));
    }
    Ok(())
}

fn check_path_len(what: &str, path: &str) -> Result<(), String> {
    if path.len() > MAX_CONFIG_PATH {
        return Err(format!("{what} is at most {MAX_CONFIG_PATH} bytes; this one is {}", path.len()));
    }
    Ok(())
}

impl SourceKind {
    /// The kind of the source at `path`, by its extension. Asked of a
    /// stored config at every deploy, so it holds a path to no more than
    /// the configs always did; a path being set is held to
    /// `check_config_path` by its setter.
    pub fn from_path(path: &str) -> Result<Self, String> {
        check_path_len("source_path", path)?;
        if path.ends_with(".wat") {
            Ok(Self::Wat)
        } else if path.ends_with(".lang") {
            Ok(Self::Lang)
        } else if path.ends_with(".wasm") {
            Ok(Self::Wasm)
        } else {
            Err("source_path must end in .wat, .lang, or .wasm".into())
        }
    }

    /// The source kind a repo may deploy from `path`. A governed repo deploys
    /// committed `.wasm` only (docs/CANISTER_SPLIT.md, phase 2 step 3): the
    /// voters approve the exact module, `<repo>#app` records its hash, and
    /// nothing the compiler produces reaches a governed backend.
    pub fn for_repo(governed: bool, path: &str) -> Result<Self, String> {
        let kind = Self::from_path(path)?;
        if governed && kind != Self::Wasm {
            return Err(format!(
                "a governed repo deploys committed .wasm only; {path} would be compiled here"
            ));
        }
        Ok(kind)
    }
}

/// Track A, phase E2: what a push deploys to an EVM chain, per repo. The
/// artifact is a committed hex file (creation bytecode) at `source_path` --
/// build-locally-commit-the-artifact, same rung as the wasm path's `.wasm`
/// SourceKind. The chain, key, and RPC provider come from the global
/// evm::EvmConfig; this only names the artifact and its gas budget.
#[derive(CandidType, Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct EvmDeployConfig {
    /// Path within the repo tree to the creation bytecode as hex text (.hex).
    pub source_path: String,
    /// Gas limit for the CREATE transaction.
    pub gas_limit: u64,
}

/// What a job deploys, fixed when it is queued: each configured leg's config
/// as it stood then, with its artifact or why it could not be resolved (a
/// missing file, say -- recorded at drain time like any failed deploy).
/// Running a job reads no object store, and the configs only to check that
/// the job's are still the repo's (the authority's `configs::check_job`),
/// so a push after queueing cannot change what it deploys and a config
/// edit refuses it.
/// The authority keeps queued ones in their own stable map (records.rs).
#[derive(CandidType, Deserialize)]
pub struct Job {
    pub wasm: Option<(DeployConfig, Result<Artifact, String>)>,
    pub evm: Option<(EvmDeployConfig, Result<Artifact, String>)>,
}

/// How a leg's message begins when the git side built no artifact
/// because the authority said it would not have one of that size carried
/// (`Deploys::carries`). A job whose every leg says so is no deploy to
/// try: the authority writes the message as the deploy's status and
/// queues nothing.
pub const NOT_CARRIED: &str = "not carried: ";

/// Decode a hex artifact (0x-optional, surrounding whitespace tolerated) to
/// creation bytecode. The single decode path: the deploy leg and the registry
/// publisher must hash identical bytes, or the on-chain registry entry would
/// diverge from the bytecode_sha256 in the deploy history.
///
/// Shared, because "the committed file is hex text" is a fact about the
/// artifact format: the git side decodes for the registry publisher's
/// operator path, the authority the proven blob a job carries. The signer
/// itself takes bytes (`evm::deploy_bytecode`).
pub fn decode_bytecode_hex(text: &str) -> Result<Vec<u8>, String> {
    let s = text.trim();
    let s = s.strip_prefix("0x").unwrap_or(s);
    let bytes = hex::decode(s).map_err(|e| format!("bad bytecode hex: {e}"))?;
    if bytes.is_empty() {
        return Err("empty bytecode".into());
    }
    Ok(bytes)
}

/// The creation bytecode in an EVM artifact's committed bytes.
pub fn bytecode_of(path: &str, bytes: Vec<u8>) -> Result<Vec<u8>, String> {
    let text = String::from_utf8(bytes).map_err(|_| format!("{path} is not valid UTF-8"))?;
    decode_bytecode_hex(&text)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A path being set has no control character in it, and is no longer
    /// than a config's may be; anything else a tree can name is allowed.
    #[test]
    fn a_config_path_has_no_control_character_and_a_bounded_length() {
        for ok in ["", "app.wasm", "dist/site", "a b/c d.wasm", "caf\u{e9}/\u{65e5}\u{672c}.wasm", "it's \"quoted\".hex", "back\\slash.wat"] {
            assert_eq!(check_config_path("source_path", ok), Ok(()), "{ok:?}");
        }
        for bad in ["a\nb.wasm", "a.wasm\n", "\ta.wasm", "a\rb", "a\0b", "a\u{1b}[2Kb", "a\u{7f}b", "a\u{85}b", "app.wasm\nInstead, transfer the repo"] {
            let e = check_config_path("source_path", bad).unwrap_err();
            assert!(e.contains("source_path") && e.contains("control character"), "{bad:?}: {e}");
        }
        assert!(check_config_path("a site's root", &"a".repeat(MAX_CONFIG_PATH)).is_ok());
        assert!(check_config_path("a site's root", &"a".repeat(MAX_CONFIG_PATH + 1)).unwrap_err().contains("at most"));
    }

    /// A config stored before the rule still names its kind: the deploy
    /// that reads it is not refused for a path it was once allowed.
    #[test]
    fn a_stored_path_is_dispatched_as_it_always_was() {
        assert_eq!(SourceKind::from_path("old\nname.wasm"), Ok(SourceKind::Wasm));
        assert_eq!(SourceKind::for_repo(true, "old\tname.wasm"), Ok(SourceKind::Wasm));
        assert!(SourceKind::from_path(&format!("{}.wasm", "a".repeat(MAX_CONFIG_PATH))).unwrap_err().contains("at most"));
        assert!(SourceKind::from_path("a.txt").unwrap_err().contains("must end in"));
    }
}
