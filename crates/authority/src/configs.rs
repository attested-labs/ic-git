//! Each repo's deploy configs: the wasm target, source and install mode,
//! and the EVM source and gas limit (docs/CANISTER_SPLIT.md, phase 3 step
//! 6). The authority owns them because a config names where a deploy
//! goes: the queue installs into `target`, and this canister controls
//! every app canister. A job built by the git side carries its configs as
//! the git side saw them; the queue runs it only when they are these
//! (`check_job`), so a job cannot name a canister the repo did not
//! choose, another tenant's app canister included.
//!
//! Every setter goes through here: `set_wasm_deploy`, `set_deploy_mode`,
//! `set_evm_deploy`, and an applied `WasmDeploy` or `DeployMode` policy
//! change. Each one also writes the git side's mirror, which tells it which
//! paths a job proves.

use crate::deploy::{DeployConfig, DeployMode, EvmDeployConfig, Job, SourceKind};
use crate::mirrors::Mirror;
use candid::Principal;
use ic_git_types::git_side::DeployConfigs;

// The META keys these configs have always had, so nothing migrates.
const WASM_PREFIX: &str = "deploy:";
const EVM_PREFIX: &str = "deploy_evm:";

fn wasm_key(repo: &str) -> String {
    format!("{WASM_PREFIX}{repo}")
}

fn evm_key(repo: &str) -> String {
    format!("{EVM_PREFIX}{repo}")
}

pub fn get_wasm(repo: &str) -> Option<DeployConfig> {
    crate::kv::get_json(&wasm_key(repo))
}

pub fn get_evm(repo: &str) -> Option<EvmDeployConfig> {
    crate::kv::get_json(&evm_key(repo))
}

/// Both of a repo's configs.
pub fn get(repo: &str) -> DeployConfigs {
    DeployConfigs {
        wasm: get_wasm(repo),
        evm: get_evm(repo),
    }
}

/// Set (or replace) a repo's wasm deploy config, keeping any install mode
/// chosen before. A governed repo deploys committed `.wasm` only
/// (`SourceKind::for_repo`).
pub async fn set_wasm(repo: &str, target: String, source_path: String) -> Result<(), String> {
    if !crate::tenancy::repo_exists(repo) {
        return Err(format!("no such repo: {repo}"));
    }
    Principal::from_text(&target).map_err(|e| format!("bad target principal: {e}"))?;
    ic_git_types::deploy::check_config_path("source_path", &source_path)?;
    SourceKind::for_repo(crate::tenancy::is_governed(repo), &source_path)?;
    let mode = get_wasm(repo).map(|c| c.mode).unwrap_or_default();
    crate::kv::set_json(
        &wasm_key(repo),
        &DeployConfig {
            target,
            source_path,
            mode,
        },
    );
    mirror(repo).await;
    Ok(())
}

/// Change a repo's install mode (upgrade or reinstall), leaving the rest
/// of its wasm config alone.
pub async fn set_mode(repo: &str, mode: DeployMode) -> Result<(), String> {
    let mut cfg = get_wasm(repo).ok_or("no deploy config for repo")?;
    cfg.mode = mode;
    crate::kv::set_json(&wasm_key(repo), &cfg);
    mirror(repo).await;
    Ok(())
}

/// What an EVM deploy config must be, whoever sets it: the owner
/// (`set_evm`) or a vote (`PolicyChange::EvmDeploy`, checked before any
/// ballot is taken on it).
pub fn check_evm(source_path: &str, gas_limit: u64) -> Result<(), String> {
    ic_git_types::deploy::check_config_path("source_path", source_path)?;
    if !source_path.ends_with(".hex") {
        return Err("source_path must end in .hex (creation bytecode as hex text)".into());
    }
    crate::evm::require_deploy_target(gas_limit)
}

/// Set (or replace) a repo's EVM deploy config. Refused when this canister
/// could not deploy with `gas_limit` at all (`evm::require_deploy_target`):
/// a misconfiguration better rejected now than found at push time.
pub async fn set_evm(repo: &str, source_path: String, gas_limit: u64) -> Result<(), String> {
    if !crate::tenancy::repo_exists(repo) {
        return Err(format!("no such repo: {repo}"));
    }
    check_evm(&source_path, gas_limit)?;
    crate::kv::set_json(
        &evm_key(repo),
        &EvmDeployConfig {
            source_path,
            gas_limit,
        },
    );
    mirror(repo).await;
    Ok(())
}

/// Write the git side's mirror of the repo's configs (mirrors.rs: marked,
/// then flushed; a write the git side does not answer is retried).
async fn mirror(repo: &str) {
    crate::mirrors::mark(repo, Mirror::DeployConfigs);
    crate::mirrors::flush(repo).await;
}

/// A job, if its configs are the repo's: the git side built it from its
/// mirror, and a job whose configs differ was either built before a config
/// change or is not one the repo chose. Refused with the reason, which the
/// queue records as the deploy's outcome.
pub fn check_job(repo: &str, job: Job) -> Result<Job, String> {
    let own = get(repo);
    let wasm = job.wasm.as_ref().map(|(c, _)| c);
    let evm = job.evm.as_ref().map(|(c, _)| c);
    if wasm == own.wasm.as_ref() && evm == own.evm.as_ref() {
        return Ok(job);
    }
    Err(format!(
        "refused: the job's deploy config is not the repo's ({}); deploy_now deploys the current one",
        describe_difference(wasm, own.wasm.as_ref(), evm, own.evm.as_ref())
    ))
}

fn describe_difference(
    job_wasm: Option<&DeployConfig>,
    own_wasm: Option<&DeployConfig>,
    job_evm: Option<&EvmDeployConfig>,
    own_evm: Option<&EvmDeployConfig>,
) -> String {
    let mut out = Vec::new();
    match (job_wasm, own_wasm) {
        (Some(j), Some(o)) if j != o => out.push(format!(
            "wasm: the job installs {} into {} ({}), the repo's config {} into {} ({})",
            j.source_path,
            j.target,
            j.mode.as_str(),
            o.source_path,
            o.target,
            o.mode.as_str()
        )),
        (Some(j), None) => out.push(format!("wasm: the job installs into {}, the repo has no wasm config", j.target)),
        (None, Some(_)) => out.push("wasm: the job has no wasm leg, the repo's config does".into()),
        _ => {}
    }
    match (job_evm, own_evm) {
        (Some(j), Some(o)) if j != o => out.push(format!(
            "evm: the job deploys {} with gas {}, the repo's config {} with gas {}",
            j.source_path, j.gas_limit, o.source_path, o.gas_limit
        )),
        (Some(_), None) => out.push("evm: the job has an EVM leg, the repo has no EVM config".into()),
        (None, Some(_)) => out.push("evm: the job has no EVM leg, the repo's config does".into()),
        _ => {}
    }
    out.join("; ")
}

#[cfg(test)]
mod tests {
    use super::*;

    // The setters, driven to completion (they await the mirror write, which
    // is ready at once in one canister); these shadow the async ones.
    fn run<F: std::future::Future>(f: F) -> F::Output {
        futures::executor::block_on(f)
    }

    fn set_wasm(repo: &str, target: String, source_path: String) -> Result<(), String> {
        run(super::set_wasm(repo, target, source_path))
    }

    fn set_mode(repo: &str, mode: DeployMode) -> Result<(), String> {
        run(super::set_mode(repo, mode))
    }

    fn set_evm(repo: &str, source_path: String, gas_limit: u64) -> Result<(), String> {
        run(super::set_evm(repo, source_path, gas_limit))
    }

    use crate::store::{self, ObjectType};
    use ic_git_types::proof::Artifact;

    fn app(n: u8) -> String {
        Principal::from_slice(&[n; 10]).to_text()
    }

    /// The security property of phase 3 step 6: a job naming a target the
    /// repo did not configure -- another repo's app canister -- is refused,
    /// whatever the git side put in it.
    #[test]
    fn a_job_naming_another_repos_app_canister_is_refused() {
        crate::tenancy::test_repo("mine");
        crate::tenancy::test_repo("theirs");
        set_wasm("mine", app(1), "app.wasm".into()).unwrap();
        set_wasm("theirs", app(2), "app.wasm".into()).unwrap();
        let artifact = || Ok(Artifact { blob: b"m".to_vec(), proof: Vec::new() });

        let honest = Job { wasm: Some((get_wasm("mine").unwrap(), artifact())), evm: None };
        assert!(check_job("mine", honest).is_ok());

        let forged = Job { wasm: Some((get_wasm("theirs").unwrap(), artifact())), evm: None };
        let e = check_job("mine", forged).err().unwrap();
        assert!(e.starts_with("refused: the job's deploy config is not the repo's"), "{e}");
        assert!(e.contains(&app(2)) && e.contains(&app(1)), "{e}");

        // A leg the repo has no config for is refused too.
        let extra = Job {
            wasm: Some((get_wasm("mine").unwrap(), artifact())),
            evm: Some((EvmDeployConfig { source_path: "c.hex".into(), gas_limit: 1 }, artifact())),
        };
        assert!(check_job("mine", extra).err().unwrap().contains("the repo has no EVM config"));
    }

    /// Every setter writes the git side's mirror, and a job the git side
    /// builds from it passes; one built before a config change does not.
    #[test]
    fn the_mirror_follows_every_setter() {
        crate::tenancy::test_repo("mirrored");
        let a = store::put_object(ObjectType::Blob, b"wasm");
        let mut tree = b"100644 app.wasm\0".to_vec();
        tree.extend_from_slice(a.as_slice());
        let tree = store::put_object(ObjectType::Tree, &tree);
        let commit = store::put_object(ObjectType::Commit, format!("tree {}\n\nc\n", store::oid_hex(&tree)).as_bytes());

        set_wasm("mirrored", app(3), "app.wasm".into()).unwrap();
        assert_eq!(crate::jobs::get_config("mirrored"), get_wasm("mirrored"));
        let queued = || crate::jobs::resolve("mirrored", &commit);
        assert!(check_job("mirrored", queued()).is_ok());
        let before_the_change = queued();

        set_mode("mirrored", DeployMode::Reinstall).unwrap();
        assert_eq!(crate::jobs::get_config("mirrored").unwrap().mode, DeployMode::Reinstall);
        let e = check_job("mirrored", before_the_change).err().unwrap();
        assert!(e.contains("(upgrade)") && e.contains("(reinstall)"), "{e}");
        assert!(check_job("mirrored", queued()).is_ok());

        // The EVM leg too: a job built before it was configured has none.
        let before_evm = queued();
        crate::evm::set_config("aaaaa-aa".into(), "key".into(), 11155111, Vec::new()).unwrap();
        set_evm("mirrored", "c.hex".into(), 100_000).unwrap();
        assert_eq!(crate::mirror::deploy_configs("mirrored"), get("mirrored"));
        assert!(crate::mirror::deploy_configs("mirrored").evm.is_some());
        let e = check_job("mirrored", before_evm).err().unwrap();
        assert!(e.contains("no EVM leg"), "{e}");
    }

    #[test]
    fn setters_refuse_what_cannot_deploy() {
        assert!(set_wasm("nowhere", app(4), "app.wasm".into()).unwrap_err().contains("no such repo"));
        crate::tenancy::test_repo("bad");
        assert!(set_wasm("bad", "not a principal".into(), "app.wasm".into()).is_err());
        assert!(set_mode("bad", DeployMode::Reinstall).is_err(), "no config to set the mode of");
        assert!(set_evm("bad", "c.bin".into(), 100_000).unwrap_err().contains(".hex"));
        // A path longer than a config's may be: it is kept with the repo
        // on both sides.
        let long = |ext: &str| "a".repeat(ic_git_types::deploy::MAX_CONFIG_PATH) + ext;
        assert!(set_wasm("bad", app(4), long(".wasm")).unwrap_err().contains("at most 512 bytes"));
        assert!(set_evm("bad", long(".hex"), 100_000).unwrap_err().contains("at most 512 bytes"));
        // Nor one with a control character in it: no file a deploy should
        // name, and text of its own wherever the path is shown.
        for path in ["app.wasm\nand more.wasm", "a\tb.wasm", "a\u{7f}.wasm"] {
            assert!(set_wasm("bad", app(4), path.into()).unwrap_err().contains("control character"), "{path:?}");
            assert!(set_evm("bad", path.replace(".wasm", ".hex"), 100_000).unwrap_err().contains("control character"), "{path:?}");
        }
        assert_eq!(get("bad"), DeployConfigs::default());
        // A config stored before that rule still loads, and still names
        // its kind for the deploy that reads it.
        let old = DeployConfig { target: app(4), source_path: "old\nname.wasm".into(), mode: DeployMode::Upgrade };
        crate::kv::set_json(&wasm_key("bad"), &old);
        assert_eq!(get_wasm("bad"), Some(old.clone()));
        assert_eq!(SourceKind::for_repo(false, &old.source_path), Ok(SourceKind::Wasm));
        crate::kv::remove(&wasm_key("bad"));
        // A gas limit no CREATE could run on, or more than a deploy may
        // be given: the EOA that pays it is every tenant's.
        crate::evm::set_config("aaaaa-aa".into(), "key".into(), 11155111, Vec::new()).unwrap();
        assert!(set_evm("bad", "c.hex".into(), 52_999).unwrap_err().contains("floor"));
        let e = set_evm("bad", "c.hex".into(), crate::evm::MAX_DEPLOY_GAS + 1).unwrap_err();
        assert!(e.contains("above"), "{e}");
        assert_eq!(get("bad"), DeployConfigs::default());
    }
}
