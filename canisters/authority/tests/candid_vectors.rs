//! Prints candid encodings the console's JavaScript codec is tested against
//! (browser/index.html, "candid" block; runner: tools/console-codec-test.mjs).
//! Run with `cargo test --test candid_vectors -- --nocapture`.
use candid::{encode_args, encode_one, CandidType, Nat, Principal};
use ic_git_authority::gas::{GasAccount, GasCharge, GasDirection, PendingGasTransfer};
use serde::Deserialize;

#[derive(CandidType, Deserialize)]
struct Account {
    balance: u64,
    deposited: u64,
    spent: u64,
    created_ns: u64,
}

#[derive(CandidType, Deserialize)]
enum Role {
    Writer,
    Voter,
}

#[derive(CandidType, Deserialize)]
enum Vote {
    Approve,
    Reject,
    Object,
}

#[derive(CandidType, Deserialize)]
enum PolicyChange {
    RequiredVotes { k: u32 },
    AddVoter { principal: Principal },
    WasmDeploy { target: String, source_path: String },
    EvmDeploy { source_path: String, gas_limit: u64 },
    SiteRoot { root: String },
}

#[derive(CandidType, Deserialize)]
struct BallotTally {
    approvals: u32,
    objections: u32,
    required: u32,
    reached: bool,
}

#[derive(CandidType, Deserialize)]
struct Member {
    principal: Principal,
    role: Role,
}

#[derive(CandidType, Deserialize)]
enum DeployMode {
    #[serde(rename = "upgrade")]
    Upgrade,
    #[serde(rename = "reinstall")]
    Reinstall,
}
#[derive(CandidType, Deserialize)]
struct DeployConfig {
    target: String,
    source_path: String,
    mode: DeployMode,
}
#[derive(CandidType, Deserialize)]
struct SiteConfig {
    root: String,
    domains: Vec<String>,
}
#[derive(CandidType, Deserialize)]
struct EvmDeployConfig {
    source_path: String,
    gas_limit: u64,
}
#[derive(CandidType, Deserialize)]
struct DeployStatus {
    commit: String,
    ok: bool,
    message: String,
    wasm_len: u64,
    wasm_sha256: String,
}
#[derive(CandidType, Deserialize)]
struct PushTokenInfo {
    id: String,
    repo: String,
    minted_by: Option<Principal>,
    created_ns: Option<u64>,
    expires_ns: u64,
    key: Option<String>,
}
#[derive(CandidType, Deserialize)]
struct IcpXdrConversionRate {
    xdr_permyriad_per_icp: u64,
    timestamp_seconds: u64,
}
#[derive(CandidType, Deserialize)]
struct IcpXdrConversionRateResponse {
    certificate: Vec<u8>,
    data: IcpXdrConversionRate,
    hash_tree: Vec<u8>,
}
#[derive(CandidType, Deserialize)]
struct PendingIcpDeposit {
    id: u64,
    block_index: Option<u64>,
    who: Principal,
    e8s: u64,
    at_ns: u64,
    last_error: Option<String>,
    ledger: Principal,
    cmc: Principal,
}
#[derive(CandidType)]
struct IcrcAccount {
    owner: Principal,
    subaccount: Option<Vec<u8>>,
}

#[derive(CandidType)]
struct ApproveArgs {
    from_subaccount: Option<Vec<u8>>,
    spender: IcrcAccount,
    amount: Nat,
    expected_allowance: Option<Nat>,
    expires_at: Option<u64>,
    fee: Option<Nat>,
    memo: Option<Vec<u8>>,
    created_at_time: Option<u64>,
}

#[test]
fn print_vectors() {
    let p = Principal::from_text("umobs-yiaaa-aaaab-agyrq-cai").unwrap();
    let q = Principal::from_text("3kq6u-eptpm-egjdi-5qvjv-twk23-m4ymt-qqrcs-tdkvy-ob7zx-x6qq3-wqe").unwrap();
    let v: Vec<(&str, Vec<u8>)> = vec![
        ("args:text", encode_args(("ic-git",)).unwrap()),
        ("args:text,principal,text", encode_args(("ic-git", q, "writer")).unwrap()),
        ("args:nat64", encode_args((1_000_000_000_000u64,)).unwrap()),
        ("args:text,text,bool", encode_args(("r", "0123456789abcdef0123456789abcdef01234567", true)).unwrap()),
        ("args:cast_ballot_object", encode_args(("r", "0123456789abcdef0123456789abcdef01234567", Vote::Object, Some("skips the migration"))).unwrap()),
        ("args:propose_add_voter", encode_args(("r", PolicyChange::AddVoter { principal: q }, Vote::Approve, None::<String>)).unwrap()),
        ("args:propose_required_votes", encode_args(("r", PolicyChange::RequiredVotes { k: 2 }, Vote::Object, Some("too few"))).unwrap()),
        ("args:propose_evm_deploy", encode_args(("r", PolicyChange::EvmDeploy { source_path: "token.hex".into(), gas_limit: 3_000_000 }, Vote::Approve, None::<String>)).unwrap()),
        ("args:propose_wasm_deploy", encode_args(("r", PolicyChange::WasmDeploy { target: p.to_text(), source_path: "app.wasm".into() }, Vote::Approve, None::<String>)).unwrap()),
        ("args:propose_site_root", encode_args(("r", PolicyChange::SiteRoot { root: "web".into() }, Vote::Approve, None::<String>)).unwrap()),
        ("args:cast_ballot_approve", encode_args(("r", "0123456789abcdef0123456789abcdef01234567", Vote::Approve, None::<String>)).unwrap()),
        ("args:text,nat32", encode_args(("r", 2u32)).unwrap()),
        ("args:text,opt_nat32_some", encode_args(("r", Some(30u32))).unwrap()),
        ("args:text,opt_nat32_none", encode_args(("r", None::<u32>)).unwrap()),
        ("args:text,opt_nat32,opt_text", encode_args(("r", None::<u32>, Some("ssh-ed25519 AAAA"))).unwrap()),
        ("args:approve", encode_args((ApproveArgs {
            from_subaccount: None,
            spender: IcrcAccount { owner: p, subaccount: None },
            amount: Nat::from(5_000_000_000u64),
            expected_allowance: None,
            expires_at: None,
            fee: None,
            memo: None,
            created_at_time: None,
        },)).unwrap()),
        ("reply:result_unit_ok", encode_one(Ok::<(), String>(())).unwrap()),
        ("reply:result_unit_err", encode_one(Err::<(), String>("insufficient balance".into())).unwrap()),
        ("reply:result_text_ok", encode_one(Ok::<String, String>("274f84a4".into())).unwrap()),
        ("reply:result_nat64_ok", encode_one(Ok::<u64, String>(123_456_789_012u64)).unwrap()),
        ("reply:result_vote_ok", encode_one(Ok::<(u32, u32), String>((1, 2))).unwrap()),
        ("reply:result_ballot_ok", encode_one(Ok::<BallotTally, String>(BallotTally { approvals: 3, objections: 1, required: 3, reached: false })).unwrap()),
        ("reply:result_members_ok", encode_one(Ok::<Vec<Member>, String>(vec![Member { principal: q, role: Role::Voter }])).unwrap()),
        ("reply:result_account_ok", encode_one(Ok::<Account, String>(Account { balance: 7, deposited: 8, spent: 1, created_ns: 1_700_000_000_000_000_000 })).unwrap()),
        ("reply:result_principal_ok", encode_one(Ok::<Principal, String>(p)).unwrap()),
        ("reply:icrc2_approve_ok", encode_one(Ok::<Nat, ()>(Nat::from(42u64))).unwrap()),
        ("reply:opt_deploy_config_some", encode_one(Some(DeployConfig { target: p.to_text(), source_path: "app.wasm".into(), mode: DeployMode::Upgrade })).unwrap()),
        ("reply:opt_deploy_config_none", encode_one(None::<DeployConfig>).unwrap()),
        ("reply:opt_site_some", encode_one(Some(SiteConfig { root: "browser".into(), domains: vec!["git.example".into()] })).unwrap()),
        ("reply:result_deploy_status_ok", encode_one(Ok::<DeployStatus, String>(DeployStatus { commit: "0123456789abcdef0123456789abcdef01234567".into(), ok: true, message: "installed".into(), wasm_len: 365_000, wasm_sha256: "ab".repeat(32) })).unwrap()),
        ("reply:opt_evm_deploy_config_some", encode_one(Some(EvmDeployConfig { source_path: "build/Registry.hex".into(), gas_limit: 1_500_000 })).unwrap()),
        ("reply:push_tokens", encode_one(vec![
            PushTokenInfo { id: "0123456789abcdef".into(), repo: "r".into(), minted_by: Some(q), created_ns: Some(1), expires_ns: 2, key: Some("ssh-ed25519 AAAA".into()) },
            PushTokenInfo { id: "fedcba9876543210".into(), repo: "r".into(), minted_by: None, created_ns: None, expires_ns: 3, key: None },
        ]).unwrap()),
        ("reply:cmc_rate", encode_one(IcpXdrConversionRateResponse {
            certificate: vec![1, 2, 3],
            data: IcpXdrConversionRate { xdr_permyriad_per_icp: 45_000, timestamp_seconds: 1_790_000_000 },
            hash_tree: vec![4],
        }).unwrap()),
        ("reply:pending_icp", encode_one(vec![
            PendingIcpDeposit { id: 1_790_000_000_000_000_000, block_index: Some(42), who: q, e8s: 50_000_000, at_ns: 7, last_error: Some("Processing".into()), ledger: p, cmc: q },
            PendingIcpDeposit { id: 1_790_000_000_000_000_001, block_index: None, who: q, e8s: 1_000_000, at_ns: 8, last_error: None, ledger: p, cmc: q },
        ]).unwrap()),
        ("reply:opt_site_reinstall_mode", encode_one(Some(DeployConfig { target: p.to_text(), source_path: "x.wat".into(), mode: DeployMode::Reinstall })).unwrap()),
        // The gas balance's reads, in the canister's own types.
        ("reply:result_gas_account_ok", encode_one(Ok::<GasAccount, String>(GasAccount {
            ledger: p,
            available: 30_000_000_000_000_000,
            deposited: 50_000_000_000_000_000,
            withdrawn: 20_000_000_000_000_000,
            created_ns: 7,
            reserved: 5,
            spent: 3,
            markup: 1,
            credited: 0,
        })).unwrap()),
        ("reply:result_gas_charges_ok", encode_one(Ok::<Vec<GasCharge>, String>(vec![GasCharge {
            tx_hash: "0xabc".into(),
            gas_used: 21_000,
            effective_gas_price: 2_000_000_000,
            cost: 42_000_000_000_000,
            markup: 420_000_000_000,
            at_ns: 9,
        }])).unwrap()),
        ("reply:pending_gas", encode_one(vec![PendingGasTransfer {
            id: 1_790_000_000_000_000_000,
            direction: GasDirection::Withdrawal,
            who: q,
            amount: 20_000_000,
            fee: 10_000,
            ledger: p,
            at_ns: 8,
            last_error: Some("ledger transfer call: timeout".into()),
            uncertain: true,
            in_flight: false,
        }]).unwrap()),
    ];
    println!("VECTORS_BEGIN");
    for (name, bytes) in v {
        println!("{name} {}", hex::encode(bytes));
    }
    println!("VECTORS_END");
}
