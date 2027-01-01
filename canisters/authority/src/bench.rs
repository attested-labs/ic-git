//! The build spike's bench (Track B, rungs R0 to R6; see ROADMAP.md): the
//! compile, link, measure and job calls, the compile fleet, and the
//! interpreter (run_wasm, run_wat). They compile, link, meter and run
//! whatever the caller sends, on this canister's cycles, with no one
//! charged. Operators only. Open, each was a full message of instructions,
//! or heap that nothing frees (the compile jobs), for any caller, the
//! anonymous one included. The deploy path does not come through these: it
//! calls the compiler itself, for a repo that is charged. A worker's
//! compile_module is called by its coordinator, which the worker's
//! operators authorize.
//!
//! In a build with the `bench` feature only (ci.yml tests and checks
//! one). Until 2026-12 every build had them, a release included, and with
//! them the interpreter (wasmi, and the wasmparser it pins) in the module
//! that holds the keys. A release has none of it: not the methods, their
//! candid (canisters/authority/bench.did has it, apart from
//! authority.did) or their ingress rules, nor the interpreter.

use crate::is_admin;
use ic_git_authority::fleet;
use ic_git_compiler::{compile, interp, lang};

// --- on-chain build spike (Track B rung R0; see ROADMAP.md) -----------------

/// Compile WebAssembly text (WAT) to a wasm binary, in-canister. The smallest
/// real compiler that proves the source -> artifact pipeline on-chain.
#[ic_cdk::query(guard = "is_admin")]
fn compile_wat(text: String) -> Result<Vec<u8>, String> {
    compile::compile_wat(&text)
}

/// Same compile, but returns size + sha256 instead of the bytes -- convenient
/// to inspect over `dfx canister call`.
#[ic_cdk::query(guard = "is_admin")]
fn compile_wat_info(text: String) -> Result<compile::CompileInfo, String> {
    compile::compile_wat_info(&text)
}

// --- on-chain build: R1 minimal language (see ROADMAP.md) -------------------

/// Compile R1 language source to a wasm binary, in-canister. Unlike compile_wat
/// (an assembler), this is a real compiler: lexer + parser + wasm codegen.
#[ic_cdk::query(guard = "is_admin")]
fn compile_lang(text: String) -> Result<Vec<u8>, String> {
    lang::compile_checked(&text)
}

/// Compile R1 source, returning size + sha256 instead of the bytes.
#[ic_cdk::query(guard = "is_admin")]
fn compile_lang_info(text: String) -> Result<compile::CompileInfo, String> {
    let wasm = lang::compile_checked(&text)?;
    Ok(compile::info_of(&wasm))
}

// --- R2: instruction metering, ceiling measurement, resumable compile -------

/// Run `f` and report the wasm instructions it consumed alongside its result.
fn metered<T>(f: impl FnOnce() -> T) -> (T, u64) {
    let start = ic_cdk::api::instruction_counter();
    let result = f();
    (result, ic_cdk::api::instruction_counter() - start)
}

#[derive(candid::CandidType)]
pub(crate) struct MeteredCompile {
    wasm_len: u64,
    sha256_hex: String,
    instructions: u64,
}

#[derive(candid::CandidType)]
pub(crate) struct MeasureResult {
    funcs: u32,
    wasm_len: u64,
    instructions: u64,
}

#[derive(candid::CandidType)]
pub(crate) struct JobProgress {
    done: bool,
    done_funcs: u32,
    total_funcs: u32,
    instructions: u64,
}

/// Compile R1 source and report how many wasm instructions the compile itself
/// cost. An update call so the measurement gets the full ~40B budget.
#[ic_cdk::update(guard = "is_admin")]
fn compile_lang_metered(text: String) -> Result<MeteredCompile, String> {
    let (wasm, instructions) = metered(|| lang::compile_checked(&text));
    let info = compile::info_of(&wasm?);
    Ok(MeteredCompile {
        wasm_len: info.wasm_len,
        sha256_hex: info.sha256_hex,
        instructions,
    })
}

/// Compile a generated `funcs`-function program in one call and report the
/// instruction cost -- used to chart the single-message compile ceiling.
#[ic_cdk::update(guard = "is_admin")]
fn measure_compile(funcs: u32) -> Result<MeasureResult, String> {
    if funcs == 0 {
        return Err("funcs must be >= 1".into());
    }
    let src = lang::synthetic_program(funcs);
    let (wasm, instructions) = metered(|| lang::compile_checked(&src));
    Ok(MeasureResult {
        funcs,
        wasm_len: wasm?.len() as u64,
        instructions,
    })
}

/// Start a resumable compile; returns a job id. Codegen happens in later steps.
#[ic_cdk::update(guard = "is_admin")]
fn compile_job_start(text: String) -> Result<u64, String> {
    lang::job::start(&text)
}

/// Codegen up to `batch` more functions of a job, reporting progress + cost.
#[ic_cdk::update(guard = "is_admin")]
fn compile_job_step(id: u64, batch: u32) -> Result<JobProgress, String> {
    let (progress, instructions) = metered(|| lang::job::step(id, batch as usize));
    let (done, done_funcs, total_funcs) = progress?;
    Ok(JobProgress {
        done,
        done_funcs: done_funcs as u32,
        total_funcs: total_funcs as u32,
        instructions,
    })
}

/// Finish a fully-stepped job: assemble, validate, and return the wasm bytes.
#[ic_cdk::update(guard = "is_admin")]
fn compile_job_take(id: u64) -> Result<Vec<u8>, String> {
    lang::job::take(id)
}

// --- R3: separate compilation across modules --------------------------------

/// Compile one module in isolation to a portable object (serde-encoded). The
/// object records the module's exports and the imports it expects, with call
/// sites left as unresolved relocations. This is the unit R4 will distribute:
/// one module per canister.
#[ic_cdk::query(guard = "is_admin")]
fn compile_module(source: String) -> Result<Vec<u8>, String> {
    let obj = lang::link::compile_module(&source)?;
    serde_json::to_vec(&obj).map_err(|e| e.to_string())
}

/// Link separately-compiled module objects (as returned by compile_module) into
/// one validated wasm binary, resolving cross-module calls.
#[ic_cdk::query(guard = "is_admin")]
fn link_module_objects(objects: Vec<Vec<u8>>) -> Result<Vec<u8>, String> {
    let objs: Result<Vec<_>, String> = objects
        .iter()
        .map(|b| serde_json::from_slice(b).map_err(|e| e.to_string()))
        .collect();
    lang::link::link(&objs?)
}

/// Convenience: separately compile each source, then link -- the whole R3
/// pipeline in one call. Returns size + sha256 of the linked wasm.
#[ic_cdk::query(guard = "is_admin")]
fn compile_and_link_info(sources: Vec<String>) -> Result<compile::CompileInfo, String> {
    let objs: Result<Vec<_>, String> = sources
        .iter()
        .map(|s| lang::link::compile_module(s))
        .collect();
    let wasm = lang::link::link(&objs?)?;
    Ok(compile::info_of(&wasm))
}

// --- R4: distribute compilation across a worker fleet -----------------------

#[derive(candid::CandidType)]
pub(crate) struct DistributeReport {
    wasm_len: u64,
    sha256_hex: String,
    module_count: u32,
    worker_count: u32,
}

/// Register the compiler worker pool (canisters exposing `compile_module`).
#[ic_cdk::update(guard = "is_admin")]
fn set_compiler_workers(workers: Vec<candid::Principal>) -> Result<(), String> {
    fleet::set_workers(&workers);
    Ok(())
}

#[ic_cdk::query]
fn get_compiler_workers() -> Vec<candid::Principal> {
    fleet::get_workers()
}

/// Distribute each module's compile across the worker fleet (concurrently),
/// then link the results into one wasm binary.
#[ic_cdk::update(guard = "is_admin")]
async fn compile_distributed(sources: Vec<String>) -> Result<Vec<u8>, String> {
    fleet::compile_distributed(&fleet::get_workers(), sources).await
}

/// Same as compile_distributed, reporting size/sha256 plus how many modules
/// were fanned out across how many workers.
#[ic_cdk::update(guard = "is_admin")]
async fn compile_distributed_info(sources: Vec<String>) -> Result<DistributeReport, String> {
    let module_count = sources.len() as u32;
    let workers = fleet::get_workers();
    let worker_count = workers.len() as u32;
    let wasm = fleet::compile_distributed(&workers, sources).await?;
    let info = compile::info_of(&wasm);
    Ok(DistributeReport {
        wasm_len: info.wasm_len,
        sha256_hex: info.sha256_hex,
        module_count,
        worker_count,
    })
}

// --- R6 spike: interpret a wasm32-wasip1 module in-canister ------------------

#[derive(candid::CandidType)]
pub(crate) struct RunReport {
    output: String,
    output_len: u64,
    exit_code: i32,
    instructions: u64,
}

fn run_and_measure(wasm: &[u8]) -> Result<RunReport, String> {
    let (r, instructions) = metered(|| interp::run_wasip1(wasm));
    let r = r?;
    Ok(RunReport {
        output: String::from_utf8_lossy(&r.output).into_owned(),
        output_len: r.output.len() as u64,
        exit_code: r.exit_code,
        instructions,
    })
}

/// Interpret a wasm32-wasip1 module (as bytes) with wasmi + a minimal WASI host,
/// returning captured stdout/stderr, exit code, and the instruction cost of the
/// interpretation. This is the harness rustc.wasm will eventually run in.
#[ic_cdk::update(guard = "is_admin")]
fn run_wasm(module: Vec<u8>) -> Result<RunReport, String> {
    run_and_measure(&module)
}

/// Self-contained demo: compile WAT (R0) to a wasip1 module in-canister, then
/// interpret it (R6) -- source -> wasm -> interpreted-run, all on-chain, with
/// the interpretation cost measured.
#[ic_cdk::update(guard = "is_admin")]
fn run_wat(text: String) -> Result<RunReport, String> {
    let wasm = compile::compile_wat_checked(&text)?;
    run_and_measure(&wasm)
}
