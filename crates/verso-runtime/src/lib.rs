//! `verso-runtime`: High-density Sandbox runtime, pristine disposable warm worker
//! pool, zero-walk multiplexed NFSv3 exec, adaptive host governor, and JSONL RPC server.

pub mod governor;
pub mod rpc;
pub mod sandbox;
pub mod warm_pool;
pub mod worker_protocol;

pub use governor::{GovernorPermit, HostGovernor, RuntimeStats};
pub use rpc::{RpcOptions, serve_jsonl_rpc, serve_jsonl_rpc_with_options};
pub use sandbox::{
    ExecOptions, ManagedSession, RuntimeConfig, RuntimeError, RuntimeResult, Sandbox,
    SandboxCheckpointMeta, SessionOptions, VersoRuntime,
};
pub use warm_pool::{PristineWorker, WarmWorkerPool};
pub use worker_protocol::{WorkerExecRequest, WorkerExecResponse};
