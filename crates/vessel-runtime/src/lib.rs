//! `vessel-runtime`: High-density Sandbox runtime, pristine disposable warm worker
//! pool, zero-walk multiplexed NFSv3 exec, adaptive host governor, and JSONL RPC server.

pub mod governor;
pub mod rpc;
pub mod sandbox;
pub mod warm_pool;
pub mod worker_protocol;

pub use governor::{GovernorPermit, HostGovernor, RuntimeStats};
pub use rpc::serve_jsonl_rpc;
pub use sandbox::{RuntimeConfig, RuntimeError, RuntimeResult, Sandbox, VesselRuntime};
pub use warm_pool::{PristineWorker, WarmWorkerPool};
pub use worker_protocol::{WorkerExecRequest, WorkerExecResponse};
