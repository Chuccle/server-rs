//! Thin entry point.
//!
//! Everything lives in the library target so that `benches/` and `tests/` can
//! reach the hot paths directly - a binary-only crate is not reachable from
//! either.

/// The Linux binary that ships is a static musl one, whose own allocator
/// serialises every worker. Elsewhere the platform's allocator is as fast.
#[cfg(target_env = "musl")]
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[tokio::main]
async fn main() -> std::process::ExitCode {
    match server_rs::run().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("server-rs: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}
