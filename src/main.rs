//! Thin entry point.
//!
//! Everything lives in the library target so that `benches/` and `tests/` can
//! reach the hot paths directly - a binary-only crate is not reachable from
//! either.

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
