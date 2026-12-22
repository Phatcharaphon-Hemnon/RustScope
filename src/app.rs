mod cli;
mod evidence_cli;
mod export;
mod jobs;
mod report_history;
mod review;
mod services;
mod url_check;
mod viz;
mod web;
mod workbench;

use crate::auth;
use anyhow::Context;
use std::{fs, path::PathBuf};

pub fn startup(args: &[String]) -> bool {
    cli::startup(args)
}

pub async fn run() -> anyhow::Result<()> {
    cli::run().await
}

fn state() -> PathBuf {
    std::env::var_os("RUSTSCOPE_STATE")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            #[cfg(windows)]
            if let Some(directory) = std::env::var_os("LOCALAPPDATA") {
                return PathBuf::from(directory).join("RustScope");
            }
            PathBuf::from("state")
        })
}

fn lock_state(dir: &std::path::Path) -> anyhow::Result<fs::File> {
    auth::state_dir(dir)?;
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join("server.lock"))?;
    let started = std::time::Instant::now();
    loop {
        match lock.try_lock() {
            Ok(()) => break,
            Err(std::fs::TryLockError::WouldBlock) if started.elapsed().as_secs() < 5 => {
                std::thread::sleep(std::time::Duration::from_millis(25))
            }
            Err(error) => return Err(error).context("RustScope state initialization is locked"),
        }
    }
    Ok(lock)
}
