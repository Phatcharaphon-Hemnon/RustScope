mod cli;
mod evidence_cli;
mod jobs;
mod review;
mod services;
mod viz;
mod web;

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
    lock.try_lock()
        .context("RustScope state is locked. Stop the other instance and retry.")?;
    Ok(lock)
}
