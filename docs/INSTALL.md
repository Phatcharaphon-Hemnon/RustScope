# Install RustScope

Choose a [release](https://github.com/Phatcharaphon-Hemnon/RustScope/releases) for Linux or Windows. The binaries run without Rust or Docker. To use the code in this checkout, [install from source](#install-from-source-with-cargo).

## Linux

Download `install.sh` from the release. Run this command from the download directory.

```sh
sh install.sh --add-path
```

The installer puts RustScope in `$HOME/.local/bin`. It needs `curl`, CA certificates, and `sha256sum`. Install missing packages yourself or add `--install-deps`.

- Use `--no-path` instead of `--add-path` to leave shell startup files alone.
- Use `--version TAG` to choose a published version.
- For a system install in `/usr/local/bin`, run `sudo sh install.sh --system`.

## Windows

Download `install.ps1` and `install.cmd` from the same release. Keep them together. From their folder, run `install.cmd` in Command Prompt or `.\install.ps1` in PowerShell.

The installer uses `%LOCALAPPDATA%\RustScope\bin` and needs no administrator rights. Use `-Version TAG` to choose a published version or `-NoPath` to leave your user PATH unchanged.

## Check the installation

Open a new terminal and run both commands.

```sh
rustscope --version
rustscope --help
```

Ready? [Check your first site](../README.md#check-your-site).

## Install from source with Cargo

Use a stable Rust toolchain and a C toolchain. On Windows, use the Rust MSVC target and the MSVC C toolchain. Run this command from the repository root.

```text
cargo install --path . --locked
```

If the command is missing after installation, add Cargo's bin directory to your user PATH and open a new terminal. The default directory is `$HOME/.cargo/bin` on Linux and `%USERPROFILE%\.cargo\bin` on Windows.

To build a release binary from source without installing it, run `cargo build --release --locked` from the same directory. Cargo writes the executable to `target/release`.

Use `cargo uninstall rustscope` to remove a Cargo-installed copy.

## Manual install with SHA-256 verification

Download the binary and its matching `.sha256` file from the same release. Keep the original filenames until verification finishes.

| Platform | Asset |
|---|---|
| Linux x86_64 | `rustscope-linux-x86_64` |
| Linux ARM64 | `rustscope-linux-arm64` |
| Windows x64 | `rustscope-windows-x64.exe` |
| Windows ARM64 | `rustscope-windows-arm64.exe` |

The Linux assets are statically linked with musl for use on common Linux distributions, including Alpine. On Linux, change the asset name for ARM64 if needed.

```sh
asset=rustscope-linux-x86_64
sha256sum --check "$asset.sha256" &&
  mkdir -p "$HOME/.local/bin" &&
  install -m 755 "$asset" "$HOME/.local/bin/rustscope" &&
  "$HOME/.local/bin/rustscope" --version
```

On Windows, open PowerShell from the download directory and change the asset name for ARM64 if needed.

```powershell
$asset = 'rustscope-windows-x64.exe'
$expected, $name = (Get-Content -LiteralPath "$asset.sha256" -TotalCount 1) -split '\s+', 2
if ($name -cne $asset -or (Get-FileHash -LiteralPath $asset -Algorithm SHA256).Hash -ine $expected) {
    throw 'RustScope checksum verification failed.'
}
$bin = Join-Path $env:LOCALAPPDATA 'RustScope\bin'
New-Item -ItemType Directory -Force -Path $bin | Out-Null
Copy-Item -LiteralPath $asset -Destination (Join-Path $bin 'rustscope.exe') -Force
& (Join-Path $bin 'rustscope.exe') --version
```

For a manual install, add the binary directory to your user PATH and reopen the terminal if you want to invoke it by name. Stop the install if verification fails.

## Upgrade or uninstall

Close RustScope, including the workbench. Back up the state directory and its encryption key together before you upgrade. Rerun the installer for the latest release or use the version option for your platform.

Uninstalling leaves application data in place. Keep the install and uninstall scripts together.

| Installation | How to remove it |
| --- | --- |
| Linux | `sh uninstall.sh` or `sudo sh uninstall.sh --system` for a system install |
| Windows | `uninstall.cmd` in Command Prompt or `.\uninstall.ps1` in PowerShell |
| Cargo | `cargo uninstall rustscope` |
| Manual | Delete the executable |

## Migrate from Docker

1. Run `docker inspect CONTAINER` to locate the mount for `/var/lib/rustscope`. Stop all containers using it.
2. Copy the state to a new private directory with `docker cp CONTAINER:/var/lib/rustscope/. PATH_TO_STATE`. If the container is gone, export its volume in Docker Desktop or copy the volume contents on the Linux host.
3. Check for `rustscope.sqlite`, its accompanying WAL, SHM or journal files if present, `rustscope.sqlite.key`, and `accounts/`. Keep a separate backup before opening the database.
4. Set `RUSTSCOPE_STATE` to the new directory. On Linux, run `chmod 600 PATH_TO_STATE/rustscope.sqlite.key`. On Windows, choose a directory under your profile. RustScope protects the copied key with Windows DPAPI for that profile. Restore on Linux if account names collide on Windows or use reserved device names.
5. Check `rustscope ls`, `rustscope history PROJECT`, and [open an archived report](PROJECTS.md#import-and-read-a-report) before retiring the old installation.

RustScope migrates the database and reads saved provider keys and model selections. Re-enter settings that existed only in the container environment. Use `rustscope --connect ollama` to restore a custom Ollama address.

## Troubleshooting

- If `rustscope` is missing or reports the wrong version, check the executable with `command -v rustscope` on Linux, `where rustscope` in CMD, or `Get-Command rustscope` in PowerShell. Open a new terminal after changing PATH, or run the executable by its full path. An older Cargo or system install may appear first in PATH.
- If a binary download returns 404, check that the selected release lists the named asset and its checksum. If verification fails, discard the files and download both again from one release.
- If PowerShell blocks direct execution of `install.ps1`, use `install.cmd` from the same release with both files in one directory. If Windows cannot replace an executable, stop running RustScope processes and try again.

If the state is locked, close the other RustScope process. If its key is missing, restore the matching key from your backup. For report imports and model settings, see [Accounts and projects](PROJECTS.md).
