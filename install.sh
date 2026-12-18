#!/bin/sh
set -eu

fail() { printf 'RustScope: %s\n' "$*" >&2; exit 1; }

usage() {
    printf '%s\n' 'Usage: sh install.sh [--version TAG] [--system] [--add-path | --no-path] [--install-deps]' \
        '       sh uninstall.sh [--system]'
}

system=false
uninstall=false
install_deps=false
path_choice=ask
version=
while [ "$#" -gt 0 ]; do
    case $1 in
        --version) [ "$#" -ge 2 ] || fail '--version needs a release tag'; version=$2; shift ;;
        --system) system=true ;;
        --add-path) path_choice=yes ;;
        --no-path) path_choice=no ;;
        --install-deps) install_deps=true ;;
        --uninstall) uninstall=true ;;
        --help|-h) usage; exit 0 ;;
        *) fail "Unknown option $1" ;;
    esac
    shift
done

[ "$(uname -s)" = Linux ] || fail 'This installer requires Linux.'
if "$system"; then
    [ "$(id -u)" = 0 ] || fail 'Run the system-wide installer with sudo or as root.'
    bin_dir=/usr/local/bin
else
    bin_dir=${HOME:?HOME must be set}/.local/bin
fi
destination=$bin_dir/rustscope
[ ! -d "$destination" ] || fail "$destination is a directory."
if "$uninstall"; then
    rm -f -- "$destination"
    printf 'Uninstalled %s. Application data and the shared bin directory were kept.\n' "$destination"
    exit 0
fi

case $(uname -m) in
    x86_64|amd64) arch=x86_64 ;;
    aarch64|arm64) arch=arm64 ;;
    *) fail 'Supported Linux architectures are x86_64 and ARM64.' ;;
esac
case $version in
    '') release=https://github.com/Phatcharaphon-Hemnon/RustScope/releases/latest/download ;;
    v[0-9]*)
        case $version in *[!A-Za-z0-9._-]*) fail 'Invalid release tag.' ;; esac
        release=https://github.com/Phatcharaphon-Hemnon/RustScope/releases/download/$version ;;
    *) fail 'Use a version tag such as v0.1.0.' ;;
esac

distro=unknown
# os-release entries are shell-compatible, but only the ID is needed here.
if [ -r /etc/os-release ]; then
    distro=$(awk -F= '$1 == "ID" { gsub(/"/, "", $2); print $2; exit }' /etc/os-release)
fi
pkg=
case $distro in
    ubuntu|debian|linuxmint|kali) pkg=apt-get ;;
    fedora|rhel|centos|rocky|almalinux) pkg=dnf ;;
    arch|manjaro|endeavouros) pkg=pacman ;;
    opensuse*|sles) pkg=zypper ;;
    alpine) pkg=apk ;;
esac
if [ -z "$pkg" ] || ! command -v "$pkg" >/dev/null 2>&1; then
    pkg=
    for candidate in apt-get dnf pacman zypper apk; do
        if command -v "$candidate" >/dev/null 2>&1; then pkg=$candidate; break; fi
    done
fi
printf 'Linux distribution %s, architecture %s.\n' "${distro:-unknown}" "$arch"

set_dep_command() {
    case $pkg in
        apt-get) set -- apt-get install curl ca-certificates coreutils ;;
        dnf) set -- dnf install curl ca-certificates coreutils ;;
        pacman) set -- pacman -S --needed curl ca-certificates coreutils ;;
        zypper) set -- zypper install curl ca-certificates coreutils ;;
        apk) set -- apk add curl ca-certificates coreutils ;;
        *) fail 'Install curl, CA certificates, and sha256sum through your package manager.' ;;
    esac
    if "$install_deps"; then
        if [ "$(id -u)" = 0 ]; then "$@"
        else
            command -v sudo >/dev/null 2>&1 || fail "Run $* as root."
            sudo "$@"
        fi
    else
        fail "Install prerequisites with $* as root, or rerun with --install-deps."
    fi
}

if ! command -v curl >/dev/null 2>&1 || ! command -v sha256sum >/dev/null 2>&1 || "$install_deps"; then
    set_dep_command
fi

artifact=rustscope-linux-$arch
mkdir -p -- "$bin_dir"
# Staging on the destination filesystem makes the final rename atomic.
stage=$(mktemp -d "$bin_dir/.rustscope-install.XXXXXXXX")
trap 'rm -rf -- "$stage"' 0
trap 'exit 1' HUP INT TERM

download() {
    curl -fLsS --proto '=https' --proto-redir '=https' --retry 2 --connect-timeout 15 --max-time 180 \
        --output "$stage/$1" "$release/$1"
}
download "$artifact" || fail 'Binary download failed. Check the Releases page for this architecture.'
download "$artifact.sha256" || fail 'Checksum download failed.'
# Parse only the hash and the expected asset name, never paths supplied by a manifest.
expected=$(awk -v name="$artifact" 'NR == 1 && NF == 2 && $2 == name &&
    length($1) == 64 && $1 !~ /[^0-9a-f]/ { print $1 }' "$stage/$artifact.sha256")
[ -n "$expected" ] || fail 'Invalid release checksum file.'
actual=$(sha256sum < "$stage/$artifact")
[ "${actual%% *}" = "$expected" ] || fail 'SHA-256 verification failed. The installed binary was kept.'
chmod 755 "$stage/$artifact"
"$stage/$artifact" --version || fail 'This binary cannot run on your system.'
"$stage/$artifact" --help >/dev/null || fail 'The binary did not pass its help check.'
mv -fT -- "$stage/$artifact" "$destination"
printf 'Installed %s.\n' "$destination"

case :${PATH:-}: in
    *":$bin_dir:"*)
        resolved=$(command -v rustscope || true)
        if [ "$resolved" != "$destination" ]; then
            printf 'Another RustScope command takes precedence. Run %s or move its directory earlier in PATH.\n' "$destination"
        fi
        if [ "$path_choice" != yes ] || "$system"; then exit 0; fi
        ;;
esac
if "$system"; then
    printf 'Add %s to your user PATH if needed.\n' "$bin_dir"
    exit 0
fi
if [ "$path_choice" = ask ] && [ -t 0 ]; then
    printf 'Add %s to PATH in future shell sessions? [y/N] ' "$bin_dir"
    read -r reply || reply=
    case $reply in y|Y|yes|YES) path_choice=yes ;; esac
fi

add_to_profile() {
    line='case ":$PATH:" in *":$HOME/.local/bin:"*) ;; *) export PATH="$HOME/.local/bin:$PATH";; esac # rustscope-installer'
    if ! grep -Fqx -- "$line" "$1" 2>/dev/null; then
        printf '\n%s\n' "$line" >> "$1"
    fi
}

if [ "$path_choice" = yes ]; then
    login_shell=${SHELL:-sh}
    case ${login_shell##*/} in
        bash)
            profile=$HOME/.profile
            if [ -f "$HOME/.bash_profile" ]; then profile=$HOME/.bash_profile
            elif [ -f "$HOME/.bash_login" ]; then profile=$HOME/.bash_login
            fi
            add_to_profile "$profile"
            add_to_profile "$HOME/.bashrc"
            ;;
        zsh)
            add_to_profile "${ZDOTDIR:-$HOME}/.zprofile"
            add_to_profile "${ZDOTDIR:-$HOME}/.zshrc"
            ;;
        fish)
            config=${XDG_CONFIG_HOME:-$HOME/.config}/fish/conf.d
            mkdir -p -- "$config"
            path_file=$config/rustscope-path.fish
            if [ ! -e "$path_file" ]; then
                (set -C; printf '%s\n' 'fish_add_path "$HOME/.local/bin"' > "$path_file") ||
                    fail "Could not configure $path_file."
            fi
            ;;
        *) add_to_profile "$HOME/.profile" ;;
    esac
    printf 'Open a new terminal and run rustscope --version.\n'
else
    printf 'Run %s or add %s to PATH.\n' "$destination" "$bin_dir"
fi
