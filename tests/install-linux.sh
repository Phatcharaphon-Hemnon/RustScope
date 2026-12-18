#!/usr/bin/env bash
set -euo pipefail

repo=$(cd "$(dirname "$0")/.." && pwd)
binary=$(realpath "${1:-target/release/rustscope}")
case $(uname -m) in
    x86_64) artifact=rustscope-linux-x86_64 ;;
    aarch64) artifact=rustscope-linux-arm64 ;;
    *) printf 'Unsupported test host.\n' >&2; exit 1 ;;
esac

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export HOME="$work/user with spaces" SHELL=/bin/bash
export MOCK_RELEASE=$work/assets MOCK_ARTIFACT=$artifact MOCK_REQUESTS=$work/requests
export RUSTSCOPE_STATE=$HOME/state
mkdir -p "$MOCK_RELEASE" "$RUSTSCOPE_STATE/accounts" "$work/tools"
# The installer must never open these fixtures.
for file in rustscope.sqlite rustscope.sqlite.key accounts/example; do
    printf 'Keep %s\n' "$file" > "$RUSTSCOPE_STATE/$file"
done
state_checksums=$(cd "$RUSTSCOPE_STATE" && sha256sum rustscope.sqlite rustscope.sqlite.key accounts/example)
export PATH=$work/tools:/usr/bin:/bin

cat > "$work/tools/curl" <<'MOCK'
#!/bin/sh
set -eu
while [ "$#" -gt 0 ]; do
    case $1 in
        --output) output=$2; shift ;;
        '--proto'|'--proto-redir'|'--retry'|'--connect-timeout'|'--max-time') shift ;;
        https://github.com/Phatcharaphon-Hemnon/RustScope/releases/*)
            printf '%s\n' "$1" >> "$MOCK_REQUESTS"
            case ${1##*/} in
                "$MOCK_ARTIFACT"|"$MOCK_ARTIFACT.sha256") cp "$MOCK_RELEASE/${1##*/}" "$output" ;;
                *) exit 1 ;;
            esac ;;
        -fLsS) ;;
        *) exit 1 ;;
    esac
    shift
done
MOCK
chmod +x "$work/tools/curl"
cp "$binary" "$MOCK_RELEASE/$artifact"
checksum() { (cd "$MOCK_RELEASE" && sha256sum "$artifact" > "$artifact.sha256"); }
checksum

installer=$repo/install.sh
uninstaller=$repo/uninstall.sh
destination=$HOME/.local/bin/rustscope
sh "$installer" --no-path
cmp "$destination" "$binary"
[[ ! -e $HOME/.bashrc ]]

sh "$installer" --add-path
sh "$installer" --add-path
[[ $(grep -c 'rustscope-installer' "$HOME/.bashrc") = 1 ]]
[[ $(grep -c 'rustscope-installer' "$HOME/.profile") = 1 ]]
bash --noprofile --norc -c '. "$HOME/.profile"; test "$(command -v rustscope)" = "$HOME/.local/bin/rustscope"; rustscope --version; rustscope --help >/dev/null'
bash --noprofile --rcfile "$HOME/.bashrc" -ic 'test "$(command -v rustscope)" = "$HOME/.local/bin/rustscope"; rustscope --version; rustscope --help >/dev/null'

printf '\nUpgrade fixture\n' >> "$MOCK_RELEASE/$artifact"
if sh "$installer" --no-path; then
    printf 'Installer accepted a mismatched checksum.\n' >&2
    exit 1
fi
cmp "$destination" "$binary"

checksum
mv "$MOCK_RELEASE/$artifact.sha256" "$MOCK_RELEASE/checksum-held"
if sh "$installer" --no-path; then
    printf 'Installer succeeded without a checksum.\n' >&2
    exit 1
fi
cmp "$destination" "$binary"
mv "$MOCK_RELEASE/checksum-held" "$MOCK_RELEASE/$artifact.sha256"

sh "$installer" --no-path --version v9.0.0
cmp "$destination" "$MOCK_RELEASE/$artifact"
grep -Fq '/releases/download/v9.0.0/' "$MOCK_REQUESTS"
[[ -z $(find "$HOME/.local/bin" -name '.rustscope-install.*' -print) ]]
sh "$uninstaller"
sh "$uninstaller"
[[ ! -e $destination && -d $HOME/.local/bin ]]
[[ $state_checksums = "$(cd "$RUSTSCOPE_STATE" && sha256sum rustscope.sqlite rustscope.sqlite.key accounts/example)" ]]
if command -v unshare >/dev/null && [ -d /usr/local/bin ]; then
    mkdir "$work/system"
    if unshare --map-root-user --mount sh -c 'mount --bind "$1" /usr/local/bin' sh "$work/system" 2>/dev/null; then
        unshare --map-root-user --mount sh -eu -c '
            mount --bind "$1" /usr/local/bin
            sh "$2" --system
            /usr/local/bin/rustscope --version
            /usr/local/bin/rustscope --help >/dev/null
            sh "$3" --system
            test ! -e /usr/local/bin/rustscope
        ' sh "$work/system" "$installer" "$uninstaller"
        printf 'Passed system-wide installation in an isolated Linux mount namespace.\n'
    else
        printf 'Skipped the system-wide test because mount namespaces are unavailable.\n'
    fi
fi
printf 'Passed Linux installer integration on %s.\n' "$(uname -m)"
