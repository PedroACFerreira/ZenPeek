#!/usr/bin/env bash
# ZenPeek (zpeek) installer for Linux and macOS. Works with Bash 3.2+ and never writes to /tmp.
if [ -z "${BASH_VERSION:-}" ]; then
  echo "error: install.sh requires bash (run: curl -fsSL https://raw.githubusercontent.com/PedroACFerreira/ZenPeek/main/scripts/install.sh | bash)" >&2
  exit 1
fi
set -euo pipefail

REPO_SLUG="PedroACFerreira/ZenPeek"
PREFIX="${ZPEEK_INSTALL_DIR:-}"
DO_UNINSTALL=0
DRY_RUN=0

die() { echo "error: $*" >&2; exit 1; }
usage_error() { echo "error: $* (try --help)" >&2; exit 2; }

usage() {
  printf '%s\n' \
    'ZenPeek (zpeek) installer' \
    '' \
    'Usage:' \
    '  curl -fsSL https://raw.githubusercontent.com/PedroACFerreira/ZenPeek/main/scripts/install.sh | bash' \
    '  ./scripts/install.sh [OPTIONS]' \
    '' \
    'Options:' \
    '  --prefix <DIR>   Folder for the zpeek binary (default: ~/.local/bin)' \
    '  --uninstall      Remove zpeek and the agent skill files it added' \
    '  --dry-run        Print what would happen without changing anything' \
    '  -h, --help       Show this help' \
    '' \
    'On Linux (x86_64, aarch64) this downloads the static musl release. On macOS it downloads' \
    'the native release. Every download is checked against SHA256SUMS. If no release is' \
    'available for this machine, zpeek is built from source with cargo.' \
    '' \
    'Environment:' \
    '  ZPEEK_INSTALL_DIR=<DIR>       Same as --prefix' \
    '  ZPEEK_VERSION=<X.Y.Z>         Install a specific release instead of the latest' \
    '  ZPEEK_BUILD_FROM_SOURCE=1     Skip the download and build with cargo'
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix)    [[ $# -ge 2 && -n "$2" && "$2" != --* ]] || usage_error "--prefix needs a folder"; PREFIX="$2"; shift 2 ;;
    --prefix=*)  PREFIX="${1#*=}"; [[ -n "$PREFIX" ]] || usage_error "--prefix needs a folder"; shift ;;
    --uninstall) DO_UNINSTALL=1; shift ;;
    --dry-run)   DRY_RUN=1; shift ;;
    -h|--help)   usage; exit 0 ;;
    *)           usage_error "unknown option '$1'" ;;
  esac
done

case "$(uname -s 2>/dev/null || true)" in
  MINGW*|MSYS*|CYGWIN*)
    die "Windows shell detected ($(uname -s)); run scripts/install.ps1 in PowerShell instead (powershell -NoProfile -ExecutionPolicy Bypass -File ./scripts/install.ps1)"
    ;;
esac

AWK="awk"
if [[ -x /usr/xpg4/bin/awk ]]; then AWK="/usr/xpg4/bin/awk"
elif command -v nawk >/dev/null 2>&1; then AWK="nawk"
elif command -v gawk >/dev/null 2>&1; then AWK="gawk"
fi
TR="tr"
[[ -x /usr/xpg4/bin/tr ]] && TR="/usr/xpg4/bin/tr"
TAR_BIN="tar"
if command -v gtar >/dev/null 2>&1; then TAR_BIN="gtar"
elif command -v bsdtar >/dev/null 2>&1; then TAR_BIN="bsdtar"
fi

[[ -n "${HOME:-}" && "$HOME" == /* && "$HOME" != "/" ]] || die "HOME must be set to your home folder"
[[ -n "$PREFIX" ]] || PREFIX="$HOME/.local/bin"

# Follow symlinks in the part of a path that already exists, then append the rest.
physical_path() {
  local cur="$1" tail=""
  while [[ ! -d "$cur" ]]; do
    [[ ! -e "$cur" && ! -L "$cur" ]] || return 1
    tail="/${cur##*/}$tail"
    cur="${cur%/*}"
    [[ -n "$cur" ]] || cur="/"
  done
  cur="$(cd -P "$cur" && pwd -P)" || return 1
  printf '%s%s' "${cur%/}" "$tail"
}

is_safe_dir() {
  local dir="$1" real
  case "$dir" in
    /*) ;;
    *) return 1 ;;
  esac
  case "$dir/" in
    *$'\n'*|*$'\t'*|*:*|*/../*|*/./*) return 1 ;;
  esac
  real="$(physical_path "$dir")" || return 1
  case "$real/" in
    /|//) return 1 ;;
    /tmp/*|/private/tmp/*|/var/tmp/*|/private/var/tmp/*|/dev/shm/*|/run/shm/*) return 1 ;;
  esac
  return 0
}

while [[ "$PREFIX" == */ && "$PREFIX" != "/" ]]; do PREFIX="${PREFIX%/}"; done
is_safe_dir "$PREFIX" || usage_error "refusing install folder '$PREFIX' (use an absolute path outside /tmp, without '..' or ':')"

SCRATCH="${TMPDIR:-}"
while [[ "$SCRATCH" == */ && "$SCRATCH" != "/" ]]; do SCRATCH="${SCRATCH%/}"; done
if [[ -z "$SCRATCH" ]] || ! is_safe_dir "$SCRATCH"; then
  SCRATCH="$HOME/.cache/zpeek-install"
  is_safe_dir "$SCRATCH" || die "no safe scratch folder found (set TMPDIR to a folder outside /tmp)"
fi

DEST="$PREFIX/zpeek"

is_zpeek_binary() {
  [[ -f "$1" ]] && (LC_ALL=C "$TR" -c '\040-\176' '\n' < "$1" 2>/dev/null || true) | LC_ALL=C "$AWK" 'index($0, "zero-scan X-ray for Parquet") { f=1; exit } END { if (f) exit 0; exit 1 }'
}

if [[ "$DO_UNINSTALL" -eq 1 ]]; then
  if [[ ! -e "$DEST" && ! -L "$DEST" ]]; then
    echo "Nothing to remove: $DEST does not exist."
    exit 0
  fi
  is_zpeek_binary "$DEST" || die "$DEST is not a zpeek binary, leaving it alone"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[dry-run] $DEST --unwire-agents"
    echo "[dry-run] rm -f $DEST"
    exit 0
  fi
  ZPEEK_NO_AUTO_UPDATE=1 "$DEST" --unwire-agents || echo "note: could not remove agent skill files" >&2
  rm -f "$DEST"
  echo "Removed $DEST. The cache in ${ZPEEK_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/zpeek} was kept and is safe to delete."
  exit 0
fi

if [[ -e "$DEST" || -L "$DEST" ]]; then
  [[ ! -d "$DEST" ]] || die "$DEST is a folder"
  is_zpeek_binary "$DEST" || die "$DEST exists and is not zpeek, refusing to replace it"
fi

VERSION="${ZPEEK_VERSION:-}"
VERSION="${VERSION#v}"
if [[ -n "$VERSION" && ! "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$ ]]; then
  usage_error "invalid ZPEEK_VERSION '$VERSION'"
fi

# Release targets for this machine, best first.
release_targets() {
  case "$(uname -s)/$(uname -m)" in
    Linux/x86_64|Linux/amd64)   echo "x86_64-unknown-linux-musl x86_64-unknown-linux-gnu" ;;
    Linux/aarch64|Linux/arm64)  echo "aarch64-unknown-linux-musl aarch64-unknown-linux-gnu" ;;
    Darwin/arm64)               echo "aarch64-apple-darwin" ;;
    Darwin/x86_64)
      if [[ "$(/usr/sbin/sysctl -n hw.optional.arm64 2>/dev/null || echo 0)" == "1" ]]; then
        echo "aarch64-apple-darwin x86_64-apple-darwin"
      else
        echo "x86_64-apple-darwin"
      fi ;;
  esac
}

# Where this script lives, when it was not piped into bash.
HERE=""
if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
  HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
fi
CHECKOUT=""
if [[ -n "$HERE" && -f "$HERE/../Cargo.toml" ]] && grep -q '^name = "zenpeek"$' "$HERE/../Cargo.toml"; then
  CHECKOUT="$(cd "$HERE/.." && pwd -P)"
fi

TARGETS="$(release_targets)"
RELEASE_URL="https://github.com/$REPO_SLUG/releases/latest/download"
[[ -z "$VERSION" ]] || RELEASE_URL="https://github.com/$REPO_SLUG/releases/download/v$VERSION"
USE_BESIDE=0
if [[ -n "$HERE" && -z "${ZPEEK_VERSION:-}" && "${ZPEEK_BUILD_FROM_SOURCE:-0}" != "1" ]] && is_zpeek_binary "$HERE/zpeek"; then
  USE_BESIDE=1
fi

if [[ "$DRY_RUN" -eq 1 ]]; then
  if [[ "$USE_BESIDE" -eq 1 ]]; then
    echo "[dry-run] use the zpeek binary next to this script: $HERE/zpeek"
  elif [[ -n "$TARGETS" && "${ZPEEK_BUILD_FROM_SOURCE:-0}" != "1" ]]; then
    echo "[dry-run] download $RELEASE_URL (target ${TARGETS%% *}) into $SCRATCH"
    echo "[dry-run] verify the archive against SHA256SUMS"
    echo "[dry-run] if no release is available, build from source with cargo"
  else
    echo "[dry-run] build from source with cargo (${CHECKOUT:-git clone of https://github.com/$REPO_SLUG})"
  fi
  echo "[dry-run] install $DEST"
  exit 0
fi

WORK=""
STAGED=""
cleanup() {
  [[ -z "$STAGED" ]] || rm -f "$STAGED" 2>/dev/null || true
  [[ -z "$WORK" ]] || rm -rf "$WORK" 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

mkdir -p "$SCRATCH"
WORK="$(mktemp -d "$SCRATCH/zpeek-install.XXXXXX")"

download() {
  if command -v curl >/dev/null 2>&1; then
    curl --proto '=https' --tlsv1.2 -fsSL --connect-timeout 15 --max-time 180 -o "$2" -- "$1" 2>/dev/null
    return $?
  fi
  if command -v wget >/dev/null 2>&1 \
    && (wget --help 2>&1 || true) | LC_ALL=C "$AWK" 'index($0, "--https-only") { f=1 } END { if (f) exit 0; exit 1 }'; then
    wget -q --https-only -T 30 -O "$2" -- "$1" 2>/dev/null
    return $?
  fi
  return 1
}

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | "$AWK" '{ print tolower($1); exit }'
  elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | "$AWK" '{ print tolower($1); exit }'
  elif command -v sha256 >/dev/null 2>&1; then sha256 -q "$1" | "$AWK" '{ print tolower($1); exit }'
  elif command -v openssl >/dev/null 2>&1; then openssl dgst -sha256 "$1" | "$AWK" '{ print tolower($NF); exit }'
  else return 1
  fi
}

BIN=""

# Sets BIN on success. Returns 1 when no usable release exists. Exits on a failed checksum.
fetch_release() {
  local target name want got entries out
  [[ -n "$TARGETS" ]] || return 1
  download "$RELEASE_URL/SHA256SUMS" "$WORK/SHA256SUMS" || return 1
  for target in $TARGETS; do
    name="$(LC_ALL=C "$AWK" -v t="-$target.tar.gz" '
      { f = $2; sub(/\r$/, "", f); sub(/^\*/, "", f) }
      f ~ /^zenpeek-[0-9A-Za-z_.+-]+$/ && substr(f, length(f) - length(t) + 1) == t { print f; exit }
    ' "$WORK/SHA256SUMS")"
    [[ -n "$name" ]] || continue
    echo "Downloading $name ..."
    download "$RELEASE_URL/$name" "$WORK/$name" || continue
    want="$(LC_ALL=C "$AWK" -v n="$name" '{ f = $2; sub(/\r$/, "", f); sub(/^\*/, "", f) } f == n { print tolower($1); exit }' "$WORK/SHA256SUMS")"
    got="$(sha256_of "$WORK/$name")" || die "need sha256sum, shasum, sha256, or openssl to verify the download"
    [[ ${#want} -eq 64 && "$got" == "$want" ]] || die "checksum mismatch for $name, nothing was installed"
    echo "Checksum verified."
    LC_ALL=C TAR_OPTIONS= "$TAR_BIN" -tvzf "$WORK/$name" | LC_ALL=C "$AWK" 'NF && !/^[-d]/{bad=1;exit} END{exit (bad ? 1 : 0)}' \
      || die "$name contains links or special files"
    entries="$(LC_ALL=C TAR_OPTIONS= "$TAR_BIN" -tzf "$WORK/$name")" || die "$name is not a valid archive"
    [[ -n "$entries" ]] || die "$name is empty"
    printf '%s\n' "$entries" | LC_ALL=C "$AWK" '/^[\/\\ ]|:|(^|[\/\\])[ \t]*\.\.[ \t]*([\/\\]|$)/{bad=1;exit} END{exit (bad ? 1 : 0)}' \
      || die "$name contains an unsafe path"
    out="$WORK/$target"
    mkdir "$out"
    LC_ALL=C TAR_OPTIONS= "$TAR_BIN" --no-same-owner --no-same-permissions -xzf "$WORK/$name" -C "$out" 2>/dev/null \
      || LC_ALL=C TAR_OPTIONS= "$TAR_BIN" -o -xzf "$WORK/$name" -C "$out" \
      || die "could not unpack $name"
    BIN="$out/${name%.tar.gz}/zpeek"
    if [[ -f "$BIN" && ! -L "$BIN" ]] && chmod 0755 "$BIN" && ZPEEK_NO_AUTO_UPDATE=1 "$BIN" --version >/dev/null 2>&1; then
      return 0
    fi
    BIN=""
    echo "note: the $target build does not run on this machine" >&2
  done
  return 1
}

build_from_source() {
  local src="$CHECKOUT"
  command -v cargo >/dev/null 2>&1 || die "no prebuilt release for this machine, and cargo was not found (install Rust 1.89+ from https://rustup.rs)"
  if [[ -z "$src" ]]; then
    command -v git >/dev/null 2>&1 || die "git is needed to fetch the source"
    src="$WORK/src"
    if [[ -n "$VERSION" ]]; then
      git clone --quiet --depth 1 --branch "v$VERSION" "https://github.com/$REPO_SLUG.git" "$src"
    else
      git clone --quiet --depth 1 "https://github.com/$REPO_SLUG.git" "$src"
    fi
  fi
  echo "Building zpeek from source ..."
  (cd "$src" && TMPDIR="$WORK" CARGO_TARGET_DIR="$WORK/target" cargo build --locked --release --bin zpeek)
  BIN="$WORK/target/release/zpeek"
  [[ -f "$BIN" && ! -L "$BIN" ]] || die "the build did not produce a zpeek binary"
}

if [[ "$USE_BESIDE" -eq 1 ]]; then
  BIN="$HERE/zpeek"
elif [[ "${ZPEEK_BUILD_FROM_SOURCE:-0}" == "1" ]]; then
  build_from_source
elif ! fetch_release; then
  echo "note: no prebuilt release available, building from source instead" >&2
  build_from_source
fi

mkdir -p "$PREFIX"
STAGED="$(mktemp "$PREFIX/.zpeek.new.XXXXXX")"
cp "$BIN" "$STAGED"
chmod 0755 "$STAGED"
INSTALLED="$(ZPEEK_NO_AUTO_UPDATE=1 "$STAGED" --version)" || die "the new binary does not run on this machine"
mv -f "$STAGED" "$DEST"
STAGED=""

echo "Installed $INSTALLED to $DEST"
echo "Try: zpeek <file>    For coding agents: zpeek --audit-agents --fix"
case ":${PATH:-}:" in
  *":$PREFIX:"*) ;;
  *) printf 'note: %s is not on your PATH. Add this to your shell profile:\n  export PATH="%s:$PATH"\n' "$PREFIX" "$PREFIX" ;;
esac
