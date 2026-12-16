#!/bin/sh
set -eu

REPO_RAW="${CODEX_RAW_URL:-https://raw.githubusercontent.com/Ultrokz/CodexLibDumper/main}"
REPO_GIT="${CODEX_GIT_URL:-https://github.com/Ultrokz/CodexLibDumper.git}"
REPO_TAR="${CODEX_TAR_URL:-https://github.com/Ultrokz/CodexLibDumper/archive/refs/heads/main.tar.gz}"
REPO_API="https://api.github.com/repos/Ultrokz/CodexLibDumper/releases/latest"
INSTALL_DIR="${CODEX_HOME:-$HOME/.codexlibdumper}"
RUN_AFTER=0
FORCE_BUILD=0

for arg in "$@"; do
    case "$arg" in
        --run) RUN_AFTER=1 ;;
        --build) FORCE_BUILD=1 ;;
        -h|--help)
            cat << 'EOF'
CodexLibDumper Installer (Android Termux / Linux / macOS)

Usage:
  curl -fsSL https://raw.githubusercontent.com/Ultrokz/CodexLibDumper/main/install.sh | sh
  sh install.sh [--run] [--build]

Options:
  --run      Launch CodexLibDumper (Auto.sh) immediately after install
  --build    Compile CodexLibDumper natively from source using Cargo
  -h, --help Show installer options
EOF
            exit 0
            ;;
    esac
done

if [ "${CODEX_RUN:-0}" = "1" ]; then
    RUN_AFTER=1
fi

if [ -t 1 ]; then
    C_RST='\033[0m'
    C_CYN='\033[1;36m'
    C_GRN='\033[1;32m'
    C_YLW='\033[1;33m'
    C_RED='\033[1;31m'
    C_WHT='\033[1;37m'
else
    C_RST='' C_CYN='' C_GRN='' C_YLW='' C_RED='' C_WHT=''
fi

say()  { printf '%b\n' "${C_CYN}[*]${C_RST} $1"; }
ok()   { printf '%b\n' "${C_GRN}[+]${C_RST} $1"; }
warn() { printf '%b\n' "${C_YLW}[!]${C_RST} $1"; }
err()  { printf '%b\n' "${C_RED}[ERROR]${C_RST} $1" >&2; }

fetch_file() {
    _url="$1"
    _dst="$2"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$_url" -o "$_dst"
    elif command -v wget >/dev/null 2>&1; then
        wget -qO "$_dst" "$_url"
    else
        err "Neither curl nor wget is available."
        exit 1
    fi
}

clear_quarantine() {
    if command -v xattr >/dev/null 2>&1; then
        xattr -d com.apple.quarantine "$1" 2>/dev/null || true
    fi
}

HOST_OS="$(uname -s 2>/dev/null || printf 'Linux')"
HOST_ARCH="$(uname -m 2>/dev/null || printf 'unknown')"

# Termux reports Linux via uname; treat it as Android so the bundled aarch64
# binary is selected instead of a glibc release or a native rebuild.
if [ "$HOST_OS" = "Linux" ] && { [ -n "${TERMUX_VERSION:-}" ] || [ -d "/data/data/com.termux/files/usr" ] || [ "$(uname -o 2>/dev/null || true)" = "Android" ]; }; then
    HOST_OS="Android"
fi

# Detect writable bin directory on PATH
if [ -n "${PREFIX:-}" ] && [ -d "$PREFIX/bin" ] && [ -w "$PREFIX/bin" ]; then
    BIN_DIR="$PREFIX/bin"
elif [ -d "/data/data/com.termux/files/usr/bin" ] && [ -w "/data/data/com.termux/files/usr/bin" ]; then
    BIN_DIR="/data/data/com.termux/files/usr/bin"
elif [ "$HOST_OS" = "Darwin" ] && [ -d "/opt/homebrew/bin" ] && [ -w "/opt/homebrew/bin" ]; then
    BIN_DIR="/opt/homebrew/bin"
elif [ -d "/usr/local/bin" ] && [ -w "/usr/local/bin" ]; then
    BIN_DIR="/usr/local/bin"
else
    BIN_DIR="${XDG_BIN_HOME:-$HOME/.local/bin}"
fi

mkdir -p "$INSTALL_DIR/Dumpers" "$BIN_DIR"

say "Installing CodexLibDumper into ${C_WHT}${INSTALL_DIR}${C_RST} (${HOST_OS}/${HOST_ARCH})..."
fetch_file "$REPO_RAW/Auto.sh" "$INSTALL_DIR/Auto.sh.tmp"
mv -f "$INSTALL_DIR/Auto.sh.tmp" "$INSTALL_DIR/Auto.sh"
chmod 755 "$INSTALL_DIR/Auto.sh"

DUMPER_BIN=""
BINARY_READY=0

if [ "$FORCE_BUILD" -eq 0 ]; then
    # 1. Check matching GitHub Release binary for Linux / macOS if published
    case "$HOST_OS:$HOST_ARCH" in
        Darwin:arm64|Darwin:aarch64) REL_PAT="CodexLibDumper-macos-arm64" ;;
        Darwin:x86_64|Darwin:amd64)  REL_PAT="CodexLibDumper-macos-x86_64" ;;
        Linux:x86_64|Linux:amd64)    REL_PAT="CodexLibDumper-linux-x86_64" ;;
        Linux:aarch64|Linux:arm64)   REL_PAT="CodexLibDumper-linux-aarch64" ;;
        *) REL_PAT="" ;;
    esac

    if [ -n "$REL_PAT" ] && command -v curl >/dev/null 2>&1; then
        REL_URL="$(curl -fsSL "$REPO_API" 2>/dev/null | grep -Eo "https://[^\"]*$REL_PAT[^\"]*" | head -n 1 || true)"
        if [ -n "$REL_URL" ]; then
            say "Downloading release binary (${REL_PAT})..."
            if fetch_file "$REL_URL" "$INSTALL_DIR/Dumpers/CodexLibDumper.tmp"; then
                chmod 755 "$INSTALL_DIR/Dumpers/CodexLibDumper.tmp"
                clear_quarantine "$INSTALL_DIR/Dumpers/CodexLibDumper.tmp"
                if "$INSTALL_DIR/Dumpers/CodexLibDumper.tmp" --help >/dev/null 2>&1; then
                    mv -f "$INSTALL_DIR/Dumpers/CodexLibDumper.tmp" "$INSTALL_DIR/Dumpers/CodexLibDumper"
                    DUMPER_BIN="$INSTALL_DIR/Dumpers/CodexLibDumper"
                    BINARY_READY=1
                    ok "Verified release binary on ${HOST_OS}/${HOST_ARCH}."
                else
                    rm -f "$INSTALL_DIR/Dumpers/CodexLibDumper.tmp"
                fi
            fi
        fi
    fi

    # 2. Check bundled Android aarch64 binary directly on compatible Android/Termux hosts
    if [ "$BINARY_READY" -eq 0 ]; then
        say "Checking bundled binary (Dumpers/CodexLibDumper.so)..."
        if fetch_file "$REPO_RAW/Dumpers/CodexLibDumper.so" "$INSTALL_DIR/Dumpers/CodexLibDumper.so.tmp"; then
            chmod 755 "$INSTALL_DIR/Dumpers/CodexLibDumper.so.tmp"
            if "$INSTALL_DIR/Dumpers/CodexLibDumper.so.tmp" --help >/dev/null 2>&1; then
                mv -f "$INSTALL_DIR/Dumpers/CodexLibDumper.so.tmp" "$INSTALL_DIR/Dumpers/CodexLibDumper.so"
                DUMPER_BIN="$INSTALL_DIR/Dumpers/CodexLibDumper.so"
                BINARY_READY=1
                ok "Verified prebuilt binary on ${HOST_OS}/${HOST_ARCH}."
            else
                rm -f "$INSTALL_DIR/Dumpers/CodexLibDumper.so.tmp"
                warn "Bundled Android aarch64 binary does not match ${HOST_OS}/${HOST_ARCH}; building natively from source..."
            fi
        fi
    fi
fi

if [ "$BINARY_READY" -eq 0 ]; then
    if ! command -v cargo >/dev/null 2>&1; then
        err "Rust compiler ('cargo') is required to build CodexLibDumper natively for ${HOST_OS}/${HOST_ARCH}."
        case "$HOST_OS" in
            Darwin)
                printf 'Install Xcode CLT + Rust and re-run:\n' >&2
                printf '  xcode-select --install 2>/dev/null || true\n' >&2
                printf '  curl --proto '\''=https'\'' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y\n' >&2
                printf '  . "$HOME/.cargo/env"\n' >&2
                printf '  curl -fsSL %s/install.sh | sh\n' "$REPO_RAW" >&2
                ;;
            *)
                printf 'Install Rust (and cc linker) and re-run:\n' >&2
                printf '  curl --proto '\''=https'\'' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y\n' >&2
                printf '  . "$HOME/.cargo/env"\n' >&2
                printf '  curl -fsSL %s/install.sh | sh\n' "$REPO_RAW" >&2
                ;;
        esac
        exit 1
    fi

    SRC_DIR="$INSTALL_DIR/src_repo"
    rm -rf "$SRC_DIR"
    if command -v git >/dev/null 2>&1; then
        say "Cloning repository source..."
        git clone --depth 1 "$REPO_GIT" "$SRC_DIR"
    elif command -v tar >/dev/null 2>&1; then
        say "Downloading source archive..."
        mkdir -p "$SRC_DIR"
        fetch_file "$REPO_TAR" "$INSTALL_DIR/src.tar.gz"
        tar -xzf "$INSTALL_DIR/src.tar.gz" -C "$SRC_DIR" --strip-components=1
        rm -f "$INSTALL_DIR/src.tar.gz"
    else
        err "Neither 'git' nor 'tar' is available to fetch source code."
        exit 1
    fi

    say "Building native CodexLibDumper release binary via Cargo..."
    CARGO_TARGET_DIR="$INSTALL_DIR/cargo_target" \
        cargo build --release --locked --manifest-path "$SRC_DIR/Cargo.toml"
    rm -f "$INSTALL_DIR/Dumpers/CodexLibDumper.so"
    cp -f "$INSTALL_DIR/cargo_target/release/CodexLibDumper" "$INSTALL_DIR/Dumpers/CodexLibDumper"
    chmod 755 "$INSTALL_DIR/Dumpers/CodexLibDumper"
    clear_quarantine "$INSTALL_DIR/Dumpers/CodexLibDumper"
    rm -rf "$INSTALL_DIR/cargo_target" "$SRC_DIR"
    DUMPER_BIN="$INSTALL_DIR/Dumpers/CodexLibDumper"
    BINARY_READY=1
    ok "Built native binary for ${HOST_OS}/${HOST_ARCH}."
fi

cat > "$BIN_DIR/codexlibdumper" << EOF
#!/bin/sh
exec sh "$INSTALL_DIR/Auto.sh" "\$@"
EOF
chmod 755 "$BIN_DIR/codexlibdumper"

cat > "$BIN_DIR/CodexLibDumper" << EOF
#!/bin/sh
exec "$DUMPER_BIN" "\$@"
EOF
chmod 755 "$BIN_DIR/CodexLibDumper"

ok "Installed commands:"
printf '  - %s/codexlibdumper  (Interactive / CLI Auto.sh launcher)\n' "$BIN_DIR"
printf '  - %s/CodexLibDumper  (Direct native CLI binary)\n' "$BIN_DIR"

case ":${PATH:-}:" in
    *":$BIN_DIR:"*) ;;
    *)
        warn "$BIN_DIR is not in your PATH."
        case "${SHELL:-}" in
            */zsh)  printf '  echo '\''export PATH="%s:$PATH"'\'' >> ~/.zshrc && . ~/.zshrc\n' "$BIN_DIR" ;;
            */bash) printf '  echo '\''export PATH="%s:$PATH"'\'' >> ~/.bashrc && . ~/.bashrc\n' "$BIN_DIR" ;;
            *)      printf '  export PATH="%s:$PATH"\n' "$BIN_DIR" ;;
        esac
        ;;
esac

if [ "$RUN_AFTER" -eq 1 ]; then
    if [ -t 0 ]; then
        exec sh "$INSTALL_DIR/Auto.sh"
    elif [ -r /dev/tty ]; then
        exec sh "$INSTALL_DIR/Auto.sh" < /dev/tty
    else
        warn "No interactive TTY available; launch manually with: codexlibdumper"
    fi
else
    printf '\nRun anytime with:\n  %s\n' "codexlibdumper"
fi
