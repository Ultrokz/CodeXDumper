#!/bin/sh
set -eu

REPO_RAW="${CODEX_RAW_URL:-https://raw.githubusercontent.com/Ultrokz/CodeXDumper/main}"
REPO_GIT="${CODEX_GIT_URL:-https://github.com/Ultrokz/CodeXDumper.git}"
INSTALL_DIR="${CODEX_HOME:-$HOME/.codexdumper}"
RUN_AFTER=0
FORCE_BUILD=0

for arg in "$@"; do
    case "$arg" in
        --run) RUN_AFTER=1 ;;
        --build) FORCE_BUILD=1 ;;
        -h|--help)
            cat << 'EOF'
CodeXDumper Installer (Android / Termux / Linux)

Usage:
  curl -fsSL https://raw.githubusercontent.com/Ultrokz/CodeXDumper/main/install.sh | sh
  sh install.sh [--run] [--build]

Options:
  --run      Launch CodeXDumper (Auto.sh) immediately after install
  --build    Build CodeXDumper from source using Cargo instead of prebuilt binary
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

# Detect bin directory on PATH
if [ -n "${PREFIX:-}" ] && [ -d "$PREFIX/bin" ] && [ -w "$PREFIX/bin" ]; then
    BIN_DIR="$PREFIX/bin"
elif [ -d "/data/data/com.termux/files/usr/bin" ] && [ -w "/data/data/com.termux/files/usr/bin" ]; then
    BIN_DIR="/data/data/com.termux/files/usr/bin"
else
    BIN_DIR="${XDG_BIN_HOME:-$HOME/.local/bin}"
fi

mkdir -p "$INSTALL_DIR/Dumpers" "$BIN_DIR"

say "Installing CodeXDumper into ${C_WHT}${INSTALL_DIR}${C_RST}..."
fetch_file "$REPO_RAW/Auto.sh" "$INSTALL_DIR/Auto.sh.tmp"
mv -f "$INSTALL_DIR/Auto.sh.tmp" "$INSTALL_DIR/Auto.sh"
chmod 755 "$INSTALL_DIR/Auto.sh"

BINARY_READY=0
if [ "$FORCE_BUILD" -eq 0 ]; then
    say "Fetching native binary (Dumpers/CodeXDumper.so)..."
    if fetch_file "$REPO_RAW/Dumpers/CodeXDumper.so" "$INSTALL_DIR/Dumpers/CodeXDumper.so.tmp"; then
        chmod 755 "$INSTALL_DIR/Dumpers/CodeXDumper.so.tmp"
        if "$INSTALL_DIR/Dumpers/CodeXDumper.so.tmp" --help >/dev/null 2>&1; then
            mv -f "$INSTALL_DIR/Dumpers/CodeXDumper.so.tmp" "$INSTALL_DIR/Dumpers/CodeXDumper.so"
            BINARY_READY=1
            ok "Prebuilt binary verified on this host ($(uname -m 2>/dev/null || printf 'unknown'))."
        else
            rm -f "$INSTALL_DIR/Dumpers/CodeXDumper.so.tmp"
            warn "Prebuilt binary is for Android aarch64 and cannot execute directly on this host."
        fi
    fi
fi

if [ "$BINARY_READY" -eq 0 ]; then
    if command -v cargo >/dev/null 2>&1 && command -v git >/dev/null 2>&1; then
        say "Building native CodeXDumper binary from source via Cargo..."
        SRC_DIR="$INSTALL_DIR/src_repo"
        rm -rf "$SRC_DIR"
        git clone --depth 1 "$REPO_GIT" "$SRC_DIR"
        CARGO_TARGET_DIR="$INSTALL_DIR/cargo_target" \
            cargo build --release --locked --manifest-path "$SRC_DIR/Cargo.toml"
        cp -f "$INSTALL_DIR/cargo_target/release/CodeXDumper" "$INSTALL_DIR/Dumpers/CodeXDumper.so"
        chmod 755 "$INSTALL_DIR/Dumpers/CodeXDumper.so"
        rm -rf "$INSTALL_DIR/cargo_target" "$SRC_DIR"
        BINARY_READY=1
        ok "Built native binary from source."
    else
        err "Host requires building from source, but 'cargo' and 'git' were not found."
        printf 'Install Rust + git (e.g. pkg install rust git, or https://rustup.rs) and re-run:\n' >&2
        printf '  curl -fsSL %s/install.sh | sh -s -- --build\n' "$REPO_RAW" >&2
        exit 1
    fi
fi

cat > "$BIN_DIR/codexdumper" << EOF
#!/bin/sh
exec sh "$INSTALL_DIR/Auto.sh" "\$@"
EOF
chmod 755 "$BIN_DIR/codexdumper"

cat > "$BIN_DIR/CodeXDumper" << EOF
#!/bin/sh
exec "$INSTALL_DIR/Dumpers/CodeXDumper.so" "\$@"
EOF
chmod 755 "$BIN_DIR/CodeXDumper"

ok "Installed launchers:"
printf '  - %s/codexdumper  (Interactive / CLI Auto.sh launcher)\n' "$BIN_DIR"
printf '  - %s/CodeXDumper  (Direct native CLI binary)\n' "$BIN_DIR"

case ":${PATH:-}:" in
    *":$BIN_DIR:"*) ;;
    *)
        warn "$BIN_DIR is not in your PATH. Add it with:"
        printf '  export PATH="%s:$PATH"\n' "$BIN_DIR"
        ;;
esac

if [ "$RUN_AFTER" -eq 1 ]; then
    if [ -t 0 ]; then
        exec sh "$INSTALL_DIR/Auto.sh"
    elif [ -r /dev/tty ]; then
        exec sh "$INSTALL_DIR/Auto.sh" </dev/tty
    else
        warn "No interactive TTY available; launch manually with: codexdumper"
    fi
else
    printf '\nRun anytime with:\n  %s\n' "codexdumper"
fi
