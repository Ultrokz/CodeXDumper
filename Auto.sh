#!/bin/sh
set -u

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
if [ -d "/storage/emulated/0" ] && [ -w "/storage/emulated/0" ]; then
    DEFAULT_ROOT="/storage/emulated/0/il2cppdump"
else
    DEFAULT_ROOT="${HOME:-$SCRIPT_DIR}/il2cppdump"
fi
DUMP_ROOT="${DUMP_ROOT:-$DEFAULT_ROOT}"
APP_VERSION="v2.0"

# ==========================================
#              ANSI PALETTE
# ==========================================
if [ -t 1 ]; then
    RESET='\033[0m'
    BOLD='\033[1m'
    DIM='\033[2m'
    RED='\033[1;31m'
    GREEN='\033[1;32m'
    YELLOW='\033[1;33m'
    BLUE='\033[1;34m'
    MAGENTA='\033[1;35m'
    CYAN='\033[1;36m'
    WHITE='\033[1;37m'
    GRAY='\033[0;37m'
else
    RESET='' BOLD='' DIM=''
    RED='' GREEN='' YELLOW=''
    BLUE='' MAGENTA='' CYAN=''
    WHITE='' GRAY=''
fi

# ==========================================
#           DYNAMIC BOX ENGINE
# ==========================================
detect_cols() {
    _c=""
    if [ -t 1 ] && command -v stty >/dev/null 2>&1; then
        _sz="$(stty size 2>/dev/null || stty size < /dev/tty 2>/dev/null || true)"
        case "$_sz" in
            *" "*) _c="${_sz##* }" ;;
        esac
    fi
    if [ -z "$_c" ] && [ -n "${COLUMNS:-}" ]; then
        _c="$COLUMNS"
    fi
    case "$_c" in
        ""|*[!0-9]*) _c=64 ;;
    esac
    [ "$_c" -lt 48 ] && _c=48
    [ "$_c" -gt 76 ] && _c=76
    printf '%s' "$_c"
}

repeat_char() {
    _ch="$1"
    _cnt="$2"
    _out=""
    _k=0
    while [ "$_k" -lt "$_cnt" ]; do
        _out="${_out}${_ch}"
        _k=$((_k + 1))
    done
    printf '%s' "$_out"
}

BOX_W="$(detect_cols)"
INNER_W=$((BOX_W - 2))
HLINE="$(repeat_char '─' "$INNER_W")"
RULE_LINE="$(repeat_char '─' "$BOX_W")"

disp_len() {
    _s="$1"
    _n="$(printf '%s' "$_s" | wc -m 2>/dev/null || printf '%s' "${#_s}")"
    _n="${_n#"${_n%%[![:space:]]*}"}"
    _n="${_n%"${_n##*[![:space:]]}"}"
    printf '%s' "${_n:-${#_s}}"
}

fit_tail() {
    _txt="$1"
    _max="$2"
    [ "$_max" -lt 6 ] && _max=6
    _len="$(disp_len "$_txt")"
    if [ "$_len" -le "$_max" ]; then
        printf '%s' "$_txt"
        return
    fi
    _keep=$((_max - 3))
    _cut=$((_len - _keep))
    printf '...%s' "$(printf '%s' "$_txt" | awk -v s="$((_cut + 1))" '{print substr($0, s)}' 2>/dev/null || printf '%s' "${_txt##*/}")"
}

fit_head() {
    _txt="$1"
    _max="$2"
    _len="$(disp_len "$_txt")"
    if [ "$_len" -le "$_max" ]; then
        printf '%s' "$_txt"
        return
    fi
    _keep=$((_max - 3))
    [ "$_keep" -lt 1 ] && _keep=1
    printf '%s...' "$(printf '%s' "$_txt" | awk -v n="$_keep" '{print substr($0, 1, n)}' 2>/dev/null || printf '%s' "$_txt")"
}

box_top() {
    printf '%b\n' "${CYAN}╭${HLINE}╮${RESET}"
}

box_mid() {
    printf '%b\n' "${CYAN}├${HLINE}┤${RESET}"
}

box_bot() {
    printf '%b\n' "${CYAN}╰${HLINE}╯${RESET}"
}

box_line_plain() {
    _plain="$1"
    _color="${2:-$WHITE}"
    _max=$((INNER_W - 2))
    _vis="$(fit_head "$_plain" "$_max")"
    _vlen="$(disp_len "$_vis")"
    _pad=$((INNER_W - 2 - _vlen))
    [ "$_pad" -lt 0 ] && _pad=0
    _sp="$(repeat_char ' ' "$_pad")"
    printf '%b\n' "${CYAN}│${RESET} ${_color}${_vis}${RESET}${_sp} ${CYAN}│${RESET}"
}

box_kv() {
    _key="$1"
    _val="$2"
    _vcol="${3:-$WHITE}"
    _klen="$(disp_len "$_key")"
    _max_val=$((INNER_W - 3 - _klen))
    _vis="$(fit_tail "$_val" "$_max_val")"
    _vlen="$(disp_len "$_vis")"
    _pad=$((INNER_W - 3 - _klen - _vlen))
    [ "$_pad" -lt 0 ] && _pad=0
    _sp="$(repeat_char ' ' "$_pad")"
    printf '%b\n' "${CYAN}│${RESET} ${DIM}${_key}${RESET} ${_vcol}${_vis}${RESET}${_sp} ${CYAN}│${RESET}"
}

box_artifact() {
    _name="$1"
    _size="$2"
    _slen="$(disp_len "$_size")"
    _max_name=$((INNER_W - 5 - _slen))
    [ "$_max_name" -lt 8 ] && _max_name=8
    _vname="$(fit_head "$_name" "$_max_name")"
    _nlen="$(disp_len "$_vname")"
    _gap=$((INNER_W - 4 - _nlen - _slen))
    [ "$_gap" -lt 1 ] && _gap=1
    _sp="$(repeat_char ' ' "$_gap")"
    printf '%b\n' "${CYAN}│${RESET} ${GREEN}✓${RESET} ${WHITE}${_vname}${RESET}${_sp}${DIM}${_size}${RESET} ${CYAN}│${RESET}"
}

rule() {
    printf '%b\n' "${DIM}${RULE_LINE}${RESET}"
}

success() {
    printf '%b\n' "  ${GREEN}[+]${RESET} $*"
}

info() {
    printf '%b\n' "  ${CYAN}[*]${RESET} $*"
}

warning() {
    printf '%b\n' "  ${YELLOW}[!]${RESET} $*"
}

error() {
    printf '%b\n' "  ${RED}[ERROR]${RESET} $*" >&2
}

step_bar() {
    _step="$1"
    _total="$2"
    _title="$3"
    case "$_step" in
        1) _bar="${CYAN}██${DIM}──────────${RESET} ${WHITE}20%${RESET}" ;;
        2) _bar="${CYAN}█████${DIM}───────${RESET} ${WHITE}40%${RESET}" ;;
        3) _bar="${CYAN}███████${DIM}─────${RESET} ${WHITE}60%${RESET}" ;;
        4) _bar="${CYAN}██████████${DIM}──${RESET} ${WHITE}80%${RESET}" ;;
        *) _bar="${GREEN}████████████${RESET} ${GREEN}100%${RESET}" ;;
    esac
    printf '\n%b\n' "  ${BLUE}[${_step}/${_total}]${RESET} ${WHITE}${_title}${RESET}  ${_bar}"
    rule
}

check_exit_cmd() {
    _chk="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
    case "$_chk" in
        q|quit|exit)
            warning "Exiting CodeX Dumper."
            exit 0
            ;;
    esac
}

normalize_arch() {
    _raw="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
    case "$_raw" in
        ""|0|auto) printf 'auto' ;;
        1|arm64|aarch64|arm64-v8a|arm64v8a|v8a) printf 'arm64' ;;
        2|arm32|arm|armeabi-v7a|armeabi|armv7|v7a) printf 'arm32' ;;
        3|x86_64|x64|amd64|x86-64) printf 'x86_64' ;;
        4|x86|i386|i686|ia32) printf 'x86' ;;
        *) return 1 ;;
    esac
}

arch_label() {
    case "$1" in
        auto)   printf 'Auto-Detect (Any ELF Arch)' ;;
        arm64)  printf 'ARM64 (aarch64)' ;;
        arm32)  printf 'ARM32 (armeabi-v7a)' ;;
        x86_64) printf 'x86_64 (amd64)' ;;
        x86)    printf 'x86 (i686 / i386)' ;;
        *)      printf '%s' "$1" ;;
    esac
}

header() {
    _mode="${1:-full}"
    if [ "$_mode" = "full" ]; then
        [ -t 1 ] && clear 2>/dev/null || true
    fi

    if [ "$BOX_W" -ge 54 ]; then
        _indent=$(( (BOX_W - 43) / 2 ))
        _pad="$(repeat_char ' ' "$_indent")"
        printf '%b\n' "${CYAN}"
        printf '%s ██████╗ ██████╗ ██████╗ ███████╗██╗  ██╗\n' "$_pad"
        printf '%s██╔════╝██╔═══██╗██╔══██╗██╔════╝╚██╗██╔╝\n' "$_pad"
        printf '%s██║     ██║   ██║██║  ██║█████╗   ╚███╔╝ \n' "$_pad"
        printf '%s██║     ██║   ██║██║  ██║██╔══╝   ██╔██╗ \n' "$_pad"
        printf '%s╚██████╗╚██████╔╝██████╔╝███████╗██╔╝ ██╗\n' "$_pad"
        printf '%s ╚═════╝ ╚═════╝ ╚═════╝ ╚══════╝╚═╝  ╚═╝\n' "$_pad"
        printf '%b' "${RESET}"
    fi

    box_top
    _title_txt="CodeX DUMPER ${APP_VERSION} · @CodeXOIX"
    _tlen="$(disp_len "$_title_txt")"
    _tpad=$((INNER_W - 2 - _tlen))
    [ "$_tpad" -lt 0 ] && _tpad=0
    _tsp="$(repeat_char ' ' "$_tpad")"
    printf '%b\n' "${CYAN}│${RESET} ${WHITE}CodeX DUMPER ${APP_VERSION}${RESET} ${DIM}·${RESET} ${MAGENTA}@CodeXOIX${RESET}${_tsp} ${CYAN}│${RESET}"
    box_line_plain "IL2CPP Metadata · DWARF · Native ELF32/ELF64" "$GRAY"
    box_mid
    _host_os="$(uname -s 2>/dev/null || printf 'Unix')"
    _host_arch="$(uname -m 2>/dev/null || printf 'unknown')"
    box_kv "Host   :" "${_host_os}/${_host_arch}" "$CYAN"
    box_kv "Engine :" "$(basename "${DUMPER:-CodeXDumper.so}")" "$WHITE"
    box_kv "OutDir :" "${DUMP_ROOT}" "$GRAY"
    box_bot
}

# ==========================================
#              HELPERS
# ==========================================
strip_path() {
    s="$1"
    s="${s#"${s%%[![:space:]]*}"}"
    s="${s%"${s##*[![:space:]]}"}"

    case "$s" in
        \"*\") s="${s#\"}"; s="${s%\"}" ;;
        \'*\') s="${s#\'}"; s="${s%\'}" ;;
    esac

    printf '%s' "$s"
}

read_input() {
    printf '%b' "$1"
    IFS= read -r REPLY || REPLY=""
    REPLY="$(strip_path "$REPLY")"
}

human_size() {
    _f="$1"
    if [ ! -f "$_f" ]; then
        printf '0 B'
        return
    fi
    _bytes="$(wc -c < "$_f" 2>/dev/null || printf '0')"
    _bytes="${_bytes#"${_bytes%%[![:space:]]*}"}"
    _bytes="${_bytes%"${_bytes##*[![:space:]]}"}"
    case "$_bytes" in
        ""|*[!0-9]*) printf '? B'; return ;;
    esac
    if [ "$_bytes" -ge 1048576 ]; then
        _mb=$((_bytes / 1048576))
        _dec=$(( (_bytes % 1048576) * 10 / 1048576 ))
        printf '%s.%s MB' "$_mb" "$_dec"
    elif [ "$_bytes" -ge 1024 ]; then
        _kb=$((_bytes / 1024))
        printf '%s KB' "$_kb"
    else
        printf '%s B' "$_bytes"
    fi
}

extract_hex_prefix() {
    _bn="$(basename "$1")"
    case "$_bn" in
        *_*)
            _hex="${_bn%%_*}"
            if printf '%s' "$_hex" | grep -Eq '^[0-9a-fA-F]{6,}$'; then
                printf '%s' "$_hex"
                return
            fi
            ;;
    esac
    printf ''
}

# ==========================================
#          EXECUTION ENVIRONMENT
# ==========================================
SRC_DUMPER=""
for _cand_bin in \
    "$SCRIPT_DIR/Dumpers/CodeXDumper" \
    "$SCRIPT_DIR/Dumpers/CodeXDumper.so" \
    "/storage/emulated/0/Dumpers/CodeXDumper.so"
do
    if [ -f "$_cand_bin" ]; then
        SRC_DUMPER="$_cand_bin"
        break
    fi
done

if [ -z "$SRC_DUMPER" ]; then
    error "CodeXDumper binary not found inside $SCRIPT_DIR/Dumpers/."
    exit 1
fi

DUMPER=""
if [ -x "$SRC_DUMPER" ] && "$SRC_DUMPER" --help >/dev/null 2>&1; then
    DUMPER="$SRC_DUMPER"
else
    EXEC_DIR=""
    for cand in "${CODEX_EXEC_DIR:-}" "${TMPDIR:-}" "${HOME:-}" \
        "/data/data/com.termux/files/home" \
        "/data/local/tmp" \
        "/tmp" \
        "/data/data/bin.mt.plus/files" \
        "/data/data/bin.mt.plus/cache" \
        "/data/user/0/bin.mt.plus/files" \
        "/data/user/0/bin.mt.plus/cache"
    do
        if [ -n "$cand" ] && [ "$cand" != "/" ] &&
           [ -d "$cand" ] && [ -w "$cand" ]; then
            EXEC_DIR="$cand"
            break
        fi
    done

    if [ -z "$EXEC_DIR" ]; then
        error "No writable execution directory found."
        exit 1
    fi

    DUMPER="$EXEC_DIR/$(basename "$SRC_DUMPER")"
    if ! cp -f "$SRC_DUMPER" "$DUMPER"; then
        error "Unable to copy $(basename "$SRC_DUMPER") to $EXEC_DIR."
        exit 1
    fi

    chmod 755 "$DUMPER" || {
        error "Unable to set executable permissions on $DUMPER."
        exit 1
    }
fi

if [ $# -ge 3 ] && [ -n "${3:-}" ]; then
    DUMP_ROOT="$(strip_path "$3")"
fi

header full
success "Engine ready (${WHITE}$(basename "$DUMPER")${RESET}, ${DIM}$(human_size "$DUMPER")${RESET})"

# ==========================================
#        STEP 1: TARGET ARCHITECTURE
# ==========================================
step_bar 1 5 "TARGET ARCHITECTURE"

TARGET_ARCH="auto"

if [ $# -ge 5 ]; then
    TARGET_ARCH="$(normalize_arch "${5:-}")" || {
        error "Unsupported architecture '${5:-}'. Choose: auto, arm64, arm32, x86_64, x86"
        exit 1
    }
elif [ $# -ge 1 ]; then
    TARGET_ARCH="auto"
else
    printf '  %b\n' "${CYAN}[0]${RESET} ${WHITE}Auto-Detect${RESET}   ${DIM}(read from target ELF header)${RESET}"
    printf '  %b\n' "${CYAN}[1]${RESET} ${WHITE}arm64${RESET}         ${DIM}(aarch64 / arm64-v8a)${RESET}"
    printf '  %b\n' "${CYAN}[2]${RESET} ${WHITE}arm32${RESET}         ${DIM}(armeabi-v7a / arm)${RESET}"
    printf '  %b\n' "${CYAN}[3]${RESET} ${WHITE}x86_64${RESET}        ${DIM}(amd64 / x64 emulator)${RESET}"
    printf '  %b\n' "${CYAN}[4]${RESET} ${WHITE}x86${RESET}           ${DIM}(i386 / i686 emulator)${RESET}"
    printf '  %b\n\n' "${RED}[5]${RESET} ${WHITE}Exit${RESET}          ${DIM}(quit CodeX Dumper)${RESET}"
    while :; do
        read_input "  ${WHITE}Choose Arch [0-5 | exit, ENTER=Auto]: ${RESET}"
        _arch_chk="$(printf '%s' "$REPLY" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
        case "$_arch_chk" in
            5|q|quit|exit)
                warning "Exiting CodeX Dumper."
                exit 0
                ;;
        esac
        if TARGET_ARCH="$(normalize_arch "$REPLY")"; then
            break
        fi
        error "Invalid choice '${REPLY}'. Enter 0-4, arch name, or 5/exit"
        [ -t 0 ] || exit 1
    done
fi

TARGET_ARCH_LABEL="$(arch_label "$TARGET_ARCH")"
success "Arch selected: ${WHITE}${TARGET_ARCH_LABEL}${RESET}"

# ==========================================
#        STEP 2: METADATA / DWARF REF
# ==========================================
step_bar 2 5 "METADATA / DWARF (OPTIONAL)"
METADATA_FILE=""

if [ $# -ge 1 ]; then
    METADATA_FILE="$(strip_path "${1:-}")"
    case "$METADATA_FILE" in
        ""|-|none|NONE|skip|SKIP|0) METADATA_FILE="" ;;
        *)
            if [ ! -f "$METADATA_FILE" ]; then
                error "Metadata reference not found: $METADATA_FILE"
                exit 1
            fi
            ;;
    esac
else
    read_input "  ${WHITE}Metadata / DWARF [ENTER = ignore | path | exit]: ${RESET}"
    check_exit_cmd "$REPLY"
    case "$REPLY" in
        ""|-|none|NONE|skip|SKIP|0) METADATA_FILE="" ;;
        *) METADATA_FILE="$REPLY" ;;
    esac
fi

if [ -n "$METADATA_FILE" ] && [ ! -f "$METADATA_FILE" ]; then
    error "Metadata file not found: $METADATA_FILE"
    exit 1
fi

if [ -n "$METADATA_FILE" ]; then
    success "Reference: ${WHITE}$(basename "$METADATA_FILE")${RESET} ${DIM}($(human_size "$METADATA_FILE"))${RESET}"
else
    warning "Metadata / DWARF ignored (Metadata-Free Native Mode)"
fi

# ==========================================
#         STEP 3: MAIN TARGET LIBRARY
# ==========================================
step_bar 3 5 "TARGET LIBRARY (.SO)"

if [ $# -ge 2 ] && [ -n "${2:-}" ]; then
    LIB_PATH="$(strip_path "$2")"
else
    while :; do
        read_input "  ${WHITE}Main Library (.so path | exit): ${RESET}"
        check_exit_cmd "$REPLY"
        LIB_PATH="$REPLY"
        if [ -n "$LIB_PATH" ] && [ -f "$LIB_PATH" ]; then
            break
        fi

        error "Library not found: ${LIB_PATH:-<empty>}"
        [ -t 0 ] || exit 1
    done
fi

if [ ! -f "$LIB_PATH" ]; then
    error "Invalid main library: $LIB_PATH"
    exit 1
fi

success "Target: ${WHITE}$(basename "$LIB_PATH")${RESET} ${DIM}($(human_size "$LIB_PATH"))${RESET}"

# ==========================================
#          STEP 4: BASE ADDRESS
# ==========================================
step_bar 4 5 "BASE ADDRESS"

DEFAULT_ADDR="$(extract_hex_prefix "$LIB_PATH")"
START_ADDRESS="$DEFAULT_ADDR"

if [ $# -ge 4 ]; then
    USER_ADDR="$(strip_path "${4:-}")"
    case "$USER_ADDR" in
        ""|auto|AUTO) USER_ADDR="" ;;
        0x*|0X*) USER_ADDR="${USER_ADDR#??}" ;;
    esac
    START_ADDRESS="$USER_ADDR"
elif [ $# -lt 2 ]; then
    while :; do
        if [ -n "$DEFAULT_ADDR" ]; then
            read_input "  ${WHITE}Base VA [ENTER=0x$DEFAULT_ADDR | auto | hex | exit]: ${RESET}"
        else
            read_input "  ${WHITE}Base VA [ENTER=auto | hex | exit]: ${RESET}"
        fi
        check_exit_cmd "$REPLY"

        USER_ADDR="$REPLY"
        if [ -z "$USER_ADDR" ]; then
            START_ADDRESS="$DEFAULT_ADDR"
            break
        fi

        case "$USER_ADDR" in
            auto|AUTO)
                START_ADDRESS=""
                break
                ;;
            0x*|0X*) USER_ADDR="${USER_ADDR#??}" ;;
        esac

        if printf '%s' "$USER_ADDR" | grep -Eq '^[0-9a-fA-F]+$'; then
            START_ADDRESS="$USER_ADDR"
            break
        fi

        error "Invalid hexadecimal address."
        [ -t 0 ] || exit 1
    done
fi

if [ -n "$START_ADDRESS" ]; then
    case "$START_ADDRESS" in
        *[!0-9a-fA-F]*)
            error "Invalid hexadecimal address: $START_ADDRESS"
            exit 1
            ;;
    esac
    success "Base VA: ${WHITE}0x$START_ADDRESS${RESET}"
else
    info "Base VA: ${WHITE}Auto-Detect${RESET}"
fi

# ==========================================
#          STEP 5: OUTPUT FOLDER
# ==========================================
step_bar 5 5 "OUTPUT FOLDER"

if ! mkdir -p "$DUMP_ROOT"; then
    error "Cannot create output root: $DUMP_ROOT"
    exit 1
fi

INDEX=0
while [ -e "$DUMP_ROOT/Dump$INDEX" ]; do
    INDEX=$((INDEX + 1))
done

OUT_DIR="$DUMP_ROOT/Dump$INDEX"
if ! mkdir -p "$OUT_DIR"; then
    error "Cannot create dump folder: $OUT_DIR"
    exit 1
fi

LOG_FILE="$OUT_DIR/dump_log.txt"
success "Workspace: ${WHITE}Dump$INDEX${RESET} ${DIM}(${OUT_DIR})${RESET}"

# ==========================================
#           LAUNCH DASHBOARD
# ==========================================
MODE_LABEL="Metadata-Free Native ELF Analysis"
if [ -n "$METADATA_FILE" ]; then
    case "$METADATA_FILE" in
        *.so) MODE_LABEL="DWARF Reference -> Target Cross-Match" ;;
        *)    MODE_LABEL="IL2CPP Metadata + Binary Decompilation" ;;
    esac
fi

printf '\n'
box_top
box_line_plain "LAUNCH CONFIGURATION" "$WHITE"
box_mid
box_kv "Arch   :" "$TARGET_ARCH_LABEL" "$CYAN"
box_kv "Mode   :" "$MODE_LABEL" "$MAGENTA"
if [ -n "$METADATA_FILE" ]; then
    box_kv "Meta   :" "$(basename "$METADATA_FILE") ($(human_size "$METADATA_FILE"))" "$GREEN"
else
    box_kv "Meta   :" "Ignored (Metadata-Free Mode)" "$YELLOW"
fi
box_kv "Lib    :" "$(basename "$LIB_PATH") ($(human_size "$LIB_PATH"))" "$WHITE"
if [ -n "$START_ADDRESS" ]; then
    box_kv "Base   :" "0x$START_ADDRESS" "$CYAN"
else
    box_kv "Base   :" "Auto-Detect" "$CYAN"
fi
box_kv "Output :" "$OUT_DIR" "$WHITE"
box_kv "Log    :" "$LOG_FILE" "$GRAY"
box_bot
printf '\n'

info "Executing ${WHITE}$(basename "$DUMPER")${RESET}..."
rule

if [ -n "$METADATA_FILE" ]; then
    set -- "$METADATA_FILE" "$LIB_PATH" --out "$OUT_DIR"
else
    set -- --no-meta "$LIB_PATH" --out "$OUT_DIR"
fi

if [ "$TARGET_ARCH" != "auto" ]; then
    set -- "$@" --arch "$TARGET_ARCH"
fi

if [ -n "$START_ADDRESS" ]; then
    set -- "$@" --base "0x$START_ADDRESS"
fi

START_TS="$(date +%s 2>/dev/null || printf '0')"

if command -v tee >/dev/null 2>&1; then
    STATUS_FILE="$OUT_DIR/.dumper.exit"
    rm -f "$STATUS_FILE"
    (
        "$DUMPER" "$@" < /dev/null
        printf '%s\n' "$?" > "$STATUS_FILE"
    ) 2>&1 | tee "$LOG_FILE"
    DUMPER_RC="$(cat "$STATUS_FILE" 2>/dev/null || printf '1')"
    rm -f "$STATUS_FILE"
else
    "$DUMPER" "$@" < /dev/null > "$LOG_FILE" 2>&1
    DUMPER_RC=$?
    cat "$LOG_FILE"
fi

END_TS="$(date +%s 2>/dev/null || printf '0')"
ELAPSED=$((END_TS - START_TS))

# ==========================================
#           POST-DUMP SUMMARY
# ==========================================
printf '\n'
box_top
if [ "$DUMPER_RC" -eq 0 ]; then
    box_line_plain "[+] DUMP COMPLETED (${ELAPSED}s)" "$GREEN"
else
    box_line_plain "[ERROR] DUMP FAILED (exit code $DUMPER_RC)" "$RED"
fi
box_mid

for art in dump.cs il2cpp.h script.json stringliteral.json dump_log.txt; do
    if [ -f "$OUT_DIR/$art" ]; then
        box_artifact "$art" "$(human_size "$OUT_DIR/$art")"
    fi
done
if [ -d "$OUT_DIR/DummyDll" ]; then
    _dll_cnt=0
    for _d in "$OUT_DIR/DummyDll"/*.dll; do
        [ -f "$_d" ] && _dll_cnt=$((_dll_cnt + 1))
    done
    box_artifact "DummyDll/" "${_dll_cnt} assemblies"
fi

box_mid
box_kv "Saved  :" "$OUT_DIR" "$CYAN"
box_bot

exit "$DUMPER_RC"
