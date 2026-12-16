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
    case "${COLORTERM:-}:${TERM:-}" in
        *truecolor*|*24bit*|*256color*|xterm*|tmux*|screen*|rxvt*)
            BORDER='\033[38;5;240m'
            MUTED='\033[38;5;245m'
            KEY_COL='\033[38;5;250m'
            RED='\033[1;38;5;196m'
            GREEN='\033[1;38;5;48m'
            YELLOW='\033[1;38;5;220m'
            BLUE='\033[1;38;5;75m'
            MAGENTA='\033[1;38;5;141m'
            CYAN='\033[1;38;5;45m'
            WHITE='\033[1;38;5;255m'
            GRAY='\033[38;5;248m'
            G1='\033[1;38;5;51m'
            G2='\033[1;38;5;45m'
            G3='\033[1;38;5;39m'
            G4='\033[1;38;5;33m'
            G5='\033[1;38;5;99m'
            G6='\033[1;38;5;135m'
            PILL_OK='\033[1;38;5;16;48;5;48m'
            PILL_ERR='\033[1;38;5;255;48;5;196m'
            PILL_INFO='\033[1;38;5;16;48;5;45m'
            ;;
        *)
            BORDER='\033[1;30m'
            MUTED='\033[0;37m'
            KEY_COL='\033[0;37m'
            RED='\033[1;31m'
            GREEN='\033[1;32m'
            YELLOW='\033[1;33m'
            BLUE='\033[1;34m'
            MAGENTA='\033[1;35m'
            CYAN='\033[1;36m'
            WHITE='\033[1;37m'
            GRAY='\033[0;37m'
            G1="$CYAN" G2="$CYAN" G3="$BLUE" G4="$BLUE" G5="$MAGENTA" G6="$MAGENTA"
            PILL_OK='\033[1;30;42m'
            PILL_ERR='\033[1;37;41m'
            PILL_INFO='\033[1;30;46m'
            ;;
    esac
else
    RESET='' BOLD='' DIM=''
    BORDER='' MUTED='' KEY_COL=''
    RED='' GREEN='' YELLOW=''
    BLUE='' MAGENTA='' CYAN=''
    WHITE='' GRAY=''
    G1='' G2='' G3='' G4='' G5='' G6=''
    PILL_OK='' PILL_ERR='' PILL_INFO=''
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
    _keep=$((_max - 1))
    _cut=$((_len - _keep))
    printf '…%s' "$(printf '%s' "$_txt" | awk -v s="$((_cut + 1))" '{print substr($0, s)}' 2>/dev/null || printf '%s' "${_txt##*/}")"
}

fit_head() {
    _txt="$1"
    _max="$2"
    _len="$(disp_len "$_txt")"
    if [ "$_len" -le "$_max" ]; then
        printf '%s' "$_txt"
        return
    fi
    _keep=$((_max - 1))
    [ "$_keep" -lt 1 ] && _keep=1
    printf '%s…' "$(printf '%s' "$_txt" | awk -v n="$_keep" '{print substr($0, 1, n)}' 2>/dev/null || printf '%s' "$_txt")"
}

box_top() {
    printf '%b\n' "${BORDER}╭${HLINE}╮${RESET}"
}

box_mid() {
    printf '%b\n' "${BORDER}├${HLINE}┤${RESET}"
}

box_bot() {
    printf '%b\n' "${BORDER}╰${HLINE}╯${RESET}"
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
    printf '%b\n' "${BORDER}│${RESET} ${_color}${_vis}${RESET}${_sp} ${BORDER}│${RESET}"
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
    printf '%b\n' "${BORDER}│${RESET} ${MUTED}${_key}${RESET} ${_vcol}${_vis}${RESET}${_sp} ${BORDER}│${RESET}"
}

box_menu_item() {
    _num="$1"
    _tag="$2"
    _desc="$3"
    _num_col="${4:-$CYAN}"
    _tag_col="${5:-$WHITE}"
    _left="  [${_num}]  ${_tag}  "
    _llen="$(disp_len "$_left")"
    _max_desc=$((INNER_W - 2 - _llen))
    [ "$_max_desc" -lt 8 ] && _max_desc=8
    _vdesc="$(fit_head "$_desc" "$_max_desc")"
    _dlen="$(disp_len "$_vdesc")"
    _pad=$((INNER_W - 2 - _llen - _dlen))
    [ "$_pad" -lt 0 ] && _pad=0
    _sp="$(repeat_char ' ' "$_pad")"
    printf '%b\n' "${BORDER}│${RESET}   ${_num_col}[${_num}]${RESET}  ${_tag_col}${_tag}${RESET}  ${MUTED}${_vdesc}${RESET}${_sp} ${BORDER}│${RESET}"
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
    printf '%b\n' "${BORDER}│${RESET} ${GREEN}✓${RESET} ${WHITE}${_vname}${RESET}${_sp}${KEY_COL}${_size}${RESET} ${BORDER}│${RESET}"
}

rule() {
    printf '%b\n' "${BORDER}${RULE_LINE}${RESET}"
}

step_bar() {
    _step="$1"
    _total="$2"
    _title="$3"
    _pct=$((_step * 100 / _total))
    _label="  ◆ [${_step}/${_total}] ${_title} "
    _pct_txt=" ${_pct}%"
    _lbl_len="$(disp_len "$_label")"
    _pct_len="$(disp_len "$_pct_txt")"
    _track_w=$((BOX_W - _lbl_len - _pct_len))
    [ "$_track_w" -lt 6 ] && _track_w=6
    _fill=$((_track_w * _step / _total))
    _rest=$((_track_w - _fill))
    _fbar="$(repeat_char '━' "$_fill")"
    _rbar="$(repeat_char '─' "$_rest")"
    if [ "$_step" -eq "$_total" ]; then
        _pcol="$GREEN"
    else
        _pcol="$CYAN"
    fi
    printf '\n%b\n\n' "  ${BLUE}◆${RESET} ${CYAN}[${_step}/${_total}]${RESET} ${WHITE}${_title}${RESET} ${_pcol}${_fbar}${BORDER}${_rbar}${RESET} ${_pcol}${_pct}%${RESET}"
}

success() {
    printf '%b\n' "  ${GREEN}[+]${RESET} $*"
}

info() {
    printf '%b\n' "  ${BLUE}[*]${RESET} $*"
}

warning() {
    printf '%b\n' "  ${YELLOW}[!]${RESET} $*"
}

error() {
    printf '%b\n' "  ${RED}[ERROR]${RESET} $*" >&2
}

exit_dumper() {
    clear_screen
    if [ ! -t 1 ]; then
        warning "Exiting CodexLibDumper."
    fi
    exit 0
}

check_exit_cmd() {
    _chk="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
    case "$_chk" in
        q|quit|exit)
            exit_dumper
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

clear_screen() {
    if [ -t 1 ] && [ "${CODEX_NO_CLEAR:-0}" != "1" ]; then
        clear 2>/dev/null || printf '\033[H\033[2J'
    fi
}

render_ascii_banner() {
    if [ "$BOX_W" -ge 54 ]; then
        _indent=$(( (BOX_W - 43) / 2 ))
        _pad="$(repeat_char ' ' "$_indent")"
        printf '\n'
        printf '%b\n' "${G1}${_pad} ██████╗ ██████╗ ██████╗ ███████╗██╗  ██╗${RESET}"
        printf '%b\n' "${G2}${_pad}██╔════╝██╔═══██╗██╔══██╗██╔════╝╚██╗██╔╝${RESET}"
        printf '%b\n' "${G3}${_pad}██║     ██║   ██║██║  ██║█████╗   ╚███╔╝ ${RESET}"
        printf '%b\n' "${G4}${_pad}██║     ██║   ██║██║  ██║██╔══╝   ██╔██╗ ${RESET}"
        printf '%b\n' "${G5}${_pad}╚██████╗╚██████╔╝██████╔╝███████╗██╔╝ ██╗${RESET}"
        printf '%b\n' "${G6}${_pad} ╚═════╝ ╚═════╝ ╚═════╝ ╚══════╝╚═╝  ╚═╝${RESET}"
        printf '\n'
    fi
}

header() {
    _mode="${1:-full}"
    if [ "$_mode" = "full" ]; then
        clear_screen
    fi
    render_ascii_banner

    box_top
    _left_txt="● CodexLibDumper ${APP_VERSION} · @CodeXOIX"
    _badge_txt=" READY "
    _tlen=$(( $(disp_len "$_left_txt") + $(disp_len "$_badge_txt") ))
    _tpad=$((INNER_W - 2 - _tlen))
    [ "$_tpad" -lt 1 ] && _tpad=1
    _tsp="$(repeat_char ' ' "$_tpad")"
    printf '%b\n' "${BORDER}│${RESET} ${GREEN}●${RESET} ${WHITE}CodexLibDumper ${APP_VERSION}${RESET} ${MUTED}·${RESET} ${MAGENTA}@CodeXOIX${RESET}${_tsp}${PILL_OK}${_badge_txt}${RESET} ${BORDER}│${RESET}"
    if [ "$_mode" = "full" ]; then
        box_line_plain "  IL2CPP Metadata · DWARF · Native ELF32/ELF64" "$GRAY"
        box_mid
        _host_os="$(uname -s 2>/dev/null || printf 'Unix')"
        _host_arch="$(uname -m 2>/dev/null || printf 'unknown')"
        box_kv "Host   :" "${_host_os}/${_host_arch}" "$CYAN"
        box_kv "Engine :" "$(basename "${DUMPER:-CodexLibDumper.so}")" "$WHITE"
        box_kv "OutDir :" "${DUMP_ROOT}" "$GRAY"
    fi
    box_bot
}

STEP1_DONE=0
STEP2_DONE=0
STEP3_DONE=0
STEP4_DONE=0

render_completed_summary() {
    [ "$STEP1_DONE" -eq 0 ] && return
    printf '\n'
    box_top
    [ "$STEP1_DONE" -eq 1 ] && box_kv "✓ Arch :" "$TARGET_ARCH_LABEL" "$CYAN"
    if [ "$STEP2_DONE" -eq 1 ]; then
        if [ -n "${METADATA_FILE:-}" ]; then
            box_kv "✓ Meta :" "$(basename "$METADATA_FILE") ($(human_size "$METADATA_FILE"))" "$GREEN"
        else
            box_kv "! Meta :" "Ignored (Metadata-Free Mode)" "$YELLOW"
        fi
    fi
    [ "$STEP3_DONE" -eq 1 ] && box_kv "✓ Lib  :" "$(basename "$LIB_PATH") ($(human_size "$LIB_PATH"))" "$WHITE"
    if [ "$STEP4_DONE" -eq 1 ]; then
        if [ -n "${START_ADDRESS:-}" ]; then
            box_kv "✓ Base :" "0x$START_ADDRESS" "$CYAN"
        else
            box_kv "* Base :" "Auto-Detect" "$CYAN"
        fi
    fi
    box_bot
}

transition_step() {
    _ts_n="$1"
    _ts_tot="$2"
    _ts_title="$3"
    if [ "${INTERACTIVE_UI:-0}" -eq 1 ] && [ -t 1 ]; then
        clear_screen
        header compact
        render_completed_summary
    fi
    step_bar "$_ts_n" "$_ts_tot" "$_ts_title"
}

render_log_line() {
    _ln="$1"
    case "$_ln" in
        "[+]"*)     printf '%b\n' "${BORDER}│${RESET} ${GREEN}[+]${RESET} ${WHITE}${_ln#"[+] "}${RESET}" ;;
        "[*]"*)     printf '%b\n' "${BORDER}│${RESET} ${BLUE}[*]${RESET} ${GRAY}${_ln#"[*] "}${RESET}" ;;
        "[!]"*)     printf '%b\n' "${BORDER}│${RESET} ${YELLOW}[!]${RESET} ${YELLOW}${_ln#"[!] "}${RESET}" ;;
        "[ERROR]"*) printf '%b\n' "${BORDER}│${RESET} ${RED}[ERROR]${RESET} ${RED}${_ln#"[ERROR] "}${RESET}" ;;
        *)          printf '%b\n' "${BORDER}│${RESET} ${GRAY}${_ln}${RESET}" ;;
    esac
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
    [ -t 0 ] || printf '\n'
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
    "$SCRIPT_DIR/Dumpers/CodexLibDumper" \
    "$SCRIPT_DIR/Dumpers/CodexLibDumper.so" \
    "/storage/emulated/0/Dumpers/CodexLibDumper.so"
do
    if [ -f "$_cand_bin" ]; then
        SRC_DUMPER="$_cand_bin"
        break
    fi
done

if [ -z "$SRC_DUMPER" ]; then
    error "CodexLibDumper binary not found inside $SCRIPT_DIR/Dumpers/."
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

INTERACTIVE_UI=0
[ $# -eq 0 ] && INTERACTIVE_UI=1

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
    box_top
    box_menu_item "0" "AUTO  " "Read from target ELF header" "$CYAN" "$WHITE"
    box_menu_item "1" "ARM64 " "aarch64 / arm64-v8a" "$CYAN" "$WHITE"
    box_menu_item "2" "ARM32 " "armeabi-v7a / arm" "$CYAN" "$WHITE"
    box_menu_item "3" "X86_64" "amd64 / x64 emulator" "$CYAN" "$WHITE"
    box_menu_item "4" "X86   " "i386 / i686 emulator" "$CYAN" "$WHITE"
    box_mid
    box_menu_item "5" "EXIT  " "Quit CodexLibDumper" "$RED" "$RED"
    box_bot
    printf '\n'
    while :; do
        read_input "  ${CYAN}▸${RESET} ${WHITE}Choose Arch ${MUTED}[0-5 | exit, ENTER=Auto]${RESET}${WHITE}: ${RESET}"
        _arch_chk="$(printf '%s' "$REPLY" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
        case "$_arch_chk" in
            5|q|quit|exit)
                exit_dumper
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
STEP1_DONE=1
if [ "$INTERACTIVE_UI" -eq 0 ] || [ ! -t 1 ]; then
    success "Arch selected: ${WHITE}${TARGET_ARCH_LABEL}${RESET}"
fi

# ==========================================
#        STEP 2: METADATA / DWARF REF
# ==========================================
transition_step 2 5 "METADATA / DWARF (OPTIONAL)"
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
    read_input "  ${CYAN}▸${RESET} ${WHITE}Metadata / DWARF ${MUTED}[ENTER=ignore | path | exit]${RESET}${WHITE}: ${RESET}"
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

STEP2_DONE=1
if [ "$INTERACTIVE_UI" -eq 0 ] || [ ! -t 1 ]; then
    if [ -n "$METADATA_FILE" ]; then
        success "Reference: ${WHITE}$(basename "$METADATA_FILE")${RESET} ${DIM}($(human_size "$METADATA_FILE"))${RESET}"
    else
        warning "Metadata / DWARF ignored (Metadata-Free Native Mode)"
    fi
fi

# ==========================================
#         STEP 3: MAIN TARGET LIBRARY
# ==========================================
transition_step 3 5 "TARGET LIBRARY (.SO)"

if [ $# -ge 2 ] && [ -n "${2:-}" ]; then
    LIB_PATH="$(strip_path "$2")"
else
    while :; do
        read_input "  ${CYAN}▸${RESET} ${WHITE}Main Library ${MUTED}(.so path | exit)${RESET}${WHITE}: ${RESET}"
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

STEP3_DONE=1
if [ "$INTERACTIVE_UI" -eq 0 ] || [ ! -t 1 ]; then
    success "Target: ${WHITE}$(basename "$LIB_PATH")${RESET} ${DIM}($(human_size "$LIB_PATH"))${RESET}"
fi

# ==========================================
#          STEP 4: BASE ADDRESS
# ==========================================
transition_step 4 5 "BASE ADDRESS"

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
            read_input "  ${CYAN}▸${RESET} ${WHITE}Base VA ${MUTED}[ENTER=0x$DEFAULT_ADDR | auto | hex | exit]${RESET}${WHITE}: ${RESET}"
        else
            read_input "  ${CYAN}▸${RESET} ${WHITE}Base VA ${MUTED}[ENTER=auto | hex | exit]${RESET}${WHITE}: ${RESET}"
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
    STEP4_DONE=1
    if [ "$INTERACTIVE_UI" -eq 0 ] || [ ! -t 1 ]; then
        success "Base VA: ${WHITE}0x$START_ADDRESS${RESET}"
    fi
else
    STEP4_DONE=1
    if [ "$INTERACTIVE_UI" -eq 0 ] || [ ! -t 1 ]; then
        info "Base VA: ${WHITE}Auto-Detect${RESET}"
    fi
fi

# ==========================================
#          STEP 5: OUTPUT FOLDER
# ==========================================
if [ "$INTERACTIVE_UI" -eq 1 ] && [ -t 1 ]; then
    clear_screen
    header compact
fi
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
_cfg_left="● LAUNCH CONFIGURATION"
_cfg_badge=" READY "
_clen=$(( $(disp_len "$_cfg_left") + $(disp_len "$_cfg_badge") ))
_cpad=$((INNER_W - 2 - _clen))
[ "$_cpad" -lt 1 ] && _cpad=1
_csp="$(repeat_char ' ' "$_cpad")"
printf '%b\n' "${BORDER}│${RESET} ${CYAN}●${RESET} ${WHITE}LAUNCH CONFIGURATION${RESET}${_csp}${PILL_INFO}${_cfg_badge}${RESET} ${BORDER}│${RESET}"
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
box_kv "Log    :" "$LOG_FILE" "$MUTED"
box_bot
printf '\n'

_stream_hdr="╭─ Engine Stream ($(basename "$DUMPER")) "
_shlen="$(disp_len "$_stream_hdr")"
_shfill=$((BOX_W - _shlen - 1))
[ "$_shfill" -lt 2 ] && _shfill=2
_shbar="$(repeat_char '─' "$_shfill")"
printf '%b\n' "${BORDER}╭─${RESET} ${BLUE}Engine Stream${RESET} ${MUTED}($(basename "$DUMPER"))${RESET} ${BORDER}${_shbar}╮${RESET}"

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
: > "$LOG_FILE"
STATUS_FILE="$OUT_DIR/.dumper.exit"
rm -f "$STATUS_FILE"
(
    "$DUMPER" "$@" < /dev/null
    printf '%s\n' "$?" > "$STATUS_FILE"
) 2>&1 | while IFS= read -r _line || [ -n "$_line" ]; do
    printf '%s\n' "$_line" >> "$LOG_FILE"
    render_log_line "$_line"
done
DUMPER_RC="$(cat "$STATUS_FILE" 2>/dev/null || printf '1')"
rm -f "$STATUS_FILE"

printf '%b\n' "${BORDER}╰${HLINE}╯${RESET}"

END_TS="$(date +%s 2>/dev/null || printf '0')"
ELAPSED=$((END_TS - START_TS))

# ==========================================
#           POST-DUMP SUMMARY
# ==========================================
printf '\n'
box_top
if [ "$DUMPER_RC" -eq 0 ]; then
    _sum_left="● DUMP COMPLETED (${ELAPSED}s)"
    _sum_badge=" SUCCESS "
    _slen=$(( $(disp_len "$_sum_left") + $(disp_len "$_sum_badge") ))
    _spad=$((INNER_W - 2 - _slen))
    [ "$_spad" -lt 1 ] && _spad=1
    _ssp="$(repeat_char ' ' "$_spad")"
    printf '%b\n' "${BORDER}│${RESET} ${GREEN}●${RESET} ${WHITE}DUMP COMPLETED${RESET} ${MUTED}(${ELAPSED}s)${RESET}${_ssp}${PILL_OK}${_sum_badge}${RESET} ${BORDER}│${RESET}"
else
    _sum_left="● DUMP FAILED (exit $DUMPER_RC)"
    _sum_badge=" FAILED "
    _slen=$(( $(disp_len "$_sum_left") + $(disp_len "$_sum_badge") ))
    _spad=$((INNER_W - 2 - _slen))
    [ "$_spad" -lt 1 ] && _spad=1
    _ssp="$(repeat_char ' ' "$_spad")"
    printf '%b\n' "${BORDER}│${RESET} ${RED}●${RESET} ${RED}DUMP FAILED${RESET} ${MUTED}(exit $DUMPER_RC)${RESET}${_ssp}${PILL_ERR}${_sum_badge}${RESET} ${BORDER}│${RESET}"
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
