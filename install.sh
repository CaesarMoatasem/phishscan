#!/usr/bin/env bash
# Copyright 2026 Moatasem Morsy
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# One-command installer for PhishScan on Linux and macOS (the twin of
# install.ps1 for Windows).
#
# PhishScan goes into its own hidden folder, ~/.phishscan, so it keeps
# working after you delete the folder you cloned or downloaded:
#
#     ~/.phishscan/
#         .env               your settings and API keys
#         src/phishscan/     the program
#         .venv/             Python and its libraries
#         data/              training datasets, cached phishing lists
#         models/            the trained model
#         reports/           PDF + JSON scan reports, training logs
#         install.log        everything the last install printed
#
# It checks your computer first, then installs the libraries, downloads the
# datasets, trains the model, adds a `phishscan` command, and offers to set
# up Ollama for the AI explanations. Running it again updates PhishScan and
# keeps your data, model, reports and settings. An older install in
# ~/PhishScan is moved to ~/.phishscan.
#
# Usage:
#     ./install.sh                      install or update
#     ./install.sh --with-ollama        also install Ollama + a model without asking
#     ./install.sh --no-ollama          don't check or offer Ollama
#     ./install.sh --ollama-model NAME  model to download (default: gemma3)
#     ./install.sh --skip-training      train later with: phishscan train
#     ./install.sh --dir PATH           install somewhere else
#     ./install.sh --command NAME       name the command something else
#     ./install.sh --no-command         don't add the command
#     ./install.sh --uninstall [--yes]  remove PhishScan (asks first)

set -euo pipefail

SOURCE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEFAULT_DIR="$HOME/.phishscan"
OLD_DEFAULT_DIR="$HOME/PhishScan"        # where versions before 1.1 installed
INSTALL_DIR="$DEFAULT_DIR"
COMMAND_NAME="phishscan"
BIN_DIR="${PHISHSCAN_BIN_DIR:-$HOME/.local/bin}"   # override for testing
SKIP_TRAINING=0
SKIP_COMMAND=0
UNINSTALL=0
FORCE=0
OLLAMA_MODE=ask                          # ask | yes | no
OLLAMA_MODEL="gemma3"
CUSTOM_DIR=0

START_MARKER="# >>> phishscan >>>"
END_MARKER="# <<< phishscan <<<"
PROGRAM_FILES=(pyproject.toml requirements.txt LICENSE NOTICE README.md CHANGELOG.md install.sh uninstall.sh)
DATA_FOLDERS=(data models reports/figures reports/logs reports/pdf reports/json)
SHELL_RCS=("$HOME/.bashrc" "$HOME/.zshrc")
MIN_FREE_MB=2000                         # libraries + datasets + training

# ------------------------------------------------------------------ helpers
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
    B=$'\033[1m'; DIM=$'\033[2m'; CYAN=$'\033[1;36m'; GREEN=$'\033[1;32m'
    YELLOW=$'\033[1;33m'; RED=$'\033[1;31m'; OFF=$'\033[0m'
else
    B=""; DIM=""; CYAN=""; GREEN=""; YELLOW=""; RED=""; OFF=""
fi
case "${LC_ALL:-${LC_CTYPE:-${LANG:-}}}" in
    *UTF-8*|*utf8*|*UTF8*|*utf-8*) OK_MARK="✓"; NO_MARK="✗"; WARN_MARK="!" ;;
    *) OK_MARK="ok"; NO_MARK="x"; WARN_MARK="!" ;;
esac
[ "$(uname -s)" = "Darwin" ] && { OK_MARK="✓"; NO_MARK="✗"; }   # macOS Terminal is UTF-8

STEP_NO=0
STEP_TOTAL=8
LOG=""

step() { STEP_NO=$((STEP_NO + 1)); printf '\n%s[%d/%d] %s%s\n' "$CYAN" "$STEP_NO" "$STEP_TOTAL" "$1" "$OFF"; }
ok()   { printf '  %s%s%s %s\n' "$GREEN" "$OK_MARK" "$OFF" "$1"; }
no()   { printf '  %s%s%s %s\n' "$RED" "$NO_MARK" "$OFF" "$1"; }
note() { printf '  %s%s%s\n' "$DIM" "$1" "$OFF"; }
warn() { printf '  %s%s %s%s\n' "$YELLOW" "$WARN_MARK" "$1" "$OFF"; }
die()  { printf '\n%sERROR:%s %s\n' "$RED" "$OFF" "$1" >&2; exit 1; }
title() { printf '\n%s%s%s\n' "$B" "$1" "$OFF"; }

usage() {
    sed -n '/^# Usage:/,/^$/p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

# ask "Question?" Y|N  ->  0 for yes. Never asks without a keyboard: then
# the answer is "no", so nothing is installed by surprise.
ask() {
    local question="$1" default="$2" answer hint="[y/N]"
    [ "$default" = Y ] && hint="[Y/n]"
    [ -t 0 ] || return 1
    read -r -p "  $question $hint " answer || return 1
    answer="${answer:-$default}"
    case "$answer" in y|Y|yes|YES|Yes) return 0 ;; *) return 1 ;; esac
}

# run "what it does" command...  Runs a long command, its output going to
# install.log, with a spinner. On failure, shows the end of the log.
run() {
    local what="$1"; shift
    local start=$SECONDS status=0
    printf '%s\n$ %s\n' "---- $what" "$*" >> "$LOG"
    if [ -t 1 ]; then
        "$@" >> "$LOG" 2>&1 &
        local pid=$! i=0 frames='|/-\'
        while kill -0 "$pid" 2>/dev/null; do
            printf '\r  %s %s %s(%ds)%s ' "${frames:i++%4:1}" "$what" "$DIM" $((SECONDS - start)) "$OFF"
            sleep 0.2
        done
        wait "$pid" || status=$?
        printf '\r\033[K'
    else
        "$@" >> "$LOG" 2>&1 || status=$?
    fi
    if [ "$status" -ne 0 ]; then
        no "$what - failed"
        printf '\n%sLast lines of %s:%s\n' "$DIM" "$LOG" "$OFF" >&2
        tail -n 25 "$LOG" >&2
        exit 1
    fi
    ok "$what ${DIM}($((SECONDS - start))s)${OFF}"
}

# Remove the marked PhishScan block from a file, if it's there.
remove_block() {
    local file="$1" tmp
    [ -f "$file" ] || return 1
    grep -qF "$START_MARKER" "$file" || return 1
    tmp="$(mktemp)"
    awk -v start="$START_MARKER" -v end="$END_MARKER" '
        $0 == start { skip = 1; next }
        $0 == end   { skip = 0; next }
        !skip
    ' "$file" > "$tmp"
    cat "$tmp" > "$file"      # keep the file's owner and permissions
    rm -f "$tmp"
    return 0
}

# The newest suitable Python: 3.11+ if there is one (today's pandas, numpy
# and scikit-learn need it), otherwise 3.9+. Prints its path, or nothing.
# Versioned names come first because e.g. macOS's own python3 is 3.9 while
# Homebrew's python3.13 sits next to it.
find_python() {
    local exe min
    for min in 11 9; do
        for exe in python3.14 python3.13 python3.12 python3.11 python3 python; do
            command -v "$exe" >/dev/null 2>&1 || continue
            if "$exe" -c "import sys; sys.exit(0 if sys.version_info >= (3, $min) else 1)" 2>/dev/null; then
                command -v "$exe"
                return 0
            fi
        done
    done
    return 1
}

# Copy every file under $1 into $2, skipping files that already exist
# there (so an update never overwrites your data or reports).
copy_if_missing() {
    local from="$1" to="$2" count=0 rel
    [ -d "$from" ] || { echo 0; return; }
    while IFS= read -r -d '' f; do
        rel="${f#"$from"/}"
        [ "$(basename "$rel")" = ".gitkeep" ] && continue
        if [ ! -e "$to/$rel" ]; then
            mkdir -p "$(dirname "$to/$rel")"
            cp -p "$f" "$to/$rel"
            count=$((count + 1))
        fi
    done < <(find "$from" -type f -print0)
    echo "$count"
}

os_name() {
    if [ "$(uname -s)" = "Darwin" ]; then
        echo "macOS $(sw_vers -productVersion 2>/dev/null || echo)"
    elif [ -r /etc/os-release ]; then
        (. /etc/os-release && echo "${PRETTY_NAME:-Linux}")
    else
        echo "$(uname -s)"
    fi
}

free_mb() {   # free space, in MB, on the disk holding folder $1
    local d="$1"
    while [ ! -d "$d" ]; do d="$(dirname "$d")"; done
    df -Pk "$d" 2>/dev/null | awk 'NR == 2 { print int($4 / 1024) }'
}

ollama_running() { ollama list >/dev/null 2>&1; }

# Start the Ollama server if it isn't running (the Mac app or a
# background `ollama serve`) and wait for it.
start_ollama() {
    ollama_running && return 0
    if [ "$(uname -s)" = "Darwin" ] && [ -d "/Applications/Ollama.app" ]; then
        open -a Ollama >/dev/null 2>&1 || true
    else
        nohup ollama serve >/dev/null 2>&1 &
    fi
    local i
    for i in $(seq 1 20); do ollama_running && return 0; sleep 1; done
    return 1
}

# --------------------------------------------------------------- arguments
while [ $# -gt 0 ]; do
    case "$1" in
        --dir)            INSTALL_DIR="${2:?--dir needs a folder}"; CUSTOM_DIR=1; shift 2 ;;
        --dir=*)          INSTALL_DIR="${1#*=}"; CUSTOM_DIR=1; shift ;;
        --command)        COMMAND_NAME="${2:?--command needs a name}"; shift 2 ;;
        --command=*)      COMMAND_NAME="${1#*=}"; shift ;;
        --skip-training)  SKIP_TRAINING=1; shift ;;
        --no-command)     SKIP_COMMAND=1; shift ;;
        --with-ollama)    OLLAMA_MODE=yes; shift ;;
        --no-ollama)      OLLAMA_MODE=no; shift ;;
        --ollama-model)   OLLAMA_MODEL="${2:?--ollama-model needs a name}"; shift 2 ;;
        --ollama-model=*) OLLAMA_MODEL="${1#*=}"; shift ;;
        --uninstall)      UNINSTALL=1; shift ;;
        -y|--yes|--force) FORCE=1; shift ;;
        -h|--help)        usage; exit 0 ;;
        *)                usage; die "unknown option: $1" ;;
    esac
done

if [ -d "$INSTALL_DIR" ]; then INSTALL_DIR="$(cd "$INSTALL_DIR" && pwd)"; fi
IN_PLACE=0; [ "$INSTALL_DIR" = "$SOURCE_DIR" ] && IN_PLACE=1
VENV_DIR="$INSTALL_DIR/.venv"
VENV_PYTHON="$VENV_DIR/bin/python"
LAUNCHER="$BIN_DIR/$COMMAND_NAME"
VERSION="$(sed -n 's/^__version__ = "\(.*\)".*/\1/p' "$SOURCE_DIR/src/phishscan/__init__.py" 2>/dev/null | tr -d '\r')"

# ---------------------------------------------------------------- uninstall
if [ "$UNINSTALL" = 1 ]; then
    # Safety: never delete a source checkout (your cloned project).
    is_checkout=0; [ -e "$INSTALL_DIR/.git" ] && is_checkout=1
    delete_folder=0
    if [ "$is_checkout" = 0 ] && [ -d "$INSTALL_DIR" ] && [ "$INSTALL_DIR" != "$HOME" ] && [ "$INSTALL_DIR" != "/" ]; then
        delete_folder=1
    fi

    title "PhishScan - uninstall"
    echo "This will:"
    echo "  - remove the '$COMMAND_NAME' command ($LAUNCHER)"
    if [ "$delete_folder" = 1 ]; then
        printf '  %s- DELETE %s%s\n' "$YELLOW" "$INSTALL_DIR" "$OFF"
        printf '  %s  (the program, its data, trained model, reports and the .env file with your API keys)%s\n' "$YELLOW" "$OFF"
    elif [ "$is_checkout" = 1 ]; then
        echo "  (keep $INSTALL_DIR - it's a source checkout with .git)"
    fi
    echo "Ollama and its models are not touched (remove them separately if you like)."

    if [ "$FORCE" = 0 ]; then
        if [ ! -t 0 ]; then
            die "Not asking in a non-interactive shell. Run again with --yes to uninstall."
        fi
        if ! ask "Continue?" N; then echo "Cancelled - nothing was changed."; exit 0; fi
    fi

    removed=0
    # Only remove a launcher PhishScan wrote for THIS install folder, never
    # someone else's program or a launcher for another PhishScan folder.
    if [ -f "$LAUNCHER" ] && grep -qF "$START_MARKER" "$LAUNCHER" \
            && grep -qF "$(printf '%q' "$VENV_PYTHON")" "$LAUNCHER"; then
        rm -f "$LAUNCHER"; ok "removed $LAUNCHER"; removed=1
    elif [ -f "$LAUNCHER" ] && grep -qF "$START_MARKER" "$LAUNCHER"; then
        note "kept $LAUNCHER (it belongs to another PhishScan folder)"
    fi
    # The PATH line goes once no PhishScan launcher is left in $BIN_DIR.
    if ! grep -qsF "$START_MARKER" "$BIN_DIR"/* 2>/dev/null; then
        for rc in "${SHELL_RCS[@]}"; do
            if remove_block "$rc"; then ok "removed the PATH line from $rc"; removed=1; fi
        done
    fi
    [ "$removed" = 1 ] || note "no command to remove"

    if [ "$delete_folder" = 1 ]; then
        cd "$HOME"   # don't stand in the folder we delete
        rm -rf -- "$INSTALL_DIR"
        ok "deleted $INSTALL_DIR"
    fi

    printf '\n%sPhishScan has been uninstalled.%s\n' "$GREEN" "$OFF"
    exit 0
fi

# ------------------------------------------------------------ preflight
printf '\n%sPhishScan %s - installer%s\n' "$B" "$VERSION" "$OFF"

title "Checking your computer"
ok "$(os_name) ($(uname -m))"

PYTHON=""
if [ -x "$VENV_PYTHON" ]; then
    ok "Python $("$VENV_PYTHON" -c 'import platform; print(platform.python_version())') (already set up)"
else
    PYTHON="$(find_python)" || {
        no "Python 3.9 or newer: not found"
        die "PhishScan needs Python 3.11 or newer. Install it, then run this again:
    macOS:          brew install python   (or the installer from python.org)
    Ubuntu/Debian:  sudo apt install python3 python3-venv
    Fedora:         sudo dnf install python3
    Arch:           sudo pacman -S python"
    }
    py_version="$("$PYTHON" -c 'import platform; print(platform.python_version())')"
    if "$PYTHON" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)'; then
        ok "Python $py_version ($PYTHON)"
    else
        warn "Python $py_version is old: older library versions will be used."
        note "  For the best results install Python 3.11+ (macOS: brew install python)."
    fi
    if ! "$PYTHON" -c 'import venv, ensurepip' >/dev/null 2>&1; then
        no "Python's venv module: missing"
        die "Install it, then run this again:
    Ubuntu/Debian:  sudo apt install python3-venv"
    fi
fi

free="$(free_mb "$INSTALL_DIR")"
if [ -n "$free" ] && [ "$free" -lt "$MIN_FREE_MB" ] && [ ! -f "$INSTALL_DIR/models/model.pkl" ]; then
    warn "Only ${free} MB free; PhishScan needs about ${MIN_FREE_MB} MB."
elif [ -n "$free" ]; then
    ok "Disk space: $((free / 1024)) GB free"
fi

MIGRATE_FROM=""
if [ "$CUSTOM_DIR" = 0 ] && [ -d "$OLD_DEFAULT_DIR/src/phishscan" ] && [ ! -e "$OLD_DEFAULT_DIR/.git" ] \
        && [ "$OLD_DEFAULT_DIR" != "$INSTALL_DIR" ]; then
    MIGRATE_FROM="$OLD_DEFAULT_DIR"
    ok "Older install found in $OLD_DEFAULT_DIR: it will move to $INSTALL_DIR"
elif [ -x "$VENV_PYTHON" ]; then
    ok "PhishScan is already installed in $INSTALL_DIR: updating it"
else
    ok "Installing into $INSTALL_DIR"
fi

HAVE_OLLAMA=0
if [ "$OLLAMA_MODE" != no ]; then
    if command -v ollama >/dev/null 2>&1; then
        HAVE_OLLAMA=1
        ok "Ollama $(ollama --version 2>/dev/null | grep -o '[0-9][0-9.]*' | head -1) (for the AI explanations)"
    else
        note "  Ollama: not installed (optional, for the AI explanations - offered at the end)"
    fi
fi

mkdir -p "$INSTALL_DIR" || die "can't create $INSTALL_DIR"
INSTALL_DIR="$(cd "$INSTALL_DIR" && pwd)"
LOG="$INSTALL_DIR/install.log"
printf 'PhishScan %s install, %s\n' "$VERSION" "$(date)" > "$LOG"
note "  Details of every step go to $LOG"

# ---------------------------------------------------------------- install
step "Program files"
if [ -n "$MIGRATE_FROM" ]; then
    # Bring your data, model, reports and settings over from ~/PhishScan.
    for item in data models reports .env; do
        if [ -e "$MIGRATE_FROM/$item" ] && [ ! -e "$INSTALL_DIR/$item" ]; then
            cp -Rp "$MIGRATE_FROM/$item" "$INSTALL_DIR/$item"
        fi
    done
    ok "moved your data, model, reports and settings from $MIGRATE_FROM"
fi
if [ "$IN_PLACE" = 1 ]; then
    ok "installing in the source folder itself - nothing to copy"
else
    # Replace the code completely, so files deleted upstream don't linger.
    rm -rf -- "$INSTALL_DIR/src"
    cp -R "$SOURCE_DIR/src" "$INSTALL_DIR/src"
    find "$INSTALL_DIR/src" -depth -type d \( -name "__pycache__" -o -name "*.egg-info" \) \
        -exec rm -rf {} +
    for f in "${PROGRAM_FILES[@]}"; do
        [ -f "$SOURCE_DIR/$f" ] && cp "$SOURCE_DIR/$f" "$INSTALL_DIR/"
    done
    chmod +x "$INSTALL_DIR/install.sh" "$INSTALL_DIR/uninstall.sh" 2>/dev/null || true
    ok "copied the program to $INSTALL_DIR"
    note "  (you can delete the folder you cloned: PhishScan runs from here)"
fi
for d in "${DATA_FOLDERS[@]}"; do mkdir -p "$INSTALL_DIR/$d"; done
if [ "$IN_PLACE" = 0 ]; then
    # Reuse datasets and a trained model from the source folder, if it has them.
    for d in data models; do
        n="$(copy_if_missing "$SOURCE_DIR/$d" "$INSTALL_DIR/$d")"
        [ "$n" -gt 0 ] && ok "reused $n file(s) from the source folder's $d/"
    done
fi

step "Python environment"
if [ -x "$VENV_PYTHON" ]; then
    ok "already set up ($VENV_DIR)"
else
    run "creating $VENV_DIR" "$PYTHON" -m venv "$VENV_DIR"
fi

step "Libraries (first time: a few minutes)"
run "updating pip" "$VENV_PYTHON" -m pip install --upgrade pip --disable-pip-version-check
run "installing PhishScan and its libraries" \
    "$VENV_PYTHON" -m pip install --disable-pip-version-check -e "$INSTALL_DIR"

step "Settings file"
"$VENV_PYTHON" -m phishscan config init >> "$LOG" 2>&1
chmod 600 "$INSTALL_DIR/.env"          # API keys: readable by you only
ok "$INSTALL_DIR/.env  (API keys and defaults; only you can read it)"

step "Training data"
if [ "$SKIP_TRAINING" = 1 ]; then
    note "  skipped (--skip-training)"
elif [ -f "$INSTALL_DIR/data/phishing_links.csv" ] && [ -f "$INSTALL_DIR/data/public_suffix_list.dat" ]; then
    ok "already downloaded"
else
    run "downloading the datasets (~120 MB)" "$VENV_PYTHON" -m phishscan download
fi

step "Model"
if [ "$SKIP_TRAINING" = 1 ]; then
    note "  skipped (--skip-training) - run later: $COMMAND_NAME train"
elif [ -f "$INSTALL_DIR/models/model.pkl" ]; then
    ok "already trained"
else
    run "training the model (about 2 minutes)" "$VENV_PYTHON" -m phishscan train
    accuracy="$("$VENV_PYTHON" -c 'import json,sys; m=json.load(open(sys.argv[1]))["metrics"]; print(f"{m[\"accuracy\"]:.1%}")' \
        "$INSTALL_DIR/models/model.json" 2>/dev/null || true)"
    [ -n "$accuracy" ] && ok "accuracy on websites it never saw: $accuracy"
fi

step "The '$COMMAND_NAME' command"
if [ "$SKIP_COMMAND" = 1 ]; then
    note "  not added (--no-command)"
else
    mkdir -p "$BIN_DIR"
    if [ -e "$LAUNCHER" ] && ! grep -qF "$START_MARKER" "$LAUNCHER" 2>/dev/null; then
        die "$LAUNCHER already exists and wasn't made by PhishScan.
Pick another name with:  ./install.sh --command NAME"
    fi
    q_python="$(printf '%q' "$VENV_PYTHON")"
    q_uninstall="$(printf '%q' "$INSTALL_DIR/uninstall.sh")"
    q_command="$(printf '%q' "$COMMAND_NAME")"
    cat > "$LAUNCHER" <<EOF
#!/usr/bin/env bash
$START_MARKER
# Added by the PhishScan installer. Remove with: $COMMAND_NAME uninstall
# \`$COMMAND_NAME uninstall\` runs uninstall.sh instead of Python, so the
# install folder isn't in use while it's deleted.
if [ "\${1:-}" = "uninstall" ]; then shift; exec bash $q_uninstall --command $q_command "\$@"; fi
exec $q_python -m phishscan "\$@"
$END_MARKER
EOF
    chmod +x "$LAUNCHER"
    ok "$LAUNCHER"

    NEW_TERMINAL=0
    case ":$PATH:" in
        *":$BIN_DIR:"*) ;;
        *)
            uses_zsh=0
            case "${SHELL:-}" in *zsh) uses_zsh=1 ;; esac
            [ "$(uname -s)" = "Darwin" ] && uses_zsh=1   # macOS Terminal uses zsh
            for rc in "${SHELL_RCS[@]}"; do
                # .bashrc always; .zshrc if it exists or zsh is the user's shell
                # (on a Mac ~/.zshrc often doesn't exist yet).
                if [ "$rc" = "$HOME/.bashrc" ] || [ -f "$rc" ] || { [ "$rc" = "$HOME/.zshrc" ] && [ "$uses_zsh" = 1 ]; }; then
                    remove_block "$rc" || true
                    printf '\n%s\n# Added by the PhishScan installer. Remove with: %s uninstall\nexport PATH="%s:$PATH"\n%s\n' \
                        "$START_MARKER" "$COMMAND_NAME" "$BIN_DIR" "$END_MARKER" >> "$rc"
                    ok "added $BIN_DIR to PATH in $rc"
                fi
            done
            NEW_TERMINAL=1
            ;;
    esac
fi

step "AI explanations (optional): Ollama"
AI_READY=0
if [ "$OLLAMA_MODE" = no ]; then
    note "  skipped (--no-ollama)"
else
    if [ "$HAVE_OLLAMA" = 0 ]; then
        note "  Ollama runs AI models on this computer, so the explanations stay private."
        note "  It's optional: scans work without it, or use Claude (--ai claude)."
        want=1
        if [ "$OLLAMA_MODE" = yes ]; then want=0
        elif ask "Install Ollama now?" Y; then want=0
        fi
        if [ "$want" = 0 ]; then
            if [ "$(uname -s)" = "Darwin" ]; then
                if command -v brew >/dev/null 2>&1; then
                    run "installing Ollama with Homebrew" brew install ollama
                    brew services start ollama >> "$LOG" 2>&1 || true
                else
                    warn "Homebrew isn't installed, so Ollama can't be installed from here."
                    note "  Download the Ollama app: https://ollama.com/download/mac"
                    note "  then run: $COMMAND_NAME doctor"
                fi
            else
                if command -v curl >/dev/null 2>&1; then
                    note "  Running Ollama's official installer (https://ollama.com/install.sh)."
                    note "  It may ask for your password to install system-wide."
                    if curl -fsSL https://ollama.com/install.sh | sh; then
                        ok "Ollama installed"
                    else
                        warn "Ollama's installer failed - see https://ollama.com/download/linux"
                    fi
                else
                    warn "curl is missing. Install Ollama from https://ollama.com/download/linux"
                fi
            fi
            command -v ollama >/dev/null 2>&1 && HAVE_OLLAMA=1
        else
            note "  Not installed. Later: https://ollama.com/download, then: $COMMAND_NAME doctor"
        fi
    fi

    if [ "$HAVE_OLLAMA" = 1 ]; then
        if start_ollama; then
            models="$(ollama list 2>/dev/null | awk 'NR > 1 { print $1 }')"
            if [ -n "$models" ]; then
                ok "Ollama is running with $(echo "$models" | wc -l | tr -d ' ') model(s): $(echo "$models" | head -3 | paste -sd' ' -)"
                AI_READY=1
            else
                note "  Ollama has no model yet. $OLLAMA_MODEL is a good start (about 3 GB)."
                if [ "$OLLAMA_MODE" = yes ] || ask "Download $OLLAMA_MODEL now?" Y; then
                    if ollama pull "$OLLAMA_MODEL"; then
                        ok "$OLLAMA_MODEL downloaded"
                        AI_READY=1
                        current="$("$VENV_PYTHON" -m phishscan config get PHISHSCAN_OLLAMA_MODEL 2>/dev/null || true)"
                        [ -z "$current" ] && "$VENV_PYTHON" -m phishscan config set PHISHSCAN_OLLAMA_MODEL "$OLLAMA_MODEL" >> "$LOG" 2>&1
                    else
                        warn "Download failed. Try later: ollama pull $OLLAMA_MODEL"
                    fi
                else
                    note "  Later: ollama pull $OLLAMA_MODEL"
                fi
            fi
        else
            warn "Ollama is installed but not running. Start it (the Ollama app, or: ollama serve)."
        fi
    fi
fi

# An older install in ~/PhishScan is no longer needed once this one works.
if [ -n "$MIGRATE_FROM" ] && "$VENV_PYTHON" -m phishscan --version >/dev/null 2>&1; then
    rm -rf -- "$MIGRATE_FROM"
    ok "removed the old install folder $MIGRATE_FROM"
fi

# ---------------------------------------------------------------- summary
printf '\n%s%s PhishScan %s is installed.%s\n\n' "$GREEN" "$OK_MARK" "$VERSION" "$OFF"
printf '  %sFolder:%s    %s\n' "$B" "$OFF" "$INSTALL_DIR"
printf '  %sSettings:%s  %s/.env   (%s config)\n' "$B" "$OFF" "$INSTALL_DIR" "$COMMAND_NAME"
if [ "$AI_READY" = 1 ]; then
    printf '  %sAI:%s        Ollama, on this computer\n' "$B" "$OFF"
else
    printf '  %sAI:%s        not set up yet (%s doctor shows how)\n' "$B" "$OFF" "$COMMAND_NAME"
fi
echo
echo "  Try it:"
echo "    $COMMAND_NAME https://github.com/login    check a link"
echo "    $COMMAND_NAME                             open the website"
echo "    $COMMAND_NAME doctor                      check that everything works"
echo "    $COMMAND_NAME help                        all commands"
if [ "${NEW_TERMINAL:-0}" = 1 ]; then
    printf '\n  %sOpen a new terminal window first, so the %s command is found.%s\n' "$YELLOW" "$COMMAND_NAME" "$OFF"
fi
echo
