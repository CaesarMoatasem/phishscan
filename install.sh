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
# Installs PhishScan into its own folder (default: ~/PhishScan) so it runs
# independently of the folder you downloaded or cloned:
#
#     PhishScan/
#         src/phishscan/     program code
#         .venv/             Python + libraries
#         data/              training datasets
#         models/            trained model
#         reports/figures/   charts
#         reports/logs/      training reports
#         reports/pdf/       a PDF report of every scan
#         reports/json/      the same reports as JSON
#         LICENSE, NOTICE, README.md
#
# Then it downloads the datasets, trains the model and adds a `phishscan`
# command (a small launcher in ~/.local/bin).
#
# Running it again updates the program code and keeps your data, model
# and reports.
#
# Usage:
#     ./install.sh                     install into ~/PhishScan
#     ./install.sh --dir /opt/phish    install somewhere else
#     ./install.sh --skip-training     train later with: phishscan train
#     ./install.sh --no-command        don't add the phishscan command
#     ./install.sh --command NAME      name the command something else
#     ./install.sh --uninstall [--yes] remove it again (asks first)

set -euo pipefail

SOURCE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_DIR="$HOME/PhishScan"
COMMAND_NAME="phishscan"
BIN_DIR="${PHISHSCAN_BIN_DIR:-$HOME/.local/bin}"   # override for testing
SKIP_TRAINING=0
SKIP_COMMAND=0
UNINSTALL=0
FORCE=0

START_MARKER="# >>> phishscan >>>"
END_MARKER="# <<< phishscan <<<"
PROGRAM_FILES=(pyproject.toml requirements.txt LICENSE NOTICE README.md install.sh uninstall.sh)
DATA_FOLDERS=(data models reports/figures reports/logs reports/pdf reports/json)
SHELL_RCS=("$HOME/.bashrc" "$HOME/.zshrc")

# ------------------------------------------------------------------ helpers
if [ -t 1 ]; then
    C_STEP=$'\033[1;36m'; C_OK=$'\033[1;32m'; C_WARN=$'\033[1;33m'; C_ERR=$'\033[1;31m'; C_OFF=$'\033[0m'
else
    C_STEP=""; C_OK=""; C_WARN=""; C_ERR=""; C_OFF=""
fi

step() { printf '\n%s==> %s%s\n' "$C_STEP" "$1" "$C_OFF"; }
warn() { printf '%s%s%s\n' "$C_WARN" "$1" "$C_OFF"; }
die()  { printf '%sERROR: %s%s\n' "$C_ERR" "$1" "$C_OFF" >&2; exit 1; }

usage() {
    sed -n '/^# Usage:/,/^$/p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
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
# there (so a reinstall never overwrites your data or reports).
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

# --------------------------------------------------------------- arguments
while [ $# -gt 0 ]; do
    case "$1" in
        --dir)            INSTALL_DIR="${2:?--dir needs a folder}"; shift 2 ;;
        --dir=*)          INSTALL_DIR="${1#*=}"; shift ;;
        --command)        COMMAND_NAME="${2:?--command needs a name}"; shift 2 ;;
        --command=*)      COMMAND_NAME="${1#*=}"; shift ;;
        --skip-training)  SKIP_TRAINING=1; shift ;;
        --no-command)     SKIP_COMMAND=1; shift ;;
        --uninstall)      UNINSTALL=1; shift ;;
        -y|--yes|--force) FORCE=1; shift ;;
        -h|--help)        usage; exit 0 ;;
        *)                usage; die "unknown option: $1" ;;
    esac
done

if [ "$UNINSTALL" = 0 ]; then
    mkdir -p "$INSTALL_DIR" || die "can't create $INSTALL_DIR"
fi
if [ -d "$INSTALL_DIR" ]; then INSTALL_DIR="$(cd "$INSTALL_DIR" && pwd)"; fi
IN_PLACE=0; [ "$INSTALL_DIR" = "$SOURCE_DIR" ] && IN_PLACE=1
VENV_DIR="$INSTALL_DIR/.venv"
VENV_PYTHON="$VENV_DIR/bin/python"
LAUNCHER="$BIN_DIR/$COMMAND_NAME"

# ---------------------------------------------------------------- uninstall
if [ "$UNINSTALL" = 1 ]; then
    # Safety: never delete a source checkout (your cloned project).
    is_checkout=0; [ -e "$INSTALL_DIR/.git" ] && is_checkout=1
    delete_folder=0
    if [ "$is_checkout" = 0 ] && [ -d "$INSTALL_DIR" ] && [ "$INSTALL_DIR" != "$HOME" ] && [ "$INSTALL_DIR" != "/" ]; then
        delete_folder=1
    fi

    printf '%sPhishScan - uninstall%s\n' "$C_OK" "$C_OFF"
    echo "This will:"
    echo "  - remove the '$COMMAND_NAME' command ($LAUNCHER)"
    if [ "$delete_folder" = 1 ]; then
        warn "  - DELETE $INSTALL_DIR"
        warn "    (the program, its data, trained model, reports and the .env file with your API keys)"
    elif [ "$is_checkout" = 1 ]; then
        echo "  (keep $INSTALL_DIR - it's a source checkout with .git)"
    fi

    if [ "$FORCE" = 0 ]; then
        if [ ! -t 0 ]; then
            die "Not asking in a non-interactive shell. Run again with --yes to uninstall."
        fi
        read -r -p "Continue? [y/N] " answer
        case "$answer" in
            y|Y|yes|YES|Yes) ;;
            *) echo "Cancelled - nothing was changed."; exit 0 ;;
        esac
    fi

    step "Removing the '$COMMAND_NAME' command"
    removed=0
    # Only remove a launcher PhishScan wrote for THIS install folder, never
    # someone else's program or a launcher for another PhishScan folder.
    if [ -f "$LAUNCHER" ] && grep -qF "$START_MARKER" "$LAUNCHER" \
            && grep -qF "$(printf '%q' "$VENV_PYTHON")" "$LAUNCHER"; then
        rm -f "$LAUNCHER"; echo "    removed $LAUNCHER"; removed=1
    elif [ -f "$LAUNCHER" ] && grep -qF "$START_MARKER" "$LAUNCHER"; then
        echo "    kept $LAUNCHER (it belongs to another PhishScan folder)"
    fi
    # The PATH line goes once no PhishScan launcher is left in $BIN_DIR.
    if ! grep -qsF "$START_MARKER" "$BIN_DIR"/* 2>/dev/null; then
        for rc in "${SHELL_RCS[@]}"; do
            if remove_block "$rc"; then echo "    removed the PATH line from $rc"; removed=1; fi
        done
    fi
    [ "$removed" = 1 ] || echo "    nothing to remove"

    if [ "$delete_folder" = 1 ]; then
        step "Deleting $INSTALL_DIR"
        cd "$HOME"   # don't stand in the folder we delete
        rm -rf -- "$INSTALL_DIR"
        echo "    deleted"
    fi

    printf '\n%sPhishScan has been uninstalled.%s\n' "$C_OK" "$C_OFF"
    exit 0
fi

# ------------------------------------------------------------------ install
printf '%sPhishScan - installer%s\n' "$C_OK" "$C_OFF"
echo "Installing into: $INSTALL_DIR"

# 1. Program files
if [ "$IN_PLACE" = 1 ]; then
    step "Installing in the source folder itself - nothing to copy"
else
    step "Copying program files"
    # Replace the code completely, so files deleted upstream don't linger.
    rm -rf -- "$INSTALL_DIR/src"
    cp -R "$SOURCE_DIR/src" "$INSTALL_DIR/src"
    find "$INSTALL_DIR/src" -depth -type d \( -name "__pycache__" -o -name "*.egg-info" \) \
        -exec rm -rf {} +
    echo "    src/"
    for f in "${PROGRAM_FILES[@]}"; do
        if [ -f "$SOURCE_DIR/$f" ]; then cp "$SOURCE_DIR/$f" "$INSTALL_DIR/"; echo "    $f"; fi
    done
    chmod +x "$INSTALL_DIR/install.sh" "$INSTALL_DIR/uninstall.sh" 2>/dev/null || true
fi

for d in "${DATA_FOLDERS[@]}"; do mkdir -p "$INSTALL_DIR/$d"; done

if [ "$IN_PLACE" = 0 ]; then
    # Reuse datasets, a trained model and earlier reports from the source
    # folder, if it has them, instead of downloading/training again.
    for d in data models reports; do
        n="$(copy_if_missing "$SOURCE_DIR/$d" "$INSTALL_DIR/$d")"
        [ "$n" -gt 0 ] && echo "    $d/ ($n file(s) reused from the source folder)"
    done
fi

# 2. Virtual environment
if [ -x "$VENV_PYTHON" ]; then
    step "Virtual environment already exists - skipping"
else
    step "Creating virtual environment (.venv)"
    PYTHON="$(find_python)" || die "Python 3.9 or newer was not found.
Install it, for example:
    macOS:          brew install python   (or the installer from python.org)
    Ubuntu/Debian:  sudo apt install python3 python3-venv
    Fedora:         sudo dnf install python3
    Arch:           sudo pacman -S python
then run this installer again."
    echo "    using $PYTHON ($("$PYTHON" --version 2>&1))"
    if ! "$PYTHON" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)'; then
        warn "    This Python is older than 3.11, so older library versions will be used."
        warn "    For the best results install a newer one (macOS: brew install python),"
        warn "    delete $VENV_DIR and run this installer again."
    fi
    if ! "$PYTHON" -m venv "$VENV_DIR"; then
        rm -rf -- "$VENV_DIR"
        die "Couldn't create a virtual environment.
On Ubuntu/Debian install the venv module first:
    sudo apt install python3-venv
then run this installer again."
    fi
fi

# 3. pip
step "Updating pip"
"$VENV_PYTHON" -m pip install --upgrade pip --disable-pip-version-check

# 4. The program + libraries. Editable install from the install folder's own
#    src/, so the program finds data/, models/ and reports/ right next to it.
step "Installing PhishScan and its libraries (first time takes a few minutes)"
"$VENV_PYTHON" -m pip install --disable-pip-version-check -e "$INSTALL_DIR"

# Settings and API keys: one .env file in the install folder (never overwritten).
step "Settings file for API keys"
"$VENV_PYTHON" -m phishscan config init

# 5. Data + model
if [ "$SKIP_TRAINING" = 1 ]; then
    step "Skipping data download and training (--skip-training)"
else
    if [ -f "$INSTALL_DIR/data/phishing_links.csv" ]; then   # the newest dataset
        step "Datasets already in data/ - skipping download"
    else
        step "Downloading the training datasets"
        "$VENV_PYTHON" -m phishscan download
    fi
    if [ -f "$INSTALL_DIR/models/model.pkl" ]; then
        step "Model already trained (models/model.pkl) - skipping"
    else
        step "Training the model (takes a few minutes)"
        "$VENV_PYTHON" -m phishscan train
    fi
fi

# 6. The one-word command: a small launcher script in ~/.local/bin.
if [ "$SKIP_COMMAND" = 1 ]; then
    step "Not adding the '$COMMAND_NAME' command (--no-command)"
else
    step "Adding the '$COMMAND_NAME' command"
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
    echo "    $LAUNCHER"

    # Make sure the launcher's folder is on PATH in new terminals.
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
                    echo "    added $BIN_DIR to PATH in $rc"
                fi
            done
            warn "Open a new terminal window before using '$COMMAND_NAME'."
            ;;
    esac
fi

printf '\n%sAll done! PhishScan is installed in %s%s\n' "$C_OK" "$INSTALL_DIR" "$C_OFF"
echo "  $COMMAND_NAME                 start the website"
echo "  $COMMAND_NAME <url>           check a URL in the terminal"
echo "  $COMMAND_NAME help            all commands"
echo "  $COMMAND_NAME config          settings and API keys"
echo "  $COMMAND_NAME uninstall       remove PhishScan from this computer"
echo
echo "Settings and API keys: $INSTALL_DIR/.env"
echo "  (edit it, or use '$COMMAND_NAME config', or the website's Settings page)"
echo
