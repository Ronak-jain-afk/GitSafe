#!/bin/sh
set -eu

REPO_URL="${GITSAFE_REPO_URL:-https://github.com/Ronak-jain-afk/GitSafe.git}"
REF="${GITSAFE_REF:-main}"
INSTALL_SOURCE="git+${REPO_URL}@${REF}"
DATA_DIR="${GITSAFE_HOME:-${HOME}/.local/share/gitsafe}"
BIN_DIR="${GITSAFE_BIN_DIR:-${HOME}/.local/bin}"

if ! command -v git >/dev/null 2>&1; then
    echo "Error: git is required to install gitsafe." >&2
    exit 1
fi

if command -v uv >/dev/null 2>&1; then
    echo "Installing gitsafe via uv..."
    uv tool install --force "$INSTALL_SOURCE"
    exit 0
fi

if command -v pipx >/dev/null 2>&1; then
    echo "Installing gitsafe via pipx..."
    pipx install --force "$INSTALL_SOURCE"
    exit 0
fi

if ! command -v python3 >/dev/null 2>&1; then
    echo "Error: python3 (>= 3.9), uv, or pipx is required." >&2
    exit 1
fi

VENV_DIR="${DATA_DIR}/venv"
mkdir -p "$DATA_DIR" "$BIN_DIR"

echo "Creating virtual environment at ${VENV_DIR}..."
python3 -m venv "$VENV_DIR"
"${VENV_DIR}/bin/pip" install --upgrade pip >/dev/null
"${VENV_DIR}/bin/pip" install --no-cache-dir --upgrade "$INSTALL_SOURCE"

ln -sf "${VENV_DIR}/bin/gitsafe" "${BIN_DIR}/gitsafe"
echo "Installed gitsafe to ${BIN_DIR}/gitsafe"

case ":${PATH}:" in
    *":${BIN_DIR}:"*) ;;
    *)
        echo "Note: Add ${BIN_DIR} to your PATH to run 'gitsafe' from anywhere:"
        echo "  export PATH=\"${BIN_DIR}:\$PATH\""
        ;;
esac
