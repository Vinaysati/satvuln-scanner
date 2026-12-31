#!/bin/bash
# Verify the six optional Homebrew command line tools. Never change permissions.
set -u
case "${1:---check}" in
    --install|--check) mode="${1:---check}" ;;
    *) echo "Usage: bash tools/mac_tools.sh [--install|--check] [tool]" >&2; exit 2 ;;
esac
if [[ "$(uname -s)" != Darwin ]] || ! command -v brew >/dev/null; then
    echo "macOS and Homebrew are required." >&2
    exit 2
fi
export HOMEBREW_NO_INSTALL_CLEANUP=1 HOMEBREW_NO_ANALYTICS=1
failed=0
case "${2:-all}" in
    all) names=(trivy osv-scanner gitleaks checksec binwalk cve-bin-tool) ;;
    trivy|osv-scanner|gitleaks|checksec|binwalk|cve-bin-tool) names=("$2") ;;
    *) echo "Unknown tool" >&2; exit 2 ;;
esac
for name in "${names[@]}"; do
    if ! command -v "$name" >/dev/null && [[ "$mode" == --install ]]; then
        if ! brew install --formula "$name"; then
            echo "FAILED $name installation"
            failed=1
            continue
        fi
    fi
    if ! command -v "$name" >/dev/null; then
        echo "MISSING $name"
        failed=1
        continue
    fi
    case "$name" in
        gitleaks|checksec) arg=version ;;
        *) arg=--version ;;
    esac
    if output=$("$name" "$arg" 2>&1) || output=$("$name" --version 2>&1); then
        version=$(printf '%s\n' "$output" | grep -E '[0-9]+[.][0-9]+' | head -n 1)
        if [[ -n "$version" ]]; then
            echo "VERIFIED $name $version"
            continue
        fi
    fi
    echo "FAILED $name version check"
    failed=1
done
exit "$failed"
