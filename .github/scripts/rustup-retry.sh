#!/usr/bin/env bash
# Retry just the failed toolchain setup command. Even the channel manifest
# fetch can fail on a transient DNS error before any target is installed.
set -eu

for delay in 5 15 45; do
    if rustup "$@"; then
        exit 0
    fi
    echo "::warning::rustup $* failed, retrying in ${delay}s"
    sleep "$delay"
done

# Preserve rustup's diagnostics and exit status on the last attempt.
exec rustup "$@"
