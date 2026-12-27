#!/bin/bash
# Read "FLOWS RATE RTT LOSS BUF SECS [VAR=value]" lines from stdin and run them,
# JOBS at a time.
here=$(cd "$(dirname "$0")" && pwd)
grep -vE '^\s*(#|$)' | xargs -P "${JOBS:-$(nproc)}" -I{} bash -c 'o=$('"$here"'/run.sh {} 2>&1); echo "$o"'
