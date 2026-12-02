#!/bin/bash
# Double-click to start KOPO on macOS (or run ./KOPO.command on Linux).
cd "$(dirname "$0")" || exit 1
if command -v python3 >/dev/null 2>&1; then
  python3 run_kopo.py "$@"
  status=$?
else
  echo
  echo "  Python 3 is not installed. Get it from https://www.python.org/downloads/"
  echo "  then double-click KOPO.command again."
  (open "https://www.python.org/downloads/" 2>/dev/null || xdg-open "https://www.python.org/downloads/" 2>/dev/null) &
  status=1
fi
if [ $status -ne 0 ]; then read -n1 -r -p "Press any key to close..."; fi
exit $status
