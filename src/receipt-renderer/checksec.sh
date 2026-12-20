#!/usr/bin/env bash
# Minimal checksec using readelf, so you don't need the checksec package installed.
# Shows the mitigations on each build. Use `make check` which calls this.
set -u
inspect() {
  local f="$1"; [ -f "$f" ] || { echo "$f: not built"; return; }
  local h; h=$(readelf -h "$f")
  local d; d=$(readelf -d "$f" 2>/dev/null)
  local l; l=$(readelf -lW "$f" 2>/dev/null)
  local s; s=$(readelf -sW "$f" 2>/dev/null)
  echo "== $f =="
  echo "$h" | grep -q "DYN (Position" && echo "  PIE       : yes (ASLR)" || echo "  PIE       : NO"
  echo "$s" | grep -q "__stack_chk_fail" && echo "  Canary    : yes" || echo "  Canary    : NO"
  echo "$l" | grep -q "GNU_STACK.*RWE" && echo "  NX        : NO (exec stack)" || echo "  NX        : yes"
  if echo "$d" | grep -q "BIND_NOW"; then echo "  RELRO     : full";
  elif echo "$l" | grep -q "GNU_RELRO"; then echo "  RELRO     : partial";
  else echo "  RELRO     : NO"; fi
  echo "$s" | grep -q "__printf_chk\|__strcpy_chk\|__snprintf_chk" && echo "  FORTIFY   : yes" || echo "  FORTIFY   : NO"
  echo
}
inspect ./receipt-renderer-vuln
inspect ./receipt-renderer-safe
