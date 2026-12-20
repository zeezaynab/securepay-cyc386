# Receipt-renderer: builds the vulnerable and hardened binaries side by side.
# make            -> build both
# make check      -> show the security flags of each (needs checksec, falls back to readelf)
# make clean
CC ?= gcc

# Vulnerable: every mitigation turned OFF so the bugs are clearly exploitable.
VULN_FLAGS  = -O0 -g -fno-stack-protector -no-pie -fno-pie \
              -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 \
              -z execstack -z norelro -Wno-format-security

# Hardened: full modern exploit-mitigation set.
SAFE_FLAGS  = -O2 -g -fstack-protector-all -fstack-clash-protection \
              -D_FORTIFY_SOURCE=2 -fPIE -pie \
              -Wl,-z,relro,-z,now -Wl,-z,noexecstack \
              -Wformat -Wformat-security -Werror=format-security

.PHONY: all check clean
all: receipt-renderer-vuln receipt-renderer-safe

receipt-renderer-vuln: receipt.c
	$(CC) $(VULN_FLAGS) -DVULN -o $@ $<
	@echo "built $@ (INSECURE - Red Team target)"

receipt-renderer-safe: receipt.c
	$(CC) $(SAFE_FLAGS) -o $@ $<
	@echo "built $@ (hardened)"

check: all
	@which checksec >/dev/null 2>&1 && { \
	  echo "== vuln =="; checksec --file=./receipt-renderer-vuln; \
	  echo "== safe =="; checksec --file=./receipt-renderer-safe; \
	} || bash checksec.sh

clean:
	rm -f receipt-renderer-vuln receipt-renderer-safe
