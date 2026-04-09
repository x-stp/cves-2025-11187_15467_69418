# OpenSSL CVEs 2025 - Build Makefile
# Set OPENSSL_PATH to your vulnerable OpenSSL build

OPENSSL_PATH ?= /path/to/openssl-build/src
CFLAGS = -g -I$(OPENSSL_PATH)/include
LDFLAGS = -L$(OPENSSL_PATH) -ldl -pthread

# Binaries
TARGETS = CVE-2025-11187-PKCS12/trigger_p12 \
          CVE-2025-15467-CMS/pwn_cms \
          CVE-2025-69418-OCB/poc_ocb \
          CVE-2025-69418-OCB/poc_aslr_leak \
          full-chain/service_daemon

.PHONY: all clean payloads check

all: $(TARGETS) payloads

# CVE-2025-11187
cve-2025-11187: CVE-2025-11187-PKCS12/trigger_p12 CVE-2025-11187-PKCS12/evil.p12

CVE-2025-11187-PKCS12/trigger_p12: CVE-2025-11187-PKCS12/pop_p12.c
	$(CC) $(CFLAGS) -o $@ $< $(OPENSSL_PATH)/libcrypto.a $(LDFLAGS)

CVE-2025-11187-PKCS12/evil.p12: CVE-2025-11187-PKCS12/create_p12.py
	cd CVE-2025-11187-PKCS12 && python3 create_p12.py

# CVE-2025-15467
cve-2025-15467: CVE-2025-15467-CMS/pwn_cms CVE-2025-15467-CMS/payload.der

CVE-2025-15467-CMS/pwn_cms: CVE-2025-15467-CMS/test_exploit.c
	$(CC) $(CFLAGS) -o $@ $< $(OPENSSL_PATH)/libssl.a $(OPENSSL_PATH)/libcrypto.a $(LDFLAGS)

CVE-2025-15467-CMS/payload.der: CVE-2025-15467-CMS/create.py
	cd CVE-2025-15467-CMS && python3 create.py

# CVE-2025-69418
cve-2025-69418: CVE-2025-69418-OCB/poc_ocb CVE-2025-69418-OCB/poc_aslr_leak

CVE-2025-69418-OCB/poc_ocb: CVE-2025-69418-OCB/poc_ocb.c
	$(CC) $(CFLAGS) -o $@ $< $(OPENSSL_PATH)/libcrypto.a $(LDFLAGS)

CVE-2025-69418-OCB/poc_aslr_leak: CVE-2025-69418-OCB/poc_aslr_leak.c
	$(CC) $(CFLAGS) -o $@ $< $(OPENSSL_PATH)/libcrypto.a $(LDFLAGS)

# Full chain
full-chain: full-chain/service_daemon

full-chain/service_daemon: full-chain/service_daemon.c
	$(CC) $(CFLAGS) -o $@ $< $(OPENSSL_PATH)/libcrypto.a $(LDFLAGS)

# Generate all payloads
payloads: CVE-2025-11187-PKCS12/evil.p12 CVE-2025-15467-CMS/payload.der

clean:
	rm -f $(TARGETS)
	rm -f CVE-2025-11187-PKCS12/evil.p12
	rm -f CVE-2025-15467-CMS/payload.der CVE-2025-15467-CMS/payload.c
	rm -f full-chain/exploit_payload.der

check: all
	@echo "Testing CVE-2025-11187..."
	-cd CVE-2025-11187-PKCS12 && ./trigger_p12 evil.p12 2>&1 | head -1
	@echo "Testing CVE-2025-69418..."
	-cd CVE-2025-69418-OCB && ./poc_ocb 2>&1 | grep "VULNERABILITY"

help:
	@echo "OpenSSL CVEs 2025 - Build System"
	@echo ""
	@echo "Usage: make [target] OPENSSL_PATH=/path/to/openssl"
	@echo ""
	@echo "Targets:"
	@echo "  all             - Build everything"
	@echo "  cve-2025-11187  - Build PKCS#12 exploit"
	@echo "  cve-2025-15467  - Build CMS exploit"
	@echo "  cve-2025-69418  - Build OCB exploit"
	@echo "  full-chain      - Build full chain service"
	@echo "  payloads        - Generate malicious payloads"
	@echo "  clean           - Remove built files"
	@echo "  check           - Run basic tests"
