Not my discovery. Never got around to a proper chain, though it's ~80% smashable; bf_canary needs a real target. 

~ glhf

## CVEs

| CVE | Type | Severity | Description |
|-----|------|----------|-------------|
| [CVE-2025-11187](CVE-2025-11187-PKCS12/) | Stack Overflow | High | PKCS#12 PBMAC1 keyLength validation bypass |
| [CVE-2025-15467](CVE-2025-15467-CMS/) | Stack Overflow | High | CMS AuthEnvelopedData IV length overflow |
| [CVE-2025-69418](CVE-2025-69418-OCB/) | Info Leak | Medium | OCB mode partial block encryption failure |

## Build

```bash
make all OPENSSL_PATH=/path/to/vulnerable/openssl
```

## Full chain

[full-chain/](full-chain/) chains CVE-2025-69418 (ASLR bypass) + CVE-2025-15467 (RCE) against a forking service.

Research/education only. Don't run this against anything you don't own.
