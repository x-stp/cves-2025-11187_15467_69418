# attempted chain

OCB leak + CMS overflow chained against a forking service.

```
CVE-2025-69418 (infoleak) -> ASLR defeat -> CVE-2025-15467 (RCE)
```

## what

| File | Description |
|------|-------------|
| `exploit_chain.py` | main exploit |
| `exploit_chain_orig.py` | same w/ notes |
| `exploit_chain_debug.py` | crash test (skips leak/canary) |
| `service_daemon.c` | vulnerable service |
| `find_offset.py` | offset probe |
| `gen_recip.sh` | RecipientInfo extraction |

## how

```bash
make full-chain
echo "CTF{FLAG}" > flag.txt
python3 exploit_chain.py
```

## why

| Protection | Bypass |
|------------|--------|
| ASLR | OCB leak exposes code pointer |
| NX | ret2existing (give_shell) |
| Stack Canary | bf_canary() over fork, or compile w/ -fno-stack-protector |
