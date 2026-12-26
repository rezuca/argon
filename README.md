<div align="center">
  <img src="assets/argon-logo.png" alt="Argon logo" width="160" />
  <h1>Argon</h1>
  <p><strong>Element 18 (<code>Ar</code>) — Daemonless, rootless-first Linux container runtime in C11 &amp; Titanium.</strong></p>
  <p>
    <img src="https://img.shields.io/badge/version-v1.0.0-black?style=flat-square" alt="v1.0.0" />
    <img src="https://img.shields.io/badge/core-C11%20%2B%20Titanium-black?style=flat-square" alt="C11 + Titanium" />
    <img src="https://img.shields.io/badge/license-MIT-black?style=flat-square" alt="MIT License" />
  </p>
</div>

Named after **Argon (`Ar`, element 18)** — the noble gas that shields Titanium during welding. Argon ships a zero-dependency **C11** syscall/crypto core (`argon-boot`, `libargon_sys.{a,so}`) orchestrated by **Titanium (`.ti`)** modules.

## Verified Benchmarks

| Environment | Workload | Result |
| --- | --- | --- |
| Linux `6.12.105+` x86_64 (rootless) | `pid=1` boot (`--ro`, `--mask-proc`, `-v ...:ro`) | **1.155 ms – 2.389 ms** (`exit=0`) |
| Unrooted ARM64 Android / Termux | Docker Hub multi-arch `alpine:3.20` (`--proot-fallback`) | **62.140 ms** (`3.20.10 aarch64`, `exit=0`) |
| Build check | `cc -std=c11 -O2 -Wall -Wextra -Werror -fPIC` | **0 warnings** |

## Build

```sh
make clean && make && make shared
```

Outputs `argon-boot`, `libargon_sys.a`, and `libargon_sys.so`.

## CLI Quickstart

```sh
# Pull, list & remove images
./argon-boot --pull alpine:3.20
./argon-boot --images
./argon-boot --rmi <image_name>

# Run rootless (Linux with CONFIG_USER_NS=y) or with --proot-fallback (Termux)
./argon-boot --rootfs ~/.argon/images/library_alpine_3.20/rootfs --rootless --proot-fallback --bench -- /bin/sh -c "uname -m"
./argon-boot --exec library_alpine_3.20 -- /bin/sh -c "echo ok"

# Compose-style stacks (with depends_on & named volumes)
./argon-boot --stack-plan ArgonStack.example
./argon-boot --stack-up ArgonStack.example --proot-fallback

# Volumes, logs & build cache
./argon-boot --vol-create appdata && ./argon-boot --vol-ls && ./argon-boot --vol-rm appdata
./argon-boot --logs <id>
./argon-boot --build-cache Argonfile.example
./argon-boot --build Argonfile.example ./out_rootfs

# Self-healing doctor, crypto & registry auth
./argon-boot --doctor --fix --rootfs ~/.argon/images/library_alpine_3.20/rootfs
./argon-boot --sha256 Argonfile.example
./argon-boot --seal Argonfile.example sealed.argn "passphrase"
./argon-boot --unseal sealed.argn restored.txt "passphrase"
./argon-boot --login ghcr.io <user> <token>

# Networking
./argon-boot --forward 8080 127.0.0.1 8081
sudo ./argon-boot --setup-nat 10.88.0.0/16 eth0
```

## Titanium (`.ti`) FFI Integration

All 5 `.ti` modules (`argon.ti`, `argon_ffi.ti`, `argon_oci.ti`, `argon_stack.ti`, `argon_policy.ti`) compile with `titanium-cc emit` and link against `libargon_sys.so` using Titanium's C ABI (`int` → `int64_t`, `str` → `const char *`):

```sh
cc -O2 -I~/titanium-upload/titanium ~/titanium-upload/titanium/titanium.c -lm -o ./titanium-cc
./titanium-cc emit argon.ti > argon_gen.c
cc -O2 -I~/titanium-upload/titanium argon_gen.c -L. -largon_sys -o ti-argon
LD_LIBRARY_PATH=. ./ti-argon
```

Exported C-ABI symbols: `argon_ffi_version`, `argon_ffi_pull`, `argon_ffi_doctor`, `argon_ffi_ps`, `argon_ffi_stop`, `argon_ffi_rm`, `argon_ffi_sha256`, `argon_ffi_seal`, `argon_ffi_unseal`.

## Security & Cryptography

- **Isolation & guards:** `seccomp-bpf` filter, `--ro` rootfs, `--mask-proc`, and path-traversal checks across tar extraction, whiteouts, volumes, images, and `COPY`.
- **Authenticated sealing (`ARG2`):** PBKDF2-HMAC-SHA256 (100,000 iterations, 16-byte random salt) + ChaCha20 + HMAC-SHA256 with constant-time tag verification (backward-compatible with legacy `ARGN` v1 reads).
- **Registry auth:** `--login` writes `~/.argon/auth.conf` with mode `0600`, automatically read by `--pull` via `curl -u`.

## Privileged Linux Verification

Writable `overlayfs`, `cgroups v2` limits (`memory.max`, `cpu.max`, `pids.max`), and `iptables` NAT (`--setup-nat`) are wired and ready to test on a root Linux host:

```sh
sudo sh ./test_priv_linux.sh eth0
```

## License

[MIT](LICENSE) © 2026 rezuca
