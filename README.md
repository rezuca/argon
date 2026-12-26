<div align="center">
  <img src="assets/argon-logo.png" alt="Argon logo" width="160" />
  <h1>Argon</h1>
  <p><strong>Element 18 (<code>Ar</code>) — Daemonless, rootless-first Linux container runtime in C11 &amp; Titanium.</strong></p>
  <p>
    <a href="https://github.com/rezuca/argon/releases/tag/v1.0.0"><img src="https://img.shields.io/badge/version-v1.0.0-black?style=flat-square" alt="v1.0.0" /></a>
    <img src="https://img.shields.io/badge/core-C11%20%2B%20Titanium-black?style=flat-square" alt="C11 + Titanium" />
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-Rezuca%201.0-black?style=flat-square" alt="Rezuca Open License v1.0" /></a>
    <a href="https://instagram.com/rezucai"><img src="https://img.shields.io/badge/instagram-%40rezucai-black?style=flat-square" alt="Instagram @rezucai" /></a>
  </p>
</div>

Named after **Argon (`Ar`, element 18)** — the noble gas that shields Titanium during welding — Argon is a lightweight, zero-dependency **C11** syscall and cryptography core (`argon-boot`, `libargon_sys.{a,so}`) orchestrated by **Titanium (`.ti`)** modules. It runs natively on Linux via unprivileged namespaces and falls back cleanly to `proot` on unrooted Android / Termux environments.

## Why Argon?

- **Daemonless:** No background service required. Every container spawns directly from `argon-boot` or via `libargon_sys.so`.
- **Rootless-first:** Built around Linux `USER`, `UTS`, `PID`, `IPC`, `MNT`, and `NET` namespaces with `--proot-fallback` when `clone()` returns `EINVAL`/`EPERM`.
- **Zero external C dependencies:** Pure `-std=c11` compiled strictly with `-Wall -Wextra -Werror -fPIC`. Uses host `curl` only for registry pulls via safe `fork()` + `execvp()`.
- **Self-contained tooling:** Ships its own OCI ref/manifest parser, tar/gzip/zstd layer extractor, FIPS 180-4 SHA-256, PBKDF2-HMAC-SHA256 + ChaCha20 file sealing, build cache, compose-style stack runner, and doctor diagnostics.

## Verified Benchmarks

| Environment | Workload | Result |
| --- | --- | --- |
| Linux `6.12.105+` x86_64 (rootless) | `pid=1` boot (`--ro`, `--mask-proc`, `-v ...:ro`) | **1.155 ms – 2.389 ms** (`exit=0`) |
| Unrooted ARM64 Android / Termux | Docker Hub multi-arch `alpine:3.20` (`--proot-fallback`) | **62.140 ms** (`3.20.10 aarch64`, `exit=0`) |
| Build check | `cc -std=c11 -O2 -Wall -Wextra -Werror -fPIC` | **0 warnings** |

## Architecture

### C11 Core (`libargon_sys.{a,so}` & `argon-boot`)

| Module | Responsibility |
| --- | --- |
| `argon_boot.c` | CLI entrypoint, flag parser, image/volume/log/exec dispatch |
| `argon_sys.{h,c}` | Namespaces (`UTS`/`PID`/`IPC`/`MNT`/`NET`/`USER`), `overlayfs`, `pivot_root`/`chroot`, `cgroups v2`, bind mounts, `--proot-fallback`, `--bench` |
| `argon_tar.{h,c}` | Safe ustar, `.tar.gz`, and `.tar.zst` extraction with OCI whiteouts (`.wh.*`) and hardlink support |
| `argon_elf.{h,c}` | ELF32/64 host architecture guard (`--inspect-elf`, `--arch-check`) |
| `argon_seccomp.{h,c}` | Hardened `seccomp-bpf` syscall filter (`--seccomp`) |
| `argon_oci.{h,c}` | Multi-arch `index.json` selector, Docker Hub/GHCR pull, `~/.argon/auth.conf` (`0600`) |
| `argon_build.{h,c}` | `Argonfile` parser, chained SHA-256 build cache, `WORKDIR`/`COPY` image builder, `ArgonStack` planner & runner |
| `argon_state.{h,c}` | Container state tracking (`--ps`, `--stop`, `--rm`, `--logs`, `--exec`) and local image/volume store |
| `argon_net.{h,c}` | Port publishing (`-p`), DNS injection (`--dns`), rootless `select()` TCP forwarder (`--forward`), `iptables` NAT (`--setup-nat`) |
| `argon_crypto.{h,c}` | FIPS 180-4 SHA-256 (`--sha256`) and `ARG2` PBKDF2-HMAC-SHA256 + ChaCha20 + HMAC-SHA256 (`--seal` / `--unseal`) |
| `argon_doctor.{h,c}` | Host & rootfs health checks with auto-repair (`--doctor [--fix]`) |
| `argon_ffi.{h,c}` | Stable C-ABI bridge aligned to Titanium's `ti_to_c_type()` conventions |

### Titanium Modules (`.ti`)

- `argon.ti` — Core runtime entrypoint & version check
- `argon_ffi.ti` — FFI bindings for `libargon_sys.so`
- `argon_oci.ti` — Registry pull & OCI helpers
- `argon_stack.ti` — Multi-service stack orchestration
- `argon_policy.ti` — Security & execution policy checks

## Build

```sh
make clean && make && make shared
```

Produces:
- `argon-boot` — Standalone CLI binary
- `libargon_sys.a` — Static C11 library
- `libargon_sys.so` — Shared library for Titanium FFI and external bindings

## CLI Reference

### Image Management

```sh
./argon-boot --pull alpine:3.20                  # Pull multi-arch image from Docker Hub / GHCR
./argon-boot --login ghcr.io <user> <token>      # Save credentials to ~/.argon/auth.conf (mode 0600)
./argon-boot --images                            # List local images with recursive sizes
./argon-boot --rmi library_alpine_3.20           # Remove local image
./argon-boot --parse-ref alpine:3.20             # Inspect parsed registry, repo, and URLs
./argon-boot --parse-manifest manifest.json      # Inspect OCI manifest layers
./argon-boot --extract-layer layer.tar ./rootfs  # Safely extract tar/gz/zst layer
./argon-boot --inspect-elf /bin/sh               # Check ELF32/64 architecture vs host
```

### Container Execution & Lifecycle

```sh
# Rootless Linux boot (or Termux with --proot-fallback)
./argon-boot --rootfs ~/.argon/images/library_alpine_3.20/rootfs --rootless --proot-fallback --bench -- /bin/sh -c "uname -m"

# Container management
./argon-boot --ps                                # List containers
./argon-boot --exec <id> -- /bin/sh -c "echo ok" # Execute command in container/image
./argon-boot --logs <id>                         # View container logs
./argon-boot --stop <id>                         # Stop container
./argon-boot --rm <id>                           # Remove container record
```

### Runtime Flags

| Flag | Description |
| --- | --- |
| `--lower <dir> --upper <dir> --work <dir>` | Stack copy-on-write `overlayfs` |
| `--hostname <name>` | Set UTS hostname (default `argon-box`) |
| `--workdir <path>` | Set in-container working directory (default `/`) |
| `--mem-mb <n>` | `cgroups v2` `memory.max` limit (MiB) |
| `--cpu <pct>` | `cgroups v2` `cpu.max` limit (% of 1 core) |
| `--pids <n>` | `cgroups v2` `pids.max` limit |
| `--rootless` | Unprivileged `USER` namespace `uid_map`/`gid_map` |
| `--net-isolate` | Private `NET` namespace |
| `-v, --volume <host:container[:ro]>` | Bind-mount host volume (max 16) |
| `-p, --publish <host:ctr[/tcp\|udp]>` | Register port mapping |
| `--dns <nameserver>` | Write guest `/etc/resolv.conf` & `/etc/hosts` |
| `--ro` | Remount rootfs read-only |
| `--mask-proc` | Mask sensitive `/proc` files |
| `--seccomp` | Install hardened `seccomp-bpf` filter |
| `--arch-check` | Verify ELF arch matches host before `exec` |
| `--proot-fallback` | Use `proot` when `clone()` returns `EINVAL`/`EPERM` |
| `--bench` | Print wall-clock timing (`us`/`ms`) |

### Builds, Stacks & Volumes

```sh
# Argonfile builds & SHA-256 layer cache
./argon-boot --parse-argonfile Argonfile.example
./argon-boot --build-cache Argonfile.example
./argon-boot --build Argonfile.example ./out_rootfs

# Compose-style stacks (parallel spawning + depends_on ordering)
./argon-boot --stack-plan ArgonStack.example
./argon-boot --stack-up ArgonStack.example --proot-fallback

# Named volumes
./argon-boot --vol-create appdata
./argon-boot --vol-ls
./argon-boot --vol-rm appdata
```

Example `Argonfile`:

```dockerfile
FROM alpine:3.20
ENV ARGON_ENV=prod
WORKDIR /app
COPY ./bin/server /app/server
RUN chmod +x /app/server
CMD ["/app/server", "--port", "8080"]
```

Example `ArgonStack`:

```ini
service api
image   alpine:3.20
port    8080:8080/tcp
volume  appdata:/data
env     ARGON_ENV=prod
cmd     echo api up

service worker
depends_on api
image   alpine:3.20
volume  appdata:/data:ro
env     ROLE=worker
cmd     echo worker up
```

### Crypto, Diagnostics & Networking

```sh
# Self-healing diagnostics
./argon-boot --doctor --fix --rootfs ~/.argon/images/library_alpine_3.20/rootfs

# Hashing & authenticated sealing (ARG2: PBKDF2-HMAC-SHA256 + ChaCha20 + HMAC-SHA256)
./argon-boot --sha256 Argonfile.example
./argon-boot --seal Argonfile.example sealed.argn "passphrase"
./argon-boot --unseal sealed.argn restored.txt "passphrase"

# Networking
./argon-boot --forward 8080 127.0.0.1 8081        # Rootless TCP port forwarder
sudo ./argon-boot --setup-nat 10.88.0.0/16 eth0   # iptables MASQUERADE NAT
```

## Titanium (`.ti`) FFI Integration

All 5 `.ti` modules compile with `titanium-cc emit` and link against `libargon_sys.so` using Titanium's C ABI (`int` → `int64_t`, `str` → `const char *`):

```sh
cc -O2 -I~/titanium-upload/titanium ~/titanium-upload/titanium/titanium.c -lm -o ./titanium-cc
./titanium-cc emit argon.ti > argon_gen.c
cc -O2 -I~/titanium-upload/titanium argon_gen.c -L. -largon_sys -o ti-argon
LD_LIBRARY_PATH=. ./ti-argon
```

Exported C-ABI symbols:
`argon_ffi_version`, `argon_ffi_pull`, `argon_ffi_doctor`, `argon_ffi_ps`, `argon_ffi_stop`, `argon_ffi_rm`, `argon_ffi_sha256`, `argon_ffi_seal`, `argon_ffi_unseal`.

## Security & Cryptography

- **Isolation & path guards:** Hardened `seccomp-bpf` filter, `--ro` rootfs, `--mask-proc`, and path-traversal checks across tar extraction, OCI whiteouts, volumes, image deletion, and `COPY`.
- **Authenticated sealing (`ARG2`):** Uses PBKDF2-HMAC-SHA256 (100,000 iterations, 16-byte random salt) + ChaCha20 + HMAC-SHA256 with constant-time tag verification. Backward-compatible with legacy `ARGN` v1 reads.
- **Registry credentials:** `--login` stores credentials in `~/.argon/auth.conf` with mode `0600`, automatically loaded during `--pull` via `curl -u`.

## Privileged Linux Verification

Rootless Linux (`6.12.105+` x86_64) and unrooted ARM64 Android/Termux paths are live-verified. Writable `overlayfs`, `cgroups v2` limits (`memory.max`, `cpu.max`, `pids.max`), and `iptables` NAT (`--setup-nat`) are wired and ready to run on a rooted Linux host:

```sh
sudo sh ./test_priv_linux.sh eth0
```

## Connect

- **GitHub:** [github.com/rezuca/argon](https://github.com/rezuca/argon)
- **Instagram:** [@rezucai](https://instagram.com/rezucai) · [@rishad.xe](https://instagram.com/rishad.xe)

## License

[Rezuca Open License v1.0](LICENSE) © 2026 **rezuca** (Rishad Alam)
