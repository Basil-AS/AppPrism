# QEMU ARM64 no-NIC isolation spike

**Date:** 2026-12-01

**Host:** Apple Silicon macOS 27

**QEMU:** 11.1.4, TCG, `thread=single`

**Guest:** Alpine Linux 3.24.4 netboot, ARM64, kernel `6.18.60-0-virt`

## Observed result

A direct `qemu-system-aarch64` guest booted with one emulated Cortex-A57 CPU, 768 MiB RAM, and `-nic none`. Inside the guest, `/sys/class/net` contained only `lo`; IPv4 and IPv6 route tables were empty. Host network interfaces and default routes were unchanged across the run. A read-only virtio input disk and separate writable virtio output disk worked. The guest listed and hashed a benign generated ZIP/APK-shaped fixture with BusyBox. It did not execute the fixture.

The first shell prompt appeared within 1.2 seconds wall time; the guest log recorded shell startup at 0.744 seconds guest time. `/usr/bin/time -l` reported peak RSS 281,608,192 bytes (~268.5 MiB) and peak footprint 266,306,352 bytes. The guest exited and temporary images and mounts were removed.

This verifies a no-NIC guest and basic file handoff on this host. It does **not** validate AppPrism worker integration, containment of a QEMU escape, or the trustworthiness of a guest image. The kernel and initramfs were fetched over HTTPS from Alpine's official CDN; their SHA-256 values were recorded for repeatability, but the spike did not verify an Alpine signing key or package signature. QEMU ran with the user's macOS privileges and had no additional host sandbox in this initial experiment. The strict-host-sandbox parser follow-up below adds parser evidence and separate host-access probes, but still does not establish a production boundary.

## Guest boot command

With `vmlinuz-virt`, `initramfs-virt`, `input.raw`, and `output.raw` prepared in a disposable directory:

```sh
qemu-system-aarch64 \
  -machine virt,gic-version=3 \
  -accel tcg,thread=single \
  -cpu cortex-a57 -smp 1 -m 768M \
  -kernel vmlinuz-virt -initrd initramfs-virt \
  -append 'console=ttyAMA0 rdinit=/bin/sh' \
  -nographic -monitor none -nic none \
  -drive if=none,id=fixture,file=input.raw,format=raw,readonly=on \
  -device virtio-blk-device,drive=fixture \
  -drive if=none,id=result,file=output.raw,format=raw \
  -device virtio-blk-device,drive=result
```

The guest loaded `virtio_mmio`, `virtio_blk`, and `vfat`, mounted the input read-only and the output read-write, and used BusyBox `unzip -l` and `sha256sum`.

## Image digests observed

```text
vmlinuz-virt     cd05fed9e617b5df93dc62ece9b78c422fd94e9b432a2f7c092714b139d5eef4
initramfs-virt   189402937646965374ef2df5d37f76467135179ae168c88175df2fe3e264a0b0
```

Source: `https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/aarch64/netboot/`. Digests are identifiers for the downloaded bytes, not a signature verification claim.

## Strict host-sandbox parser follow-up

**Date:** 2026-12-01 · **Host:** Apple Silicon macOS 27 · **Guest:** Alpine ARM64 · **Parser:** Androguard 4.1.4 / Python 3.12.16.

A follow-up ran QEMU under a macOS Seatbelt profile with `(deny default)` and `(deny network*)` plus explicit runtime and job-path allowances. The profile was default-deny, not a default allow profile. It allowed read-only access to the staged input, read/write access to the separate output disk, and read/write to a dedicated temporary directory used for QEMU's TCG JIT. It also required read access to Homebrew runtime trees and selected certificate/config paths, plus process, syscall and Mach service permissions required by QEMU. The broad runtime-tree and Mach allowances limit the strength of the boundary.

The guest had one TCG vCPU, 1,536 MiB guest RAM, a read-only input disk, a separate writable output disk and `-nic none`. Inside the guest, only `lo` existed and IPv4/IPv6 route tables were empty. Androguard parsed an official F-Droid client APK without executing app code: package/version/target SDK, manifest, 30 permissions, 10 activities, one certificate, three DEX files and 11,168 classes from the first DEX were reported. The parser API reported 13.6 guest seconds. The actual APK and its analysis output were removed after the experiment and are not in the repository.

Positive and negative probes observed: reading the mounted input and writing the output succeeded; reading `$HOME/.zshrc` or unlisted `/etc/hosts` failed; a host network probe failed; `lsof -i` showed no QEMU sockets. Guest no-NIC behavior and host Seatbelt network denial are separate controls. QEMU exited cleanly and temporary disks, mounts and staged files were removed.

`/usr/bin/time -l` reported 553,058,304 bytes (~527 MiB) peak RSS and 876,954,872 bytes (~836 MiB) peak footprint. The 188.01-second wall time includes about three minutes of interactive idle and is not a throughput benchmark. A usable guest shell appeared after about 6.2 seconds wall time. Guest memory was capped at 1,536 MiB; host CPU, RSS and process count were not independently capped. The experiment did not test arbitrary symlink escapes, all unlisted host write paths, or QEMU/hypervisor escape resistance. The local macOS manual page marks `sandbox-exec(1)` deprecated. The profile and binaries were assembled for this spike; no reproducible worker installer, signed image chain, macOS 15 CI result or production cleanup supervisor was validated.

**Assessment:** QEMU plus a default-deny Seatbelt profile is a technically demonstrated parser-isolation candidate on the tested macOS 27 host. It is materially stronger than the prior unsandboxed QEMU smoke, but is not yet a production boundary and does not replace the required adversarial tests, resource supervisor, trusted reproducible guest image, and supported-host CI gate. Keep analysis disabled until those controls are automated and reviewed. Do not claim protection against a QEMU or hypervisor vulnerability.
