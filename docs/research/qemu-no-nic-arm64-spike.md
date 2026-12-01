# QEMU ARM64 no-NIC isolation spike

**Date:** 2026-12-01  
**Host:** Apple Silicon macOS 27  
**QEMU:** 11.1.4, TCG, `thread=single`  
**Guest:** Alpine Linux 3.24.4 netboot, ARM64, kernel `6.18.60-0-virt`

## Observed result

A direct `qemu-system-aarch64` guest booted with one emulated Cortex-A57 CPU, 768 MiB RAM, and `-nic none`. Inside the guest, `/sys/class/net` contained only `lo`; IPv4 and IPv6 route tables were empty. Host network interfaces and default routes were unchanged across the run. A read-only virtio input disk and separate writable virtio output disk worked. The guest listed and hashed a benign generated ZIP/APK-shaped fixture with BusyBox. It did not execute the fixture.

The first shell prompt appeared within 1.2 seconds wall time; the guest log recorded shell startup at 0.744 seconds guest time. `/usr/bin/time -l` reported peak RSS 281,608,192 bytes (~268.5 MiB) and peak footprint 266,306,352 bytes. The guest exited and temporary images and mounts were removed.

This verifies a no-NIC guest and basic file handoff on this host. It does **not** validate Android parsing, AppPrism worker integration, containment of a QEMU escape, or the trustworthiness of a guest image. The kernel and initramfs were fetched over HTTPS from Alpine's official CDN; their SHA-256 values were recorded for repeatability, but the spike did not verify an Alpine signing key or package signature. QEMU ran with the user's macOS privileges and had no additional host sandbox in this experiment. Analysis remains disabled until those gaps are addressed and a real Android parser is exercised in the boundary.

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
