# Parser isolation feasibility spike

**Host tested:** macOS 27.2.1, arm64, 10 logical CPUs. **Date:** 2026-12-01.  
**Status:** owned capability probes only. No APK-aware tools or APK files were opened during this isolation spike. This is not a macOS 15 validation or a security certification.

## Decision

Use Colima + Lima with the Apple Virtualization.framework (`vz`) backend as the macOS 15+ worker candidate. Configure the VM to mount one dedicated job/cache root only; never use Colima's default whole-home mount. Each job receives a read-only input bind and a separate writable output bind. The worker runs with `--network none`, read-only root filesystem, dropped capabilities, non-root UID/GID, and explicit memory, CPU, PID, file-size, and open-file limits. A host supervisor owns timeout, cancellation, output caps, and forced guest cleanup.

Colima/VZ passed these probes on the tested macOS 27 host, and its documented VZ/virtiofs floor is macOS 13. macOS 15 remains unverified: the exact smoke workflow must pass on a hosted `macos-15` arm64 runner before AppPrism enables APK parsing. If that gate fails, import and catalog remain usable while analysis stays disabled.

## Measured local results

The probe used owned C/Python helpers to attempt fixture reads/writes, writes outside the job root, reads of a mode-0600 host-home sentinel, DNS/direct TCP, symlink escapes, excess child processes, and resource-limit inspection. A permissive control confirmed the probe could observe access when allowed.

| Candidate | Observations on this host | Decision |
|---|---|---|
| Seatbelt (`sandbox-exec`) | Deny-default profiles exited 134 before producing probe results. A broader profile denied the sentinel/network but allowed writes outside the job directory. The command is deprecated. | Rejected as the worker boundary. |
| Basic signed App Sandbox helper | Denied access to the fixture and job output as well as home/network. It needs a reviewed file-broker/security-scoped access design to consume uploaded input and produce job output. | Not a demonstrated parser worker. |
| Apple `container` 1.7.1 | Read-only input, writable job output, read-only rootfs, home-sentinel denial, network/DNS denial and cgroup limits passed. Warm no-op median was 0.560 s. Killing `container run` on timeout left the guest alive until explicit stop/delete. The project targets macOS 26+; its networking option is unavailable on macOS 15. | Useful local comparison, not the macOS 15 backend. Requires external cleanup supervision. |
| Colima 0.10.3 + Lima 2.3.0 + Docker CLI 29.10.1 | With a single dedicated writable host mount, the same access/network/resource probes passed; 63 child forks succeeded and the next was denied at `--pids-limit=64`; symlink escape was denied. Five warm no-op jobs took 0.068–0.071 s. A one-second outer timeout plus `docker rm -f` left no container. VM first start took about 30 s. | Preferred macOS 15 candidate, pending macOS 15 CI validation and analyzer-descendant cleanup tests. |

The successful Colima VM used 2 vCPU, 4 GiB guest RAM, a 20 GiB disk, VZ and virtiofs. Its job had a 512 MiB memory limit, one CPU, PID limit 64, one MiB file-size limit, 64 open files, no capabilities, and UID/GID 1000. The Docker image was `python:3.13-alpine`, pinned in the experiment by OCI digest `sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e` (arm64); no analyzer was executed in this spike.

## Required CI and runtime gate

The macOS 15 arm64 workflow must install pinned runtime versions, configure only a temporary isolated mount, and run owned fixtures. It must prove input read/input write denial, output write/outside write denial, host sentinel denial, DNS and direct network denial, symlink escape denial, all configured resource limits, timeout/cancellation cleanup, capped output, and a postcondition that no guest/container or child process remains. Runtime/image setup may use the network before analysis; the analyzer job itself must have no network. Pin images by digest and mount no home, SSH, Git credentials, browser profile, Docker socket, or agent socket.

Do not treat this boundary as protection against a VM/hypervisor escape or kernel exploit. Container image acquisition and runtime updates need their own signed/pinned supply-chain policy. Tooling must receive exact input hashes and immutable configs, and reports must preserve timeout/resource-limit failures as partial analyses.

## References

- [Colima configuration](https://www.colima.run/docs/configuration/) and [installation requirements](https://github.com/abiosoft/colima/blob/main/docs/INSTALL.md)
- [Apple container requirements](https://github.com/apple/container/blob/main/README.md) and [technical overview](https://github.com/apple/container/blob/main/docs/technical-overview.md)
- [Apple App Sandbox overview](https://developer.apple.com/documentation/security/app-sandbox?language=objc)
- [GitHub-hosted runner images](https://github.com/actions/runner-images/blob/main/README.md)
