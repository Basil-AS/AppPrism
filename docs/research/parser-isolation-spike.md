# Parser isolation feasibility spike

> Historical experiment. Statements about disabled analysis describe the state
> at the time of this spike. The later alpha ships a pinned Colima/VZ supervisor;
> use the [current roadmap](../roadmap.md) for implementation status and next work.

**Host tested:** macOS 27.2.1, arm64, 10 logical CPUs. **Date:** 2026-12-01.
**Status:** the original Colima/container comparison used only owned helper fixtures. A later QEMU follow-up parsed a real APK under a deny-default profile; neither experiment is a macOS 15 validation or a security certification.

## Decision

Colima + Lima with the Apple Virtualization.framework (`vz`) remains the first candidate where the host actually supports VZ. Configure the VM to mount one dedicated job/cache root only; never use Colima's default whole-home mount. Each job receives a read-only input bind and a separate writable output bind. The worker runs with `--network none`, read-only root filesystem, dropped capabilities, non-root UID/GID, and explicit memory, CPU, PID, file-size, and open-file limits. A host supervisor owns timeout, cancellation, output caps, and forced guest cleanup.

Colima/VZ passed the local capability probes on macOS 27, but the project's hosted macOS 15 PR check failed because VZ was unavailable on that runner. A QEMU ARM64 TCG guest under a default-deny Seatbelt profile also booted and parsed a real F-Droid APK on macOS 27; see the [QEMU follow-up](qemu-no-nic-arm64-spike.md#strict-host-sandbox-parser-follow-up). That follow-up is a promising alternative, but its broad runtime/Mach allowances, missing host resource quotas, deprecated `sandbox-exec` API, unverified image-signing chain, and missing macOS 15 CI/adversarial results prevent enabling analysis. The next gate is a production supervisor plus the owned-fixture test suite on a verified virtualization-capable supported macOS host. Treat missing VZ on hosted CI as a runner capability failure, not a successful or failed containment test. Normal CI must remain independent of VZ. QEMU/Seatbelt is a fallback candidate only, not a required parallel implementation. See the [active pipeline](../architecture/analysis-pipeline.md). Analysis remains disabled until one backend has repeatable integration and adversarial cleanup/resource tests.

## Measured local results

The probe used owned C/Python helpers to attempt fixture reads/writes, writes outside the job root, reads of a mode-0600 host-home sentinel, DNS/direct TCP, symlink escapes, excess child processes, and resource-limit inspection. A permissive control confirmed the probe could observe access when allowed.

| Candidate | Observations on this host | Decision |
|---|---|---|
| Seatbelt (`sandbox-exec`) | Deny-default profiles exited 134 before producing probe results. A broader profile denied the sentinel/network but allowed writes outside the job directory. The command is deprecated. | Rejected as the worker boundary. |
| QEMU ARM64 TCG + deny-default Seatbelt | On macOS 27 a QEMU-specific default-deny profile booted a Linux ARM64 guest and parsed a real APK. Input/output allowlists and selected home/unlisted-path/network denials passed. Broad Homebrew/Mach allowances were needed; no host CPU/RSS/PID quota or adversarial symlink/write matrix was tested. | Candidate for macOS 15 CI follow-up, not a production boundary. See [detailed results](qemu-no-nic-arm64-spike.md#strict-host-sandbox-parser-follow-up). |
| Basic signed App Sandbox helper | Denied access to the fixture and job output as well as home/network. It needs a reviewed file-broker/security-scoped access design to consume uploaded input and produce job output. | Not a demonstrated parser worker. |
| Apple `container` 1.7.1 | Read-only input, writable job output, read-only rootfs, home-sentinel denial, network/DNS denial and cgroup limits passed. Warm no-op median was 0.560 s. Killing `container run` on timeout left the guest alive until explicit stop/delete. The project targets macOS 26+; its networking option is unavailable on macOS 15. | Useful local comparison, not the macOS 15 backend. Requires external cleanup supervision. |
| Colima 0.10.3 + Lima 2.3.0 + Docker CLI 29.10.1 | With a single dedicated writable host mount, the same access/network/resource probes passed; 63 child forks succeeded and the next was denied at `--pids-limit=64`; symlink escape was denied. Five warm no-op jobs took 0.068–0.071 s. A one-second outer timeout plus `docker rm -f` left no container. VM first start took about 30 s. | Locally viable where VZ is available. The hosted macOS 15 check could not access VZ; no macOS 15 CI validation. |

The successful Colima VM used 2 vCPU, 4 GiB guest RAM, a 20 GiB disk, VZ and virtiofs. Its job had a 512 MiB memory limit, one CPU, PID limit 64, one MiB file-size limit, 64 open files, no capabilities, and UID/GID 1000. The Docker image was `python:3.13-alpine`, pinned in the experiment by OCI digest `sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e` (arm64); no analyzer was executed in this spike.

## Required CI and runtime gate

A separate isolation test on an actually supported, virtualization-capable macOS arm64 host must install pinned runtime versions, configure only a temporary isolated mount, and run owned fixtures. It must prove input reads and job-output writes are allowed, while input writes and writes outside the job output are denied. It must also prove host sentinel denial, DNS and direct network denial, symlink escape denial, all configured resource limits, timeout/cancellation cleanup, capped output, and a postcondition that no guest/container or child process remains. Runtime/image setup may use the network before analysis; the analyzer job itself must have no network. Pin images by digest and mount no home, SSH, Git credentials, browser profile, Docker socket, or agent socket.

Do not treat this boundary as protection against a VM/hypervisor escape or kernel exploit. Container image acquisition and runtime updates need their own signed/pinned supply-chain policy. Tooling must receive exact input hashes and immutable configs, and reports must preserve timeout/resource-limit failures as partial analyses.

## References

- [Colima configuration](https://www.colima.run/docs/configuration/) and [installation requirements](https://github.com/abiosoft/colima/blob/main/docs/INSTALL.md)
- [Apple container requirements](https://github.com/apple/container/blob/main/README.md) and [technical overview](https://github.com/apple/container/blob/main/docs/technical-overview.md)
- [Apple App Sandbox overview](https://developer.apple.com/documentation/security/app-sandbox?language=objc)
- [GitHub-hosted runner images](https://github.com/actions/runner-images/blob/main/README.md)
