# Agent binaries (rtty-go 1.2.2)

These are the **official, unmodified** `rtty` binaries from the rtty-go v1.2.2 release by Jianhui Zhao. They're redistributed under the MIT license; its text is in [LICENSE-rtty-go](LICENSE-rtty-go):

| File | Source tarball | SHA-256 of the binary |
|---|---|---|
| `rtty-go-1.2.2-arm64` | `rtty-1.2.2-linux-arm64.tar.bz2` | `caffdba911f7e43e6075532893d8f439e04ad895ab45e320ce4c31670829b766` |
| `rtty-go-1.2.2-arm`   | `rtty-1.2.2-linux-arm.tar.bz2`   | `d70c7d0627d73f84deaa1cc9839bfde101ff4c18e2db13624d1ef24001f9e573` |

They ship already decompressed, because GL.iNet's busybox can't extract `.tar.bz2`. The hashes are checked at three points:

1. When the portal image is built (`portal/Dockerfile` runs `sha256sum -c SHA256SUMS`).
2. On every router, by the installer (`portal/app/install.sh` pins the same hashes).
3. By you: run `sha256sum -c SHA256SUMS` in this folder.

## Why are they bundled?

The upstream GitHub repositories (`zhaojh329/rtty-go`, `zhaojh329/rttys`) were no longer available when this project was published (2026-11). The `zhaojh329/rttys` Docker image is still on Docker Hub, and `docker-compose*.yml` pins it by digest.

If upstream comes back, or you build rtty-go yourself, you can update the agent in four steps:

1. Replace the binaries in this folder.
2. Update `SHA256SUMS`.
3. Update the `SHA_arm64` / `SHA_arm` hashes and `RTTY_VER` in `portal/app/install.sh`.
4. Rebuild the portal image.
