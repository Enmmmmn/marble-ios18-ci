# marble-ios18-ci

Cloud build orchestration for running iOS 18.7.11 (`22H384`) with Adreno 725 NativeMetal GPU acceleration on `marble` (Redmi Note 12 Turbo / POCO F5), based on [`FoXLinne/UniXNU_marble`](https://github.com/FoXLinne/UniXNU_marble) and [`FoXLinne/NativeMetal`](https://github.com/FoXLinne/NativeMetal).

## Security & Copyright Policy

- This repository contains **only** workflow definitions and build orchestration scripts.
- No Apple IPSW binaries, decrypted disk images, trust caches, or device proprietary firmware are committed to Git.
- Every artifact derived from Apple IPSWs or device firmware is encrypted with AES-256-CBC (PBKDF2-SHA256, 200,000 iterations) + Encrypt-then-MAC (`HMAC-SHA256`) using `secrets.ARTIFACT_PASSPHRASE` before upload, and retained for at most 3 days.

## Pipeline Stages

1. **01 — Mesa (`macos-15-intel`)**: Cross-compiles the 11 pinned `arm64e` Mesa static libraries and generated IR3 headers.
2. **02 — UEFI (`ubuntu-24.04`)**: Compiles `SILICIUM_UEFI.fd` for `marble` from vendored `Mu-Silicium`.
3. **03 — Assets & APFS Data Seed (`macos-15-intel`)**: Extracts `22H384` IPSW components, `22G100` USB reference kernelcache, minimal `N841OS` system files, raw UFS volume metadata, and builds a fresh `DBRDISK1` APFS Data seed (encrypted artifact).
4. **04 — XNU Kernel (`macos-15-intel`)**: Applies the 22 XNU patches, performs cold-start `kernel.fileset.map.json` bootstrap + 8-core Apple USB prelink (encrypted artifact).
5. **05 — NativeMetal & Boot Image (`macos-15-intel`)**: Builds NativeMetal (`NativeAdrenoMetal` + `MarblePhoneUI.dylib`), Haptics/BT/Wi-Fi userspace, `MarbleBoot` EFI apps, and packs `marble_temporary_boot.img` (encrypted artifact).
