# Vendored AccessKit Tarballs (`0.1.0`, MIT)

- **Source repository**: `https://github.com/TommyKammy/AccessKit` (`private: true`, not published to npm)
- **Packed from commit**: `e323125ea96ce5357bcfbe2495f12d63d663023a` (tag `v0.1.0`, Developer Preview)
- **Version / License**: `0.1.0` / `MIT`
- **Packages**:
  - `accesskit-core-0.1.0.tgz` (`@accesskit/core` — zero runtime dependencies, `strict/1` semantics)
  - `accesskit-provider-casl-0.1.0.tgz` (`@accesskit/provider-casl` — depends on `@casl/ability@7.1.3`, MIT)
  - `accesskit-protector-json-0.1.0.tgz` (`@accesskit/protector-json` — zero runtime dependencies; adds ADR-069 opt-in structured read protection & `SealedJsonBytes` brand)
  - `accesskit-dlp-0.1.0.tgz` (`@accesskit/dlp` — zero runtime dependencies)
  - `accesskit-enforcement-0.1.0.tgz` (`@accesskit/enforcement` — zero runtime dependencies; adds `listPresenterOf`, transactional `prepareResponse`, & pre-scan missing-mandatory-detector rejection)

## Checksum Verification

```sh
cd vendor/accesskit && shasum -a 256 -c SHA256SUMS
```

On Linux CI runners (`sha256sum`):

```sh
cd vendor/accesskit && sha256sum -c SHA256SUMS
```
