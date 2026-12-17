# Vendored AccessKit Tarballs (`0.0.0`, MIT)

- **Source repository**: `https://github.com/TommyKammy/AccessKit` (`private: true`, not published to npm)
- **Packed from commit**: `e749425cc68547f274a61ce69198d56a9c804eaf`
- **Version / License**: `0.0.0` / `MIT`
- **Packages**:
  - `accesskit-core-0.0.0.tgz` (`@accesskit/core` — zero runtime dependencies, `strict/1` semantics)
  - `accesskit-provider-casl-0.0.0.tgz` (`@accesskit/provider-casl` — depends on `@casl/ability@7.1.3`, MIT)
  - `accesskit-protector-json-0.0.0.tgz` (`@accesskit/protector-json` — zero runtime dependencies)
  - `accesskit-dlp-0.0.0.tgz` (`@accesskit/dlp` — zero runtime dependencies)
  - `accesskit-enforcement-0.0.0.tgz` (`@accesskit/enforcement` — zero runtime dependencies)

## Checksum Verification

```sh
cd vendor/accesskit && shasum -a 256 -c SHA256SUMS
```

On Linux CI runners (`sha256sum`):

```sh
cd vendor/accesskit && sha256sum -c SHA256SUMS
```
