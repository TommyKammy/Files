# Vendored Draflow Tarballs (`0.1.0`, MIT)

- **Source repository**: `https://github.com/TommyKammy/Draflow`
- **Release tag / commit**: `v0.1.0` (`028e57c`)
- **Version / License**: `0.1.0` / `MIT` (zero external runtime dependencies; `@draflow/*` packages depend only on `@draflow/core` / `@draflow/rules`)
- **Packages**:
  - `draflow-core-0.1.0.tgz` (`@draflow/core`)
  - `draflow-rules-0.1.0.tgz` (`@draflow/rules`)
  - `draflow-rule-node-0.1.0.tgz` (`@draflow/rule-node`)
  - `draflow-human-task-0.1.0.tgz` (`@draflow/human-task`)
  - `draflow-host-command-0.1.0.tgz` (`@draflow/host-command`)
  - `draflow-nodes-0.1.0.tgz` (`@draflow/nodes`)

## Checksum Verification

```sh
cd vendor/draflow && shasum -a 256 -c SHA256SUMS
```

On Linux CI runners (`sha256sum`):

```sh
cd vendor/draflow && sha256sum -c SHA256SUMS
```
