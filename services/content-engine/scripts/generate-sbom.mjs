#!/usr/bin/env node
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const serviceDir = path.resolve(__dirname, '..');
const manifestPath = path.join(serviceDir, 'Cargo.toml');
const lockPath = path.join(serviceDir, 'Cargo.lock');
const sbomPath = path.join(serviceDir, 'sbom.cdx.json');

function parseCargoLockChecksums(lockText) {
  const map = new Map();
  const blocks = lockText.split(/\n\[\[package\]\]\n/);
  for (const block of blocks) {
    const nameMatch = block.match(/^name\s*=\s*"([^"]+)"/m);
    const verMatch = block.match(/^version\s*=\s*"([^"]+)"/m);
    const sumMatch = block.match(/^checksum\s*=\s*"([a-f0-9]{64})"/m);
    if (nameMatch && verMatch && sumMatch) {
      map.set(`${nameMatch[1]}@${verMatch[1]}`, sumMatch[1]);
    }
  }
  return map;
}

function buildCycloneDxSbom() {
  const raw = execFileSync(
    'cargo',
    ['metadata', '--manifest-path', manifestPath, '--locked', '--format-version', '1'],
    { encoding: 'utf8', maxBuffer: 20 * 1024 * 1024 }
  );
  const meta = JSON.parse(raw);
  const checksums = parseCargoLockChecksums(fs.readFileSync(lockPath, 'utf8'));

  const pkgById = new Map(meta.packages.map((p) => [p.id, p]));
  const workspaceIds = new Set(meta.workspace_members);

  const purlFor = (pkg) =>
    `pkg:cargo/${encodeURIComponent(pkg.name)}@${encodeURIComponent(pkg.version)}`;

  const components = [...meta.packages]
    .sort((a, b) => a.name.localeCompare(b.name) || a.version.localeCompare(b.version))
    .map((pkg) => {
      const bomRef = purlFor(pkg);
      const comp = {
        type: 'library',
        'bom-ref': bomRef,
        name: pkg.name,
        version: pkg.version,
        purl: bomRef,
        scope: workspaceIds.has(pkg.id) ? 'required' : 'required',
      };
      if (pkg.license) {
        comp.licenses = [{ expression: pkg.license }];
      }
      const sha256 = checksums.get(`${pkg.name}@${pkg.version}`);
      if (sha256) {
        comp.hashes = [{ alg: 'SHA-256', content: sha256 }];
      }
      if (pkg.repository) {
        comp.externalReferences = [{ type: 'vcs', url: pkg.repository }];
      }
      return comp;
    });

  const dependencies = [...meta.resolve.nodes]
    .map((node) => {
      const pkg = pkgById.get(node.id);
      if (!pkg) return null;
      const dependsOn = [...new Set((node.dependencies || []).map((depId) => {
        const depPkg = pkgById.get(depId);
        return depPkg ? purlFor(depPkg) : null;
      }).filter(Boolean))].sort();
      return {
        ref: purlFor(pkg),
        dependsOn,
      };
    })
    .filter(Boolean)
    .sort((a, b) => a.ref.localeCompare(b.ref));

  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    version: 1,
    metadata: {
      component: {
        type: 'application',
        'bom-ref': 'pkg:cargo/files-content-engine@0.1.0',
        name: 'files-content-engine',
        version: '0.1.0',
        licenses: [{ expression: 'Apache-2.0' }],
      },
    },
    components,
    dependencies,
  };
}

const mode = process.argv[2] ?? '--check';
const generated = `${JSON.stringify(buildCycloneDxSbom(), null, 2)}\n`;

if (mode === '--write') {
  fs.writeFileSync(sbomPath, generated, 'utf8');
  const parsed = JSON.parse(generated);
  console.log(`Wrote ${path.relative(process.cwd(), sbomPath)} (${parsed.components.length} components)`);
} else if (mode === '--check') {
  if (!fs.existsSync(sbomPath)) {
    console.error(`Missing SBOM file: ${sbomPath}. Run with --write to generate.`);
    process.exit(1);
  }
  const existing = fs.readFileSync(sbomPath, 'utf8');
  if (existing !== generated) {
    console.error(`SBOM mismatch in ${sbomPath}. Run with --write to update.`);
    process.exit(1);
  }
  const parsed = JSON.parse(existing);
  console.log(`SBOM check passed (${parsed.components.length} components, CycloneDX ${parsed.specVersion})`);
} else {
  console.error(`Unknown mode: ${mode}. Use --write or --check.`);
  process.exit(2);
}
