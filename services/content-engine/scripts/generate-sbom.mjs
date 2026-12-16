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

const ALLOWED_SPDX_LICENSES = new Set([
  'MIT',
  'Apache-2.0',
  'BSD-3-Clause',
  'BSD-2-Clause',
  'ISC',
  '0BSD',
  'Unlicense',
  'Zlib',
  'Unicode-3.0',
  'CC0-1.0',
  'BSL-1.0',
]);
const ALLOWED_SPDX_EXCEPTIONS = new Set(['LLVM-exception']);

function isAllowedSpdxExpression(rawExpression) {
  if (typeof rawExpression !== 'string' || !rawExpression.trim()) {
    return false;
  }
  const normalized = rawExpression.trim().replace(/\s*\/\s*/g, ' OR ');
  const tokens = normalized.match(/\(|\)|[A-Za-z0-9.\-+]+/g);
  if (!tokens || tokens.length === 0) {
    return false;
  }

  let pos = 0;
  function peek() {
    return tokens[pos] ?? null;
  }
  function consume() {
    const tok = tokens[pos] ?? null;
    pos += 1;
    return tok;
  }

  function parseOr() {
    let val = parseAnd();
    while (peek() === 'OR') {
      consume();
      const rhs = parseAnd();
      val = val || rhs;
    }
    return val;
  }

  function parseAnd() {
    let val = parsePrimary();
    while (peek() === 'AND') {
      consume();
      const rhs = parsePrimary();
      val = val && rhs;
    }
    return val;
  }

  function parsePrimary() {
    const tok = consume();
    if (!tok) {
      throw new Error('unexpected end of SPDX expression');
    }
    if (tok === '(') {
      const inner = parseOr();
      if (consume() !== ')') {
        throw new Error('unclosed parenthesis in SPDX expression');
      }
      return inner;
    }
    if (tok === ')' || tok === 'AND' || tok === 'OR' || tok === 'WITH') {
      throw new Error(`unexpected SPDX token: ${tok}`);
    }
    let allowed = ALLOWED_SPDX_LICENSES.has(tok);
    if (peek() === 'WITH') {
      consume();
      const exc = consume();
      if (!exc) {
        throw new Error('missing exception after WITH');
      }
      allowed = allowed && ALLOWED_SPDX_EXCEPTIONS.has(exc);
    }
    return allowed;
  }

  try {
    const result = parseOr();
    return pos === tokens.length && result;
  } catch {
    return false;
  }
}

function validateSbomLicenses(bom) {
  const violations = [];
  for (const comp of bom.components || []) {
    const expressions = (comp.licenses || []).map((l) => l?.expression).filter(Boolean);
    if (expressions.length === 0) {
      violations.push(`${comp.name}@${comp.version}: missing SPDX license expression`);
      continue;
    }
    const ok = expressions.some((expr) => isAllowedSpdxExpression(expr));
    if (!ok) {
      violations.push(`${comp.name}@${comp.version}: disallowed license (${expressions.join(', ')})`);
    }
  }
  return violations;
}

const mode = process.argv[2] ?? '--check';
const bomObj = buildCycloneDxSbom();
const licenseViolations = validateSbomLicenses(bomObj);
if (licenseViolations.length > 0) {
  console.error('SBOM license allowlist check FAILED:');
  for (const v of licenseViolations) {
    console.error(`  - ${v}`);
  }
  process.exit(1);
}
const generated = `${JSON.stringify(bomObj, null, 2)}\n`;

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
  console.log(`SBOM & license check passed (${parsed.components.length} components, CycloneDX ${parsed.specVersion})`);
} else {
  console.error(`Unknown mode: ${mode}. Use --write or --check.`);
  process.exit(2);
}
