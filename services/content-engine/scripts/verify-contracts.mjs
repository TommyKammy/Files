#!/usr/bin/env node
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const schemaDir = path.resolve(__dirname, '../contracts/v1');

function jsonType(val) {
  if (val === null) return 'null';
  if (Array.isArray(val)) return 'array';
  return typeof val;
}

function matchesSchema(value, schema, label = '$') {
  const errors = [];

  if (schema.type !== undefined) {
    const allowed = Array.isArray(schema.type) ? schema.type : [schema.type];
    const actual = jsonType(value);
    const typeOk = allowed.some((t) =>
      t === 'integer' ? Number.isInteger(value) : actual === t
    );
    if (!typeOk) {
      errors.push(`${label}: expected type ${allowed.join('|')}, got ${actual}`);
      return errors;
    }
  }

  if (schema.const !== undefined && value !== schema.const) {
    errors.push(`${label}: expected const ${JSON.stringify(schema.const)}`);
  }
  if (schema.enum !== undefined && !schema.enum.includes(value)) {
    errors.push(`${label}: value not in enum`);
  }

  if (typeof value === 'string') {
    const charCount = [...value].length;
    if (schema.minLength !== undefined && charCount < schema.minLength) {
      errors.push(`${label}: shorter than minLength ${schema.minLength}`);
    }
    if (schema.maxLength !== undefined && charCount > schema.maxLength) {
      errors.push(`${label}: longer than maxLength ${schema.maxLength}`);
    }
    if (schema.pattern !== undefined && !new RegExp(schema.pattern).test(value)) {
      errors.push(`${label}: does not match pattern ${schema.pattern}`);
    }
  }

  if (typeof value === 'number') {
    if (schema.minimum !== undefined && value < schema.minimum) {
      errors.push(`${label}: below minimum ${schema.minimum}`);
    }
    if (schema.maximum !== undefined && value > schema.maximum) {
      errors.push(`${label}: above maximum ${schema.maximum}`);
    }
  }

  if (Array.isArray(value)) {
    if (schema.minItems !== undefined && value.length < schema.minItems) {
      errors.push(`${label}: fewer than minItems ${schema.minItems}`);
    }
    if (schema.maxItems !== undefined && value.length > schema.maxItems) {
      errors.push(`${label}: more than maxItems ${schema.maxItems}`);
    }
    if (schema.items) {
      value.forEach((item, idx) => {
        errors.push(...matchesSchema(item, schema.items, `${label}[${idx}]`));
      });
    }
  }

  if (value !== null && typeof value === 'object' && !Array.isArray(value)) {
    if (Array.isArray(schema.required)) {
      for (const reqKey of schema.required) {
        if (!(reqKey in value)) {
          errors.push(`${label}: missing required key ${reqKey}`);
        }
      }
    }
    const props = schema.properties ?? {};
    for (const [k, v] of Object.entries(value)) {
      if (k in props) {
        errors.push(...matchesSchema(v, props[k], `${label}.${k}`));
      } else if (schema.additionalProperties === false) {
        errors.push(`${label}: unexpected additional property ${k}`);
      }
    }
  }

  if (Array.isArray(schema.oneOf)) {
    const validBranches = schema.oneOf.filter(
      (branch) => matchesSchema(value, branch, label).length === 0
    ).length;
    if (validBranches !== 1) {
      errors.push(`${label}: expected exactly 1 oneOf branch match, got ${validBranches}`);
    }
  }

  return errors;
}

const files = fs.readdirSync(schemaDir).filter((f) => f.endsWith('.schema.json')).sort();
assert(files.length >= 7, 'Expected at least 7 schema files');

for (const f of files) {
  const schema = JSON.parse(fs.readFileSync(path.join(schemaDir, f), 'utf8'));
  assert.equal(
    schema.$schema,
    'https://json-schema.org/draft/2020-12/schema',
    `Unexpected $schema in ${f}`
  );
  if (f.includes('.request.')) {
    assert.equal(schema.additionalProperties, false, `${f} must set additionalProperties: false`);
  }
}

const extractSchema = JSON.parse(
  fs.readFileSync(path.join(schemaDir, 'extract.request.schema.json'), 'utf8')
);
const baseExtract = {
  schemaVersion: 1,
  tenantId: 'tenant-1',
  operationId: 'op-1',
  mimeType: 'text/plain',
  fileName: 'note.txt',
  maxOutputChars: 3000,
};

// Valid cases matching ExtractTextRequest::validate()
assert.deepEqual(
  matchesSchema({ ...baseExtract, payloadBase64: 'aGVsbG8=' }, extractSchema),
  []
);
assert.deepEqual(
  matchesSchema({ ...baseExtract, payloadBase64: 'aGVsbG8=', objectKey: null }, extractSchema),
  []
);
assert.deepEqual(
  matchesSchema({ ...baseExtract, objectKey: 'tenants/t1/files/f1' }, extractSchema),
  []
);
assert.deepEqual(
  matchesSchema(
    { ...baseExtract, objectKey: 'tenants/t1/files/f1', payloadBase64: null },
    extractSchema
  ),
  []
);

// Invalid cases matching ExtractTextRequest::validate()
assert(
  matchesSchema({ ...baseExtract }, extractSchema).length > 0,
  'neither source must fail schema validation'
);
assert(
  matchesSchema({ ...baseExtract, payloadBase64: null, objectKey: null }, extractSchema).length > 0,
  'both null must fail schema validation'
);
assert(
  matchesSchema(
    { ...baseExtract, payloadBase64: 'aGVsbG8=', objectKey: 'tenants/t1/files/f1' },
    extractSchema
  ).length > 0,
  'both sources must fail schema validation'
);
assert(
  matchesSchema({ ...baseExtract, payloadBase64: '   ' }, extractSchema).length > 0,
  'whitespace payloadBase64 must fail schema validation'
);
assert(
  matchesSchema({ ...baseExtract, objectKey: '   ' }, extractSchema).length > 0,
  'whitespace objectKey must fail schema validation'
);
assert(
  matchesSchema({ ...baseExtract, payloadBase64: 'aGVsbG8=', extra: true }, extractSchema).length >
    0,
  'unknown property must fail schema validation'
);

// Non-ASCII character boundary matching Rust chars().count()
assert.deepEqual(
  matchesSchema({ ...baseExtract, fileName: '書'.repeat(512), payloadBase64: 'aGVsbG8=' }, extractSchema),
  []
);
assert(
  matchesSchema({ ...baseExtract, fileName: '書'.repeat(513), payloadBase64: 'aGVsbG8=' }, extractSchema)
    .length > 0,
  '513-char fileName must fail schema validation'
);

// DLP request schema customPattern conditional constraints
const dlpSchema = JSON.parse(
  fs.readFileSync(path.join(schemaDir, 'dlp-scan.request.schema.json'), 'utf8')
);
const baseDlp = {
  schemaVersion: 1,
  tenantId: 'tenant-1',
  operationId: 'op-dlp-1',
  classification: 'confidential',
  profile: 'required',
  text: 'sample text',
};

assert.deepEqual(
  matchesSchema(
    {
      ...baseDlp,
      rules: [
        {
          ruleId: 'r1',
          ruleName: 'Custom Secret',
          patternType: 'custom_regex',
          customPattern: 'TOK-[0-9]{6}',
          action: 'alert',
        },
      ],
    },
    dlpSchema
  ),
  []
);
assert.deepEqual(
  matchesSchema(
    {
      ...baseDlp,
      rules: [
        {
          ruleId: 'r2',
          ruleName: '機密検知ルール'.repeat(8),
          patternType: 'builtin_credit_card',
          action: 'escalate_confidential',
        },
      ],
    },
    dlpSchema
  ),
  []
);
assert.deepEqual(
  matchesSchema(
    {
      ...baseDlp,
      rules: [
        {
          ruleId: 'r3',
          ruleName: 'MyNumber',
          patternType: 'builtin_mynumber',
          customPattern: null,
          action: 'alert',
        },
      ],
    },
    dlpSchema
  ),
  []
);

for (const badCustom of [undefined, null, '']) {
  const rule = {
    ruleId: 'r-bad',
    ruleName: 'Broken Custom',
    patternType: 'custom_regex',
    action: 'alert',
  };
  if (badCustom !== undefined) {
    rule.customPattern = badCustom;
  }
  assert(
    matchesSchema({ ...baseDlp, rules: [rule] }, dlpSchema).length > 0,
    `custom_regex with customPattern=${JSON.stringify(badCustom)} must fail schema validation`
  );
}

assert(
  matchesSchema(
    {
      ...baseDlp,
      rules: [
        {
          ruleId: 'r-bad-builtin',
          ruleName: 'Invalid Builtin',
          patternType: 'builtin_email_bulk',
          customPattern: 'unexpected',
          action: 'alert',
        },
      ],
    },
    dlpSchema
  ).length > 0,
  'builtin rule with non-null customPattern must fail schema validation'
);

// ZIP request schema entry source exclusivity and bounds
const zipSchema = JSON.parse(
  fs.readFileSync(path.join(schemaDir, 'zip.request.schema.json'), 'utf8')
);
const baseZip = {
  schemaVersion: 1,
  tenantId: 'tenant-1',
  operationId: 'op-zip-1',
  compression: 'deflate',
  maxTotalBytes: 4096,
};

assert.deepEqual(
  matchesSchema(
    {
      ...baseZip,
      entries: [
        {
          archivePath: '設計書/仕様.txt',
          sizeBytes: 5,
          payloadBase64: 'aGVsbG8=',
        },
      ],
    },
    zipSchema
  ),
  []
);
assert.deepEqual(
  matchesSchema(
    {
      ...baseZip,
      entries: [
        {
          archivePath: 'docs/readme.txt',
          sizeBytes: 128,
          objectKey: 'tenants/t1/files/f1',
          payloadBase64: null,
        },
      ],
    },
    zipSchema
  ),
  []
);
assert(
  matchesSchema(
    {
      ...baseZip,
      entries: [{ archivePath: 'docs/a.txt', sizeBytes: 5 }],
    },
    zipSchema
  ).length > 0,
  'zip entry with neither source must fail'
);
assert(
  matchesSchema(
    {
      ...baseZip,
      entries: [
        {
          archivePath: 'docs/a.txt',
          sizeBytes: 5,
          payloadBase64: 'aGVsbG8=',
          objectKey: 'tenants/t1/files/f1',
        },
      ],
    },
    zipSchema
  ).length > 0,
  'zip entry with both sources must fail'
);
assert.deepEqual(
  matchesSchema(
    {
      ...baseZip,
      entries: [
        {
          archivePath: '設計書/empty.txt',
          sizeBytes: 0,
          payloadBase64: '',
        },
      ],
    },
    zipSchema
  ),
  []
);
assert(
  matchesSchema(
    {
      ...baseZip,
      entries: [{ archivePath: 'docs/a.txt', sizeBytes: 5, payloadBase64: '' }],
    },
    zipSchema
  ).length > 0,
  'non-zero sizeBytes with empty payloadBase64 must fail'
);
assert(
  matchesSchema(
    {
      ...baseZip,
      entries: [{ archivePath: 'docs/a.txt', sizeBytes: 0, payloadBase64: '   ' }],
    },
    zipSchema
  ).length > 0,
  'zero-byte entry with whitespace payloadBase64 must fail'
);
assert(
  matchesSchema(
    {
      ...baseZip,
      entries: [{ archivePath: 'docs/a.txt', sizeBytes: 5, payloadBase64: '   ' }],
    },
    zipSchema
  ).length > 0,
  'zip entry with whitespace payloadBase64 must fail'
);
assert(
  matchesSchema({ ...baseZip, maxTotalBytes: 0, entries: [{ archivePath: 'a.txt', sizeBytes: 1, payloadBase64: 'YQ==' }] }, zipSchema).length > 0,
  'maxTotalBytes=0 must fail'
);
assert(
  matchesSchema({ ...baseZip, entries: [] }, zipSchema).length > 0,
  'empty entries must fail'
);
assert.deepEqual(
  matchesSchema(
    {
      ...baseZip,
      entries: [{ archivePath: '書'.repeat(8192), sizeBytes: 5, payloadBase64: 'aGVsbG8=' }],
    },
    zipSchema
  ),
  []
);
assert(
  matchesSchema(
    {
      ...baseZip,
      entries: [{ archivePath: '書'.repeat(8193), sizeBytes: 5, payloadBase64: 'aGVsbG8=' }],
    },
    zipSchema
  ).length > 0,
  '8193-char archivePath must fail'
);

console.log(
  `Verified ${files.length} JSON schemas, extract.request, dlp-scan.request, and zip.request constraints.`
);

// Response schemas (extract.response & dlp-scan.response)
const extractRespSchema = JSON.parse(
  fs.readFileSync(path.join(schemaDir, 'extract.response.schema.json'), 'utf8')
);
assert.deepEqual(
  matchesSchema(
    {
      schemaVersion: 1,
      operationId: 'op-ext-1',
      extractor: 'ooxml_docx',
      charCount: 5,
      truncated: false,
      inputSha256: 'a'.repeat(64),
      excerpt: 'hello',
    },
    extractRespSchema
  ),
  []
);
assert(
  matchesSchema(
    {
      schemaVersion: 1,
      operationId: 'op-ext-1',
      extractor: 'unknown',
      charCount: 5,
      truncated: false,
      inputSha256: 'a'.repeat(64),
      excerpt: 'hello',
    },
    extractRespSchema
  ).length > 0,
  'unknown extractor enum must fail'
);

const dlpRespSchema = JSON.parse(
  fs.readFileSync(path.join(schemaDir, 'dlp-scan.response.schema.json'), 'utf8')
);
assert(
  matchesSchema(
    {
      schemaVersion: 1,
      operationId: 'op-dlp-1',
      profile: 'required',
      outcome: 'alert',
      inputSha256: 'b'.repeat(64),
      matched: true,
      findings: [
        {
          ruleId: 'r1',
          ruleName: 'CC',
          patternType: 'builtin_credit_card',
          action: 'alert',
          matchCount: 1,
          rawValue: '4111-1111-1111-1111',
        },
      ],
    },
    dlpRespSchema
  ).length > 0,
  'dlp-scan.response must reject rawValue field in findings'
);
