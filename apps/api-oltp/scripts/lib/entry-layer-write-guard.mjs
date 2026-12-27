import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const ts = require('../../node_modules/typescript');

export const GUARD_MODULE_REPO_PATH = 'apps/api-oltp/scripts/lib/entry-layer-write-guard.mjs';

/**
 * Entry-layer file patterns for `apps/api-oltp/src/` (`C-02b` / Issue #69).
 * Covers HTTP/BFF/server/MCP entry points, future route modules, AND the four
 * `pg-boss` background worker entry modules. Content-based AST discovery
 * (`hasEntryLayerAstDeclarations`) supplements these patterns so renamed or
 * oddly placed entry modules are also scanned automatically.
 */
export const ENTRY_LAYER_FILE_PATTERNS = [
  /^app\.ts$/,
  /^web-bff-routes\.ts$/,
  /^server\.ts$/,
  /^mcp\/.*\.ts$/,
  /^outbox\/.*-worker\.ts$/,
  /^routes\/.*\.ts$/,
  /^http\/.*\.ts$/,
  /(?:^|\/)[^/]+-routes\.ts$/,
];

const DB_WRITE_METHODS = new Set([
  'insertInto',
  'updateTable',
  'deleteFrom',
  'mergeInto',
  'replaceInto',
]);

const KYSELY_EXECUTE_METHODS = new Set([
  'execute',
  'executeTakeFirst',
  'executeTakeFirstOrThrow',
  'stream',
]);

const PROMISE_CHAIN_METHODS = new Set(['then', 'catch', 'finally']);

const SCHEMA_DDL_METHODS = new Set([
  'createTable',
  'alterTable',
  'dropTable',
  'createIndex',
  'dropIndex',
  'createSchema',
  'dropSchema',
  'createView',
  'dropView',
  'createMaterializedView',
  'dropMaterializedView',
  'refreshMaterializedView',
  'createType',
  'dropType',
  'createDomain',
  'dropDomain',
  'createFunction',
  'dropFunction',
]);

const STORE_WRITE_METHODS = new Set([
  'putObject',
  'deleteObject',
  'deleteObjects',
  'putChunk',
  'deleteChunk',
  'deleteSessionChunks',
  'deleteUploadSession',
  'deleteUploadPrefix',
  'copyObject',
  'abortMultipartUpload',
  'completeMultipartUpload',
]);

const FS_MODULES = new Set(['fs', 'node:fs', 'fs/promises', 'node:fs/promises']);
const FS_PROMISE_MODULES = new Set(['fs/promises', 'node:fs/promises']);

const FS_WRITE_METHODS = new Set([
  'writeFile',
  'writeFileSync',
  'appendFile',
  'appendFileSync',
  'write',
  'writeSync',
  'writev',
  'writevSync',
  'truncate',
  'truncateSync',
  'unlink',
  'unlinkSync',
  'rm',
  'rmSync',
  'rmdir',
  'rmdirSync',
  'mkdir',
  'mkdirSync',
  'mkdtemp',
  'mkdtempSync',
  'rename',
  'renameSync',
  'copyFile',
  'copyFileSync',
  'cp',
  'cpSync',
  'chmod',
  'chmodSync',
  'chown',
  'chownSync',
  'symlink',
  'symlinkSync',
  'link',
  'linkSync',
  'createWriteStream',
]);

const FS_OPEN_METHODS = new Set(['open', 'openSync']);
const READ_ONLY_OPEN_FLAGS = new Set(['r', 'rs', 'sr']);

const PG_CLIENT_CLASSES = new Set(['Pool', 'Client']);
const HTTP_ROUTE_METHODS = new Set(['get', 'post', 'put', 'patch', 'delete', 'options', 'head', 'all', 'use']);
const ARRAY_CALLBACK_METHODS = new Set(['map', 'forEach', 'flatMap', 'filter', 'some', 'every', 'find', 'findIndex']);
const ARRAY_MUTATE_METHODS = new Set(['push', 'unshift']);
const ENTRY_DISCOVERY_HTTP_METHODS = new Set(['get', 'post', 'put', 'patch', 'delete', 'options', 'head', 'all', 'use', 'route']);
const EXPLICIT_HONO_EXTRA_METHODS = new Set(['on', 'onerror', 'notfound', 'mount']);
const ENTRY_DISCOVERY_ON_HTTP_VERBS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'ALL', 'OPTIONS', 'HEAD']);
const ROUTER_RECEIVER_RE = /\b(?:app|router|routes|api|bff|hono)\b/i;

const FORBIDDEN_DESTRUCTURED_NAMES = new Set([
  ...DB_WRITE_METHODS,
  ...STORE_WRITE_METHODS,
]);

export const VALID_BASELINE_DOMAINS = new Set([
  'permissions',
  'folders',
  'files',
  'uploads',
  'note_attachments',
]);

const ISSUE_REF_RE = /^#\d+$/;
const SIGNATURE_HASH_RE = /^sha256:[0-9a-f]{64}$/;

/**
 * The 4 policy exemption categories permitted by Issue #69 (`C-02b`).
 * Kept separate from `VERIFIED_EXEMPTIONS` so policy intent is never conflated
 * with unverified concrete paths.
 */
export const PERMITTED_EXEMPTION_CATEGORIES = [
  {
    id: 'db_migrations',
    description: 'Git-managed database schema migrations',
  },
  {
    id: 'auth_users_sessions',
    description: 'Authentication component updating only users and sessions tables',
  },
  {
    id: 'operator_maintenance',
    description: 'Documented, audited operator maintenance commands',
  },
  {
    id: 'local_synthetic_seed',
    description: 'Local-only synthetic data seeding scripts',
  },
];

/**
 * Concrete exemptions verified against actual repository contents.
 * Note: ordinary business/repository modules (`src/repositories/*.ts`, including
 * `auth-session-repository.ts`, which also updates `tenants.authz_epoch`) live
 * outside entry-layer scope and are intentionally NOT claimed here.
 * `src/db/migrate.ts` is an operator script invoked outside HTTP/worker entries;
 * it is listed separately from `VERIFIED_EXEMPTIONS` until structured operator
 * audit logging is attached.
 */
export const VERIFIED_EXEMPTIONS = [
  {
    id: 'db_migrations',
    pathPattern: 'apps/api-oltp/src/db/migrations/*.ts',
    reason: 'Git-managed Kysely database schema migrations (excluded by isEntryLayerFile / isEntryLayerSource)',
  },
  {
    id: 'local_synthetic_seed',
    pathPattern: 'e2e/scripts/start-oltp-api.mjs (ephemeral Docker mode when OLTP_PG_ADMIN_URL is unset)',
    reason:
      'Local/CI isolated synthetic E2E database seeding harness using an ephemeral postgres:18-alpine container (outside src/); external OLTP_PG_ADMIN_URL mode is outside this exemption',
  },
];

/**
 * Monotonically shrinking ratchet baseline of existing legacy entry-layer
 * writes (`68 -> 0`, Part of Issue #69: 56 write sites + 4 tracked executions
 * + 8 tracked transforms of assigned write builders). Each entry pins exact
 * `(relPath, scope, kind, target, signature)` where `signature` is the full
 * SHA-256 digest of the parser-normalized AST tokens (preserving string,
 * template, and regex literals verbatim, and pinning enclosing assignment /
 * declaration targets on `db_builder_transform`).
 */
export const LEGACY_ENTRY_WRITE_BASELINE = [
  {"relPath":"app.ts","scope":"POST /v1/oltp/notes/:fileId/attachments","kind":"store_putObject","target":"noteAttachmentStore","signature":"sha256:09f0e954ea7ad6f43f0bb1ca839597c9987ce7e6a594591e68c0377f06de5ecc","expectedCount":1,"domain":"note_attachments","issue":"#69"},
  {"relPath":"app.ts","scope":"POST /v1/oltp/sync/uploads/init","kind":"store_deleteSessionChunks","target":"syncObjectStore","signature":"sha256:2251bf1823be613e10c2b0376b4d2fedcef094dc50d6e103bf8649eb113899b7","expectedCount":1,"domain":"uploads","issue":"#69"},
  {"relPath":"app.ts","scope":"PUT /v1/oltp/sync/uploads/:sessionId/chunks/:chunkIndex","kind":"store_deleteSessionChunks","target":"syncObjectStore","signature":"sha256:ed8309d7a7588101472f39a04157b0a2e42e2a4f07ec2dff6b2279baf278ca0c","expectedCount":1,"domain":"uploads","issue":"#69"},
  {"relPath":"app.ts","scope":"PUT /v1/oltp/sync/uploads/:sessionId/chunks/:chunkIndex","kind":"db_updateTable","target":"sync_upload_sessions","signature":"sha256:202e68a959a63f30b0bf94f0334550ea87e1771fbe45612c349206dde4f5ca78","expectedCount":1,"domain":"uploads","issue":"#69"},
  {"relPath":"app.ts","scope":"PUT /v1/oltp/sync/uploads/:sessionId/chunks/:chunkIndex","kind":"db_builder_transform","target":"abortQuery:sync_upload_sessions","signature":"sha256:d12407d42d81bedfe4a18c26044fce75010ecffcd0c387ecf4e33a2f0fc4ce9b","expectedCount":1,"domain":"uploads","issue":"#69"},
  {"relPath":"app.ts","scope":"PUT /v1/oltp/sync/uploads/:sessionId/chunks/:chunkIndex","kind":"db_builder_transform","target":"abortQuery:sync_upload_sessions","signature":"sha256:0c4602ce3dbcb38dd418698ce5d50796e73083e0d817ae4d2ddea56a453ec6f9","expectedCount":1,"domain":"uploads","issue":"#69"},
  {"relPath":"app.ts","scope":"PUT /v1/oltp/sync/uploads/:sessionId/chunks/:chunkIndex","kind":"db_builder_execute","target":"abortQuery:sync_upload_sessions","signature":"sha256:8fdecb83dc1fa7fdf4f75660c030df782cee03a7f1ec9f4f6fd8585904300836","expectedCount":1,"domain":"uploads","issue":"#69"},
  {"relPath":"app.ts","scope":"PUT /v1/oltp/sync/uploads/:sessionId/chunks/:chunkIndex","kind":"store_deleteSessionChunks","target":"syncObjectStore","signature":"sha256:b0cecd2ba559708df23f5d2d6aabab97bcf779e93e4bb4cea32f0b6ecd5e3551","expectedCount":1,"domain":"uploads","issue":"#69"},
  {"relPath":"app.ts","scope":"POST /v1/oltp/sync/uploads/:sessionId/commit","kind":"store_deleteSessionChunks","target":"syncObjectStore","signature":"sha256:319e8669d7515f11e43d335ab71593d2227d4955bc4fa70c41ba3b7a39af2b72","expectedCount":1,"domain":"uploads","issue":"#69"},
  {"relPath":"app.ts","scope":"POST /v1/oltp/sync/uploads/:sessionId/commit","kind":"store_deleteObject","target":"syncObjectStore","signature":"sha256:553f6dfed68c4e9f6cc6bb13a8cfede133f7cb6c137adebe1d38fad23136961c","expectedCount":2,"domain":"uploads","issue":"#69"},
  {"relPath":"app.ts","scope":"POST /v1/oltp/sync/uploads/:sessionId/commit","kind":"store_deleteObject","target":"syncObjectStore","signature":"sha256:7dc957f1809ec5e1a52313fbc705c925f908c0fd7a48837a87d24263f78d7807","expectedCount":1,"domain":"uploads","issue":"#69"},
  {"relPath":"app.ts","scope":"POST /v1/oltp/sync/uploads/:sessionId/commit","kind":"store_deleteSessionChunks","target":"syncObjectStore","signature":"sha256:ed8309d7a7588101472f39a04157b0a2e42e2a4f07ec2dff6b2279baf278ca0c","expectedCount":1,"domain":"uploads","issue":"#69"},
  {"relPath":"app.ts","scope":"POST /v1/oltp/sync/uploads/:sessionId/commit","kind":"db_updateTable","target":"sync_upload_sessions","signature":"sha256:202e68a959a63f30b0bf94f0334550ea87e1771fbe45612c349206dde4f5ca78","expectedCount":1,"domain":"uploads","issue":"#69"},
  {"relPath":"app.ts","scope":"POST /v1/oltp/sync/uploads/:sessionId/commit","kind":"db_builder_transform","target":"abortQuery:sync_upload_sessions","signature":"sha256:d12407d42d81bedfe4a18c26044fce75010ecffcd0c387ecf4e33a2f0fc4ce9b","expectedCount":1,"domain":"uploads","issue":"#69"},
  {"relPath":"app.ts","scope":"POST /v1/oltp/sync/uploads/:sessionId/commit","kind":"db_builder_transform","target":"abortQuery:sync_upload_sessions","signature":"sha256:0c4602ce3dbcb38dd418698ce5d50796e73083e0d817ae4d2ddea56a453ec6f9","expectedCount":1,"domain":"uploads","issue":"#69"},
  {"relPath":"app.ts","scope":"POST /v1/oltp/sync/uploads/:sessionId/commit","kind":"db_builder_execute","target":"abortQuery:sync_upload_sessions","signature":"sha256:8fdecb83dc1fa7fdf4f75660c030df782cee03a7f1ec9f4f6fd8585904300836","expectedCount":1,"domain":"uploads","issue":"#69"},
  {"relPath":"app.ts","scope":"POST /v1/oltp/sync/uploads/:sessionId/commit","kind":"store_deleteSessionChunks","target":"syncObjectStore","signature":"sha256:b0cecd2ba559708df23f5d2d6aabab97bcf779e93e4bb4cea32f0b6ecd5e3551","expectedCount":1,"domain":"uploads","issue":"#69"},
  {"relPath":"web-bff-routes.ts","scope":"PATCH /api/folders/:folderId","kind":"db_updateTable","target":"folders","signature":"sha256:1379392801d810881b62c254520279a7935cb56c981f4c0c79f8529bf1579dde","expectedCount":1,"domain":"folders","issue":"#69"},
  {"relPath":"web-bff-routes.ts","scope":"PATCH /api/folders/:folderId","kind":"db_raw_sql","target":"UPDATE folders f SET classification =","signature":"sha256:466dcf996f65a3efb2951683df10e75697d1e2deed901e89d6a6fd71ef70a299","expectedCount":1,"domain":"folders","issue":"#69"},
  {"relPath":"web-bff-routes.ts","scope":"PATCH /api/folders/:folderId","kind":"db_raw_sql","target":"UPDATE files fl SET classification =","signature":"sha256:0391cd1fa4fd706938bf2310150cdeafef51e901ec7cab76e95ee3cfb20d691d","expectedCount":1,"domain":"files","issue":"#69"},
  {"relPath":"web-bff-routes.ts","scope":"PATCH /api/folders/:folderId","kind":"db_updateTable","target":"tenants","signature":"sha256:18c05078f5ef94de533335ac057352912b9fce966b8e15c427c3b23024e9994d","expectedCount":1,"domain":"folders","issue":"#69"},
  {"relPath":"web-bff-routes.ts","scope":"PATCH /api/folders/:folderId","kind":"db_insertInto","target":"sync_changes","signature":"sha256:9f70828d762c148e4842abd2e62bb11ca7ebbb1ddc742777888bc507a4a47820","expectedCount":1,"domain":"folders","issue":"#69"},
  {"relPath":"web-bff-routes.ts","scope":"POST /api/folders/:folderId/move","kind":"db_insertInto","target":"sync_changes","signature":"sha256:653ccf46df01dcf136601a1ce77ca1cadc3521f3fa2e12547da60ae0598480d4","expectedCount":1,"domain":"folders","issue":"#69"},
  {"relPath":"web-bff-routes.ts","scope":"DELETE /api/folders/:folderId","kind":"db_updateTable","target":"folders","signature":"sha256:42766ea61ede9cb7c6d16b220423fdf8edb60ce3d51e0b28719fa7e2f63d61be","expectedCount":1,"domain":"folders","issue":"#69"},
  {"relPath":"web-bff-routes.ts","scope":"DELETE /api/folders/:folderId","kind":"db_updateTable","target":"tenants","signature":"sha256:afbf831c45571b5d04551ce7d3bb827de6392a407c47b0bb7011238ff7ca9ee0","expectedCount":1,"domain":"folders","issue":"#69"},
  {"relPath":"web-bff-routes.ts","scope":"DELETE /api/folders/:folderId","kind":"db_insertInto","target":"sync_changes","signature":"sha256:da9e4c219731e7aa92c1d5c88e8d8eb5d1a256884b481567af6e4f4788888a6a","expectedCount":1,"domain":"folders","issue":"#69"},
  {"relPath":"web-bff-routes.ts","scope":"POST /api/files/upload-init","kind":"db_deleteFrom","target":"upload_operations","signature":"sha256:3f2087d7d99c26585a96617bbf0173e22befb5344271fa2e9acfbec335806007","expectedCount":1,"domain":"uploads","issue":"#69"},
  {"relPath":"web-bff-routes.ts","scope":"POST /api/files/upload-init","kind":"db_updateTable","target":"sync_upload_sessions","signature":"sha256:bd8fa7e88e1690859314ccc3e617f9a742f9928ed689e3ee1d492142558c9ee3","expectedCount":1,"domain":"uploads","issue":"#69"},
  {"relPath":"web-bff-routes.ts","scope":"POST /api/files/upload-init","kind":"db_updateTable","target":"sync_upload_sessions","signature":"sha256:92fa626460636576b1eb15f8430328ba7f9abe590b73fb87e806737fde4e631f","expectedCount":1,"domain":"uploads","issue":"#69"},
  {"relPath":"web-bff-routes.ts","scope":"POST /api/files/upload-init","kind":"db_insertInto","target":"sync_upload_sessions","signature":"sha256:1cc28d6f26c6307bbc8f1e828a15b1a82d00576c5a5dfc1ac6af8403a86c247f","expectedCount":1,"domain":"uploads","issue":"#69"},
  {"relPath":"web-bff-routes.ts","scope":"POST /api/files/upload-init","kind":"db_updateTable","target":"upload_operations","signature":"sha256:a801f27ed83c8d613a0fb257d7a7fae96ba74f54062e7d8faf495133232a0a8e","expectedCount":1,"domain":"uploads","issue":"#69"},
  {"relPath":"web-bff-routes.ts","scope":"PUT /api/files/upload-put/:sessionId","kind":"db_updateTable","target":"sync_upload_sessions","signature":"sha256:88a868f8a99c172776343637b599eab24fdcc906b37b4c2e100c02ca36cb068e","expectedCount":1,"domain":"uploads","issue":"#69"},
  {"relPath":"web-bff-routes.ts","scope":"PUT /api/files/upload-put/:sessionId","kind":"store_deleteSessionChunks","target":"syncObjectStore","signature":"sha256:354d343c947e791af7e990369f52c74b67569728bc5e9b8f009dcd8c0d03441c","expectedCount":1,"domain":"uploads","issue":"#69"},
  {"relPath":"web-bff-routes.ts","scope":"PUT /api/files/upload-put/:sessionId","kind":"store_putChunk","target":"syncObjectStore","signature":"sha256:ddd736613eac80c459e6958b4d7bcb620b98c006dd1aeca3c4dcfb9524da76d9","expectedCount":1,"domain":"uploads","issue":"#69"},
  {"relPath":"web-bff-routes.ts","scope":"PUT /api/files/upload-put/:sessionId","kind":"db_updateTable","target":"sync_upload_sessions","signature":"sha256:fb81c84ea004c183eb44f3484146987ba14bda8b51a57c81eeb5e529ae04e590","expectedCount":1,"domain":"uploads","issue":"#69"},
  {"relPath":"web-bff-routes.ts","scope":"PUT /api/files/upload-put/:sessionId","kind":"store_deleteSessionChunks","target":"syncObjectStore","signature":"sha256:11ab1982ff2fad01b6a8939ebe229cc3c52b4c2aff1b6b57a1e7d388592c9eb9","expectedCount":1,"domain":"uploads","issue":"#69"},
  {"relPath":"web-bff-routes.ts","scope":"PUT /api/files/upload-put/:sessionId","kind":"store_deleteSessionChunks","target":"syncObjectStore","signature":"sha256:5795af03f07db697b325bdceb6460329803f15105dc1a9873d5db59ab74329c2","expectedCount":1,"domain":"uploads","issue":"#69"},
  {"relPath":"web-bff-routes.ts","scope":"PUT /api/files/upload-put/:sessionId","kind":"db_updateTable","target":"sync_upload_sessions","signature":"sha256:202e68a959a63f30b0bf94f0334550ea87e1771fbe45612c349206dde4f5ca78","expectedCount":1,"domain":"uploads","issue":"#69"},
  {"relPath":"web-bff-routes.ts","scope":"PUT /api/files/upload-put/:sessionId","kind":"db_builder_transform","target":"abortQuery:sync_upload_sessions","signature":"sha256:d12407d42d81bedfe4a18c26044fce75010ecffcd0c387ecf4e33a2f0fc4ce9b","expectedCount":1,"domain":"uploads","issue":"#69"},
  {"relPath":"web-bff-routes.ts","scope":"PUT /api/files/upload-put/:sessionId","kind":"db_builder_transform","target":"abortQuery:sync_upload_sessions","signature":"sha256:0c4602ce3dbcb38dd418698ce5d50796e73083e0d817ae4d2ddea56a453ec6f9","expectedCount":1,"domain":"uploads","issue":"#69"},
  {"relPath":"web-bff-routes.ts","scope":"PUT /api/files/upload-put/:sessionId","kind":"db_builder_execute","target":"abortQuery:sync_upload_sessions","signature":"sha256:8fdecb83dc1fa7fdf4f75660c030df782cee03a7f1ec9f4f6fd8585904300836","expectedCount":1,"domain":"uploads","issue":"#69"},
  {"relPath":"web-bff-routes.ts","scope":"PUT /api/files/upload-put/:sessionId","kind":"store_deleteSessionChunks","target":"syncObjectStore","signature":"sha256:b0cecd2ba559708df23f5d2d6aabab97bcf779e93e4bb4cea32f0b6ecd5e3551","expectedCount":1,"domain":"uploads","issue":"#69"},
  {"relPath":"web-bff-routes.ts","scope":"POST /api/files/upload-complete","kind":"db_updateTable","target":"sync_upload_sessions","signature":"sha256:626d4bb77d2ac7192c21a5ba3d55419c904bcd5033dbe8f81618b84269cbd5bf","expectedCount":1,"domain":"uploads","issue":"#69"},
  {"relPath":"web-bff-routes.ts","scope":"POST /api/files/upload-complete","kind":"store_deleteSessionChunks","target":"syncObjectStore","signature":"sha256:f956d2b7001fc91485822c4e09d26c88b28efc8a042585cc4c80d229a3fe597a","expectedCount":1,"domain":"uploads","issue":"#69"},
  {"relPath":"web-bff-routes.ts","scope":"POST /api/files/upload-complete","kind":"store_deleteObject","target":"syncObjectStore","signature":"sha256:553f6dfed68c4e9f6cc6bb13a8cfede133f7cb6c137adebe1d38fad23136961c","expectedCount":2,"domain":"uploads","issue":"#69"},
  {"relPath":"web-bff-routes.ts","scope":"POST /api/files/upload-complete","kind":"store_deleteObject","target":"syncObjectStore","signature":"sha256:7dc957f1809ec5e1a52313fbc705c925f908c0fd7a48837a87d24263f78d7807","expectedCount":1,"domain":"uploads","issue":"#69"},
  {"relPath":"web-bff-routes.ts","scope":"POST /api/files/upload-complete","kind":"store_deleteSessionChunks","target":"syncObjectStore","signature":"sha256:ed8309d7a7588101472f39a04157b0a2e42e2a4f07ec2dff6b2279baf278ca0c","expectedCount":1,"domain":"uploads","issue":"#69"},
  {"relPath":"web-bff-routes.ts","scope":"POST /api/files/upload-complete","kind":"db_updateTable","target":"upload_operations","signature":"sha256:4306c9af03d9ef1d2b1db89cb12b198b026017cb0ebab77be919c0aa5e535ecf","expectedCount":1,"domain":"uploads","issue":"#69"},
  {"relPath":"web-bff-routes.ts","scope":"POST /api/files/upload-complete","kind":"db_updateTable","target":"sync_upload_sessions","signature":"sha256:fa698b5caf2641deed1375a3507e270d812d797fdd62535e29c63f7b8632b8c1","expectedCount":1,"domain":"uploads","issue":"#69"},
  {"relPath":"web-bff-routes.ts","scope":"POST /api/files/upload-complete","kind":"db_builder_transform","target":"abortQuery:sync_upload_sessions","signature":"sha256:d12407d42d81bedfe4a18c26044fce75010ecffcd0c387ecf4e33a2f0fc4ce9b","expectedCount":1,"domain":"uploads","issue":"#69"},
  {"relPath":"web-bff-routes.ts","scope":"POST /api/files/upload-complete","kind":"db_builder_transform","target":"abortQuery:sync_upload_sessions","signature":"sha256:0c4602ce3dbcb38dd418698ce5d50796e73083e0d817ae4d2ddea56a453ec6f9","expectedCount":1,"domain":"uploads","issue":"#69"},
  {"relPath":"web-bff-routes.ts","scope":"POST /api/files/upload-complete","kind":"db_builder_execute","target":"abortQuery:sync_upload_sessions","signature":"sha256:8fdecb83dc1fa7fdf4f75660c030df782cee03a7f1ec9f4f6fd8585904300836","expectedCount":1,"domain":"uploads","issue":"#69"},
  {"relPath":"web-bff-routes.ts","scope":"POST /api/files/upload-complete","kind":"store_deleteSessionChunks","target":"syncObjectStore","signature":"sha256:b0cecd2ba559708df23f5d2d6aabab97bcf779e93e4bb4cea32f0b6ecd5e3551","expectedCount":1,"domain":"uploads","issue":"#69"},
  {"relPath":"web-bff-routes.ts","scope":"PATCH /api/files/:fileId","kind":"db_updateTable","target":"files","signature":"sha256:398697f43f6501226135b363b271b207ee969946742a454ec121703209574ae6","expectedCount":1,"domain":"files","issue":"#69"},
  {"relPath":"web-bff-routes.ts","scope":"PATCH /api/files/:fileId","kind":"db_insertInto","target":"sync_changes","signature":"sha256:721e77e02c5121d2204eb6b7f8620ff42dc052c27d20a97da46e21f4ef613a16","expectedCount":1,"domain":"files","issue":"#69"},
  {"relPath":"web-bff-routes.ts","scope":"DELETE /api/files/:fileId","kind":"db_updateTable","target":"files","signature":"sha256:245db2bfce2243fc67f715cfbf6c57c5f396bbf101cd10d40e09439a3c06813e","expectedCount":1,"domain":"files","issue":"#69"},
  {"relPath":"web-bff-routes.ts","scope":"DELETE /api/files/:fileId","kind":"db_insertInto","target":"sync_changes","signature":"sha256:fbd4680467c7cf116b478a25ca2929ab0f2d32bf3746f050d5bc380695d3485f","expectedCount":1,"domain":"files","issue":"#69"},
  {"relPath":"web-bff-routes.ts","scope":"fn:bumpAffectedPermissionEpochs","kind":"db_updateTable","target":"users","signature":"sha256:cd57b9d91086234904dff04bd7465626d93de0d4995e084783bd7e2a406ad526","expectedCount":1,"domain":"permissions","issue":"#69"},
  {"relPath":"web-bff-routes.ts","scope":"fn:bumpAffectedPermissionEpochs","kind":"db_updateTable","target":"tenants","signature":"sha256:05b3dd0adaca90855731b08e857a5d41d663d84153989ad747b05143d3488ee9","expectedCount":1,"domain":"permissions","issue":"#69"},
  {"relPath":"web-bff-routes.ts","scope":"POST /api/permissions","kind":"db_updateTable","target":"permissions","signature":"sha256:63f2cf4232d65bae2689b2983801ac845005598ba1b20bcaf4d72ee949cb4e5d","expectedCount":1,"domain":"permissions","issue":"#69"},
  {"relPath":"web-bff-routes.ts","scope":"POST /api/permissions","kind":"db_insertInto","target":"permissions","signature":"sha256:58e5b3fd3ab67ccb4978798c0343dbc4da359ec7361f4325288838794bd8e501","expectedCount":1,"domain":"permissions","issue":"#69"},
  {"relPath":"web-bff-routes.ts","scope":"POST /api/permissions","kind":"db_insertInto","target":"sync_changes","signature":"sha256:48a04e626d782fc3d1abc83b478c4b3223d20ab554445fc982ae195637f3d0c8","expectedCount":1,"domain":"permissions","issue":"#69"},
  {"relPath":"web-bff-routes.ts","scope":"DELETE /api/permissions/:permissionId","kind":"db_deleteFrom","target":"permissions","signature":"sha256:358b99d88cdc7e42bbcae529ce895ee5f7b6621aadf41e7958c00ac8248a69ca","expectedCount":1,"domain":"permissions","issue":"#69"},
  {"relPath":"web-bff-routes.ts","scope":"DELETE /api/permissions/:permissionId","kind":"db_insertInto","target":"sync_changes","signature":"sha256:b6bee5004d0e8814b5a412716f2b084ba7438dec02169b873124dc4c164fb5ad","expectedCount":1,"domain":"permissions","issue":"#69"},
  {"relPath":"web-bff-routes.ts","scope":"POST /api/notes/:fileId/attachments","kind":"store_putObject","target":"noteAttachmentStore","signature":"sha256:09f0e954ea7ad6f43f0bb1ca839597c9987ce7e6a594591e68c0377f06de5ecc","expectedCount":1,"domain":"note_attachments","issue":"#69"},
  {"relPath":"web-bff-routes.ts","scope":"POST /api/notes/:fileId/attachments","kind":"store_deleteObject","target":"noteAttachmentStore","signature":"sha256:448dc6e773addb961812fba5c1c5647a3ac6e1b59db805cdf0ae003f9724da1e","expectedCount":1,"domain":"note_attachments","issue":"#69"},
];

export function isEntryLayerFile(relPath) {
  const norm = relPath.split(path.sep).join('/');
  if (norm.startsWith('db/migrations/') || norm === 'db/types.ts') return false;
  return ENTRY_LAYER_FILE_PATTERNS.some((re) => re.test(norm));
}

export function hasEntryLayerAstDeclarations(sourceText) {
  const sf = ts.createSourceFile('entry-check.ts', sourceText, ts.ScriptTarget.ES2022, true, ts.ScriptKind.TS);
  const constPaths = new Map();
  const localFnNames = new Set();
  const localMiddlewareFns = new Set();
  const honoTypedNames = new Set();
  const honoHandlerTypeNames = new Set();
  const honoFactoryHelperNames = new Set();
  const honoCreateFactoryNames = new Set();
  const honoFactoryInstanceNames = new Set();
  const pgBossTypedNames = new Set();

  for (const stmt of sf.statements) {
    if (
      ts.isImportDeclaration(stmt) &&
      ts.isStringLiteral(stmt.moduleSpecifier) &&
      stmt.importClause?.namedBindings &&
      ts.isNamedImports(stmt.importClause.namedBindings)
    ) {
      if (stmt.moduleSpecifier.text === 'hono') {
        for (const el of stmt.importClause.namedBindings.elements) {
          const orig = (el.propertyName ?? el.name).text;
          if (orig === 'Handler' || orig === 'MiddlewareHandler') {
            honoHandlerTypeNames.add(el.name.text);
          }
        }
      } else if (stmt.moduleSpecifier.text === 'hono/factory' && !stmt.importClause.isTypeOnly) {
        for (const el of stmt.importClause.namedBindings.elements) {
          if (el.isTypeOnly) continue;
          const orig = (el.propertyName ?? el.name).text;
          if (orig === 'createMiddleware' || orig === 'createHandlers') {
            honoFactoryHelperNames.add(el.name.text);
          } else if (orig === 'createFactory') {
            honoCreateFactoryNames.add(el.name.text);
          }
        }
      }
    }
  }

  const hasExportModifier = (node) =>
    Boolean(node.modifiers?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword));

  const typeNodeContains = (typeNode, name) => {
    if (!typeNode) return false;
    if (ts.isTypeReferenceNode(typeNode) && ts.isIdentifier(typeNode.typeName) && typeNode.typeName.text === name) {
      return true;
    }
    let hit = false;
    ts.forEachChild(typeNode, (child) => {
      if (!hit && typeNodeContains(child, name)) hit = true;
    });
    return hit;
  };

  const typeNodeContainsAny = (typeNode, names) => {
    for (const name of names) {
      if (typeNodeContains(typeNode, name)) return true;
    }
    return false;
  };

  let exportedHonoHandler = false;

  const collectDecls = (node) => {
    if (ts.isFunctionDeclaration(node) && node.name) {
      localFnNames.add(node.name.text);
      if (node.parameters.length >= 2) localMiddlewareFns.add(node.name.text);
      if (
        honoHandlerTypeNames.size > 0 &&
        hasExportModifier(node) &&
        typeNodeContainsAny(node.type, honoHandlerTypeNames)
      ) {
        exportedHonoHandler = true;
      }
    }
    if (ts.isParameter(node) && ts.isIdentifier(node.name) && node.type) {
      if (typeNodeContains(node.type, 'Hono')) honoTypedNames.add(node.name.text);
      if (typeNodeContains(node.type, 'PgBoss')) pgBossTypedNames.add(node.name.text);
    }
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name)) {
      if (node.type) {
        if (typeNodeContains(node.type, 'Hono')) honoTypedNames.add(node.name.text);
        if (typeNodeContains(node.type, 'PgBoss')) pgBossTypedNames.add(node.name.text);
        if (typeNodeContains(node.type, 'MiddlewareHandler')) localMiddlewareFns.add(node.name.text);
      }
      if (node.initializer) {
        const init = unwrapExprKeepAwait(node.initializer);
        if (ts.isNewExpression(init) && ts.isIdentifier(init.expression) && init.expression.text === 'Hono') {
          honoTypedNames.add(node.name.text);
        } else if (
          honoCreateFactoryNames.size > 0 &&
          ts.isCallExpression(init) &&
          ts.isIdentifier(init.expression) &&
          honoCreateFactoryNames.has(init.expression.text)
        ) {
          honoFactoryInstanceNames.add(node.name.text);
        } else if (ts.isStringLiteralLike(init) && init.text.startsWith('/')) {
          constPaths.set(node.name.text, init.text);
        } else if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) {
          localFnNames.add(node.name.text);
          if (init.parameters.length >= 2) localMiddlewareFns.add(node.name.text);
        }
      }
      if (
        honoHandlerTypeNames.size > 0 &&
        node.parent &&
        ts.isVariableDeclarationList(node.parent) &&
        node.parent.parent &&
        ts.isVariableStatement(node.parent.parent) &&
        hasExportModifier(node.parent.parent)
      ) {
        const init = node.initializer ? unwrapExprKeepAwait(node.initializer) : null;
        if (
          typeNodeContainsAny(node.type, honoHandlerTypeNames) ||
          ((init && (ts.isArrowFunction(init) || ts.isFunctionExpression(init))) &&
            typeNodeContainsAny(init.type, honoHandlerTypeNames))
        ) {
          exportedHonoHandler = true;
        }
      }
    }
    ts.forEachChild(node, collectDecls);
  };
  collectDecls(sf);
  if (exportedHonoHandler) return true;

  const isExplicitHonoReceiver = (recvExpr) => {
    const inner = unwrapExprKeepAwait(recvExpr);
    return Boolean(inner && ts.isIdentifier(inner) && honoTypedNames.has(inner.text));
  };
  const isRouterReceiver = (recvExpr) => {
    if (isExplicitHonoReceiver(recvExpr)) return true;
    return ROUTER_RECEIVER_RE.test(recvExpr.getText(sf));
  };
  const isBossReceiver = (recvExpr) => {
    const inner = unwrapExprKeepAwait(recvExpr);
    if (ts.isIdentifier(inner) && pgBossTypedNames.has(inner.text)) return true;
    return /\bboss\b/i.test(recvExpr.getText(sf));
  };
  const isPathArg = (arg, allowWildcard = false) => {
    if (!arg) return false;
    const inner = unwrapExprKeepAwait(arg);
    if (ts.isStringLiteralLike(inner)) {
      return inner.text.startsWith('/') || (allowWildcard && inner.text === '*');
    }
    if (ts.isIdentifier(inner) && constPaths.has(inner.text)) return true;
    return false;
  };
  const isMemberCallbackExpr = (expr) => {
    if (ts.isPropertyAccessExpression(expr)) return true;
    if (ts.isElementAccessExpression(expr) && expr.argumentExpression) {
      return ts.isStringLiteralLike(unwrapExprKeepAwait(expr.argumentExpression));
    }
    return false;
  };
  const isHandlerArg = (arg, allowFactoryCall = false) => {
    if (!arg) return false;
    const inner = unwrapExprKeepAwait(arg);
    if (
      ts.isArrowFunction(inner) ||
      ts.isFunctionExpression(inner) ||
      ts.isIdentifier(inner) ||
      isMemberCallbackExpr(inner)
    ) {
      return true;
    }
    return allowFactoryCall && ts.isCallExpression(inner);
  };
  const isHttpMethodArg = (arg) => {
    if (!arg) return false;
    const inner = unwrapExprKeepAwait(arg);
    if (ts.isStringLiteralLike(inner)) return ENTRY_DISCOVERY_ON_HTTP_VERBS.has(inner.text.toUpperCase());
    if (ts.isArrayLiteralExpression(inner) && inner.elements.length > 0) {
      return inner.elements.every(
        (el) => ts.isStringLiteralLike(el) && ENTRY_DISCOVERY_ON_HTTP_VERBS.has(el.text.toUpperCase())
      );
    }
    return false;
  };

  let found = false;
  const check = (node) => {
    if (found) return;
    if (
      ts.isNewExpression(node) &&
      ts.isIdentifier(node.expression) &&
      (node.expression.text === 'Hono' ||
        node.expression.text === 'McpServer' ||
        node.expression.text === 'StdioServerTransport')
    ) {
      found = true;
      return;
    }
    if (ts.isCallExpression(node)) {
      const callee = unwrapExprKeepAwait(node.expression);
      if (
        honoFactoryHelperNames.size > 0 &&
        ts.isIdentifier(callee) &&
        honoFactoryHelperNames.has(callee.text) &&
        node.arguments.length >= 1
      ) {
        found = true;
        return;
      }
      if (
        (honoFactoryInstanceNames.size > 0 || honoCreateFactoryNames.size > 0) &&
        ts.isPropertyAccessExpression(callee) &&
        (callee.name.text === 'createMiddleware' || callee.name.text === 'createHandlers') &&
        node.arguments.length >= 1
      ) {
        const base = unwrapExprKeepAwait(callee.expression);
        if (
          (ts.isIdentifier(base) && honoFactoryInstanceNames.has(base.text)) ||
          (ts.isCallExpression(base) &&
            ts.isIdentifier(base.expression) &&
            honoCreateFactoryNames.has(base.expression.text))
        ) {
          found = true;
          return;
        }
      }
    }
    if (
      ts.isCallExpression(node) &&
      ts.isPropertyAccessExpression(node.expression)
    ) {
      const m = node.expression.name.text.toLowerCase();
      const explicitHono = isExplicitHonoReceiver(node.expression.expression);
      const routerRecv = isRouterReceiver(node.expression.expression);
      if (
        explicitHono &&
        (ENTRY_DISCOVERY_HTTP_METHODS.has(m) || EXPLICIT_HONO_EXTRA_METHODS.has(m)) &&
        node.arguments.length >= 1
      ) {
        found = true;
        return;
      }
      if (
        (m === 'onerror' || m === 'notfound') &&
        node.arguments.length >= 1 &&
        isHandlerArg(node.arguments[0], routerRecv) &&
        routerRecv
      ) {
        found = true;
        return;
      }
      if (
        ENTRY_DISCOVERY_HTTP_METHODS.has(m) &&
        node.arguments.length >= 2 &&
        isPathArg(node.arguments[0], m === 'use' || m === 'all')
      ) {
        const lastArg = node.arguments[node.arguments.length - 1];
        if (m === 'route' || isHandlerArg(lastArg, routerRecv)) {
          found = true;
          return;
        }
      }
      if (m === 'use' && node.arguments.length >= 1) {
        const firstArg = unwrapExprKeepAwait(node.arguments[0]);
        const isInlineMw =
          (ts.isArrowFunction(firstArg) || ts.isFunctionExpression(firstArg)) &&
          (firstArg.parameters.length >= 2 || routerRecv);
        const isNamedMw =
          (ts.isIdentifier(firstArg) && (routerRecv || localMiddlewareFns.has(firstArg.text))) ||
          (isMemberCallbackExpr(firstArg) && routerRecv);
        if (isInlineMw || isNamedMw) {
          found = true;
          return;
        }
      }
      if (
        m === 'on' &&
        node.arguments.length >= 3 &&
        isHttpMethodArg(node.arguments[0]) &&
        isPathArg(node.arguments[1], true) &&
        isHandlerArg(node.arguments[node.arguments.length - 1], routerRecv)
      ) {
        found = true;
        return;
      }
      if (m === 'work' && node.arguments.length >= 2) {
        const lastArg = unwrapExprKeepAwait(node.arguments[node.arguments.length - 1]);
        if (
          ts.isArrowFunction(lastArg) ||
          ts.isFunctionExpression(lastArg) ||
          (ts.isIdentifier(lastArg) && (localFnNames.has(lastArg.text) || isBossReceiver(node.expression.expression))) ||
          (isMemberCallbackExpr(lastArg) && isBossReceiver(node.expression.expression))
        ) {
          found = true;
          return;
        }
      }
    }
    ts.forEachChild(node, check);
  };
  check(sf);
  return found;
}

export function isEntryLayerSource(relPath, sourceText) {
  const norm = relPath.split(path.sep).join('/');
  if (norm.startsWith('db/migrations/') || norm === 'db/types.ts') return false;
  return isEntryLayerFile(norm) || hasEntryLayerAstDeclarations(sourceText);
}

function walkTsFiles(dir, rootDir, acc = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walkTsFiles(full, rootDir, acc);
    } else if (entry.name.endsWith('.ts')) {
      const relPath = path.relative(rootDir, full).split(path.sep).join('/');
      if (relPath.startsWith('db/migrations/') || relPath === 'db/types.ts') continue;
      const sourceText = fs.readFileSync(full, 'utf8');
      if (isEntryLayerSource(relPath, sourceText)) {
        acc.push({ relPath, sourceText });
      }
    }
  }
  return acc.sort((a, b) => a.relPath.localeCompare(b.relPath));
}

export function listEntryLayerFiles(srcRoot) {
  return walkTsFiles(srcRoot, srcRoot);
}

/**
 * Quote-, escape-string-, dollar-quote-, and nested-comment-aware PostgreSQL
 * tokenizer. Prevents keywords/comment markers inside string literals (e.g.
 * `'--'`, `'DELETE FROM files'`, `E'it\'s'`) from being misinterpreted as SQL
 * syntax or comments.
 */
function tokenizeSql(rawText) {
  const tokens = [];
  const len = rawText.length;
  let i = 0;

  while (i < len) {
    const ch = rawText[i];
    const next = rawText[i + 1];

    if (ch <= ' ') {
      i += 1;
      continue;
    }

    // Line comment: -- ...\n
    if (ch === '-' && next === '-') {
      i += 2;
      while (i < len && rawText[i] !== '\n' && rawText[i] !== '\r') i += 1;
      continue;
    }

    // Nested block comment: /* ... /* ... */ ... */
    if (ch === '/' && next === '*') {
      let depth = 1;
      i += 2;
      while (i < len && depth > 0) {
        if (rawText[i] === '/' && rawText[i + 1] === '*') {
          depth += 1;
          i += 2;
        } else if (rawText[i] === '*' && rawText[i + 1] === '/') {
          depth -= 1;
          i += 2;
        } else {
          i += 1;
        }
      }
      continue;
    }

    // PostgreSQL escape string literal: E'...' or e'...' (handles \\, \', '')
    if ((ch === 'E' || ch === 'e') && next === "'") {
      i += 2;
      while (i < len) {
        if (rawText[i] === '\\' && i + 1 < len) {
          i += 2;
          continue;
        }
        if (rawText[i] === "'") {
          if (rawText[i + 1] === "'") {
            i += 2;
            continue;
          }
          i += 1;
          break;
        }
        i += 1;
      }
      tokens.push({ type: 'STRING', value: '' });
      continue;
    }

    // Single-quoted string literal (handles '' escape)
    if (ch === "'") {
      i += 1;
      while (i < len) {
        if (rawText[i] === "'") {
          if (rawText[i + 1] === "'") {
            i += 2;
            continue;
          }
          i += 1;
          break;
        }
        i += 1;
      }
      tokens.push({ type: 'STRING', value: '' });
      continue;
    }

    // Double-quoted identifier (handles "" escape)
    if (ch === '"') {
      i += 1;
      let ident = '';
      while (i < len) {
        if (rawText[i] === '"') {
          if (rawText[i + 1] === '"') {
            ident += '"';
            i += 2;
            continue;
          }
          i += 1;
          break;
        }
        ident += rawText[i];
        i += 1;
      }
      tokens.push({ type: 'IDENT', value: ident });
      continue;
    }

    // Dollar-quoted string: $$...$$ or $tag$...$tag$
    if (ch === '$') {
      const m = rawText.slice(i).match(/^\$([A-Za-z_][A-Za-z0-9_]*)?\$/);
      if (m) {
        const tag = m[0];
        const endIdx = rawText.indexOf(tag, i + tag.length);
        i = endIdx === -1 ? len : endIdx + tag.length;
        tokens.push({ type: 'STRING', value: '' });
        continue;
      }
    }

    if (ch === ';') {
      tokens.push({ type: 'SEMI', value: ';' });
      i += 1;
      continue;
    }
    if (ch === '(') {
      tokens.push({ type: 'LPAREN', value: '(' });
      i += 1;
      continue;
    }
    if (ch === ')') {
      tokens.push({ type: 'RPAREN', value: ')' });
      i += 1;
      continue;
    }

    if (/[A-Za-z_]/.test(ch)) {
      let word = ch;
      i += 1;
      while (i < len && /[A-Za-z0-9_$]/.test(rawText[i])) {
        word += rawText[i];
        i += 1;
      }
      tokens.push({ type: 'WORD', value: word.toUpperCase() });
      continue;
    }

    tokens.push({ type: 'OTHER', value: ch });
    i += 1;
  }

  return tokens;
}

const SELECT_INTO_STOP_WORDS = new Set([
  'FROM',
  'WHERE',
  'GROUP',
  'HAVING',
  'WINDOW',
  'ORDER',
  'LIMIT',
  'OFFSET',
  'FETCH',
  'FOR',
  'UNION',
  'INTERSECT',
  'EXCEPT',
]);

const FALSE_BOOLEAN_WORDS = new Set(['FALSE', 'OFF', '0']);

function findMatchingParen(tokens, openIdx, endIdx) {
  let depth = 0;
  for (let i = openIdx; i < endIdx; i += 1) {
    if (tokens[i].type === 'LPAREN') depth += 1;
    else if (tokens[i].type === 'RPAREN') {
      depth -= 1;
      if (depth === 0) return i;
    }
  }
  return -1;
}

function hasSelectInto(tokens, selectIdx, endIdx) {
  let localDepth = 0;
  for (let j = selectIdx + 1; j < endIdx; j += 1) {
    const tok = tokens[j];
    if (tok.type === 'SEMI') break;
    if (tok.type === 'LPAREN') {
      localDepth += 1;
      continue;
    }
    if (tok.type === 'RPAREN') {
      if (localDepth === 0) break;
      localDepth -= 1;
      continue;
    }
    if (localDepth === 0 && tok.type === 'WORD') {
      if (tok.value === 'INTO') return true;
      if (SELECT_INTO_STOP_WORDS.has(tok.value)) break;
    }
  }
  return false;
}

function isExplainAnalyzeActive(tokens, openIdx, closeIdx) {
  let i = openIdx + 1;
  while (i < closeIdx) {
    const tok = tokens[i];
    if (tok.type === 'WORD' && (tok.value === 'ANALYZE' || tok.value === 'ANALYSE')) {
      const val = tokens[i + 1];
      if (!val || val.type === 'RPAREN' || (val.type === 'OTHER' && val.value === ',')) {
        return true;
      }
      if (val.type === 'WORD' && FALSE_BOOLEAN_WORDS.has(val.value)) {
        return false;
      }
      if (val.type === 'OTHER' && val.value === '0') {
        return false;
      }
      return true;
    }
    i += 1;
  }
  return false;
}

/**
 * Consumes optional PostgreSQL recursive CTE `SEARCH ... SET <col>` and
 * `CYCLE ... USING <col>` clauses appearing immediately after a CTE body `)`.
 */
function skipCteOptionalClauses(tokens, startPos, endIdx) {
  let pos = startPos;
  while (pos < endIdx) {
    const tok = tokens[pos];
    if (tok?.type !== 'WORD') break;
    if (tok.value === 'SEARCH') {
      pos += 1;
      while (pos < endIdx && !(tokens[pos].type === 'WORD' && tokens[pos].value === 'SET')) {
        pos += 1;
      }
      if (pos < endIdx && tokens[pos].type === 'WORD' && tokens[pos].value === 'SET') {
        pos += 2; // skip SET <column>
      }
      continue;
    }
    if (tok.value === 'CYCLE') {
      pos += 1;
      while (pos < endIdx && !(tokens[pos].type === 'WORD' && tokens[pos].value === 'USING')) {
        pos += 1;
      }
      if (pos < endIdx && tokens[pos].type === 'WORD' && tokens[pos].value === 'USING') {
        pos += 2; // skip USING <column>
      }
      continue;
    }
    break;
  }
  return pos;
}

function isMutatingSingleStatement(tokens, start, end) {
  let s = start;
  let e = end;

  while (s < e && tokens[s].type === 'LPAREN') {
    const closeIdx = findMatchingParen(tokens, s, e);
    if (closeIdx === e - 1) {
      s += 1;
      e -= 1;
      continue;
    }
    break;
  }

  if (s >= e) return false;
  const first = tokens[s];
  const next = tokens[s + 1];
  if (first.type !== 'WORD') return false;

  if (first.value === 'EXPLAIN') {
    let idx = s + 1;
    if (idx >= e) return false;
    if (tokens[idx].type === 'LPAREN') {
      const closeIdx = findMatchingParen(tokens, idx, e);
      if (closeIdx === -1) return false;
      if (!isExplainAnalyzeActive(tokens, idx, closeIdx)) return false;
      return isMutatingTokens(tokens, closeIdx + 1, e);
    }
    if (tokens[idx].type === 'WORD' && (tokens[idx].value === 'ANALYZE' || tokens[idx].value === 'ANALYSE')) {
      idx += 1;
      if (idx < e && tokens[idx].type === 'WORD' && tokens[idx].value === 'VERBOSE') {
        idx += 1;
      }
      return isMutatingTokens(tokens, idx, e);
    }
    return false;
  }

  if (first.value === 'WITH') {
    let pos = s + 1;
    if (pos < e && tokens[pos].type === 'WORD' && tokens[pos].value === 'RECURSIVE') {
      pos += 1;
    }
    while (pos < e) {
      let localDepth = 0;
      let asIdx = -1;
      for (let j = pos; j < e; j += 1) {
        if (tokens[j].type === 'LPAREN') localDepth += 1;
        else if (tokens[j].type === 'RPAREN') localDepth = Math.max(0, localDepth - 1);
        else if (localDepth === 0 && tokens[j].type === 'WORD' && tokens[j].value === 'AS') {
          asIdx = j;
          break;
        }
      }
      if (asIdx === -1) break;
      pos = asIdx + 1;
      if (pos < e && tokens[pos].type === 'WORD' && tokens[pos].value === 'NOT') {
        pos += 1;
      }
      if (pos < e && tokens[pos].type === 'WORD' && tokens[pos].value === 'MATERIALIZED') {
        pos += 1;
      }
      if (pos >= e || tokens[pos].type !== 'LPAREN') break;
      const closeIdx = findMatchingParen(tokens, pos, e);
      if (closeIdx === -1) {
        return isMutatingTokens(tokens, pos + 1, e);
      }
      if (isMutatingTokens(tokens, pos + 1, closeIdx)) return true;
      pos = skipCteOptionalClauses(tokens, closeIdx + 1, e);
      if (pos < e && tokens[pos].type === 'OTHER' && tokens[pos].value === ',') {
        pos += 1;
        continue;
      }
      return isMutatingTokens(tokens, pos, e);
    }
    return false;
  }

  if (first.value === 'INSERT' && next?.type === 'WORD' && next.value === 'INTO') return true;
  if (first.value === 'UPDATE' && next && (next.type === 'WORD' || next.type === 'IDENT')) return true;
  if (first.value === 'DELETE' && next?.type === 'WORD' && next.value === 'FROM') return true;
  if (first.value === 'MERGE' && next?.type === 'WORD' && next.value === 'INTO') return true;
  if (first.value === 'SELECT' && hasSelectInto(tokens, s, e)) return true;
  if (
    first.value === 'REFRESH' &&
    next?.type === 'WORD' &&
    next.value === 'MATERIALIZED' &&
    tokens[s + 2]?.type === 'WORD' &&
    tokens[s + 2].value === 'VIEW'
  ) {
    return true;
  }
  if (
    first.value === 'TRUNCATE' ||
    first.value === 'CREATE' ||
    first.value === 'ALTER' ||
    first.value === 'DROP' ||
    first.value === 'GRANT' ||
    first.value === 'REVOKE' ||
    first.value === 'DO'
  ) {
    return true;
  }
  // Classify COPY body recursively (e.g. `COPY (DELETE ... RETURNING) TO STDOUT`),
  // then determine command direction strictly at parenthesis depth 0.
  if (first.value === 'COPY') {
    let dirStart = s + 1;
    if (tokens[dirStart]?.type === 'LPAREN') {
      const closeIdx = findMatchingParen(tokens, dirStart, e);
      if (closeIdx === -1) {
        return isMutatingTokens(tokens, dirStart + 1, e);
      }
      if (isMutatingTokens(tokens, dirStart + 1, closeIdx)) return true;
      dirStart = closeIdx + 1;
    }
    let localDepth = 0;
    for (let j = dirStart; j < e; j += 1) {
      const tok = tokens[j];
      if (tok.type === 'LPAREN') {
        localDepth += 1;
        continue;
      }
      if (tok.type === 'RPAREN') {
        localDepth = Math.max(0, localDepth - 1);
        continue;
      }
      if (localDepth === 0 && tok.type === 'WORD') {
        if (tok.value === 'FROM') return true;
        if (tok.value === 'TO') return false;
      }
    }
    return false;
  }
  return false;
}

function isMutatingTokens(tokens, start, end) {
  let stmtStart = start;
  let depth = 0;
  for (let i = start; i < end; i += 1) {
    const tok = tokens[i];
    if (tok.type === 'LPAREN') depth += 1;
    else if (tok.type === 'RPAREN') depth = Math.max(0, depth - 1);
    else if (tok.type === 'SEMI' && depth === 0) {
      if (stmtStart < i && isMutatingSingleStatement(tokens, stmtStart, i)) return true;
      stmtStart = i + 1;
    }
  }
  if (stmtStart < end && isMutatingSingleStatement(tokens, stmtStart, end)) return true;
  return false;
}

function isMutatingSqlText(rawText) {
  const tokens = tokenizeSql(rawText);
  if (tokens.length === 0) return false;
  return isMutatingTokens(tokens, 0, tokens.length);
}

function extractStaticSqlFromTemplate(templateNode) {
  if (ts.isNoSubstitutionTemplateLiteral(templateNode)) {
    return templateNode.text;
  }
  const parts = [templateNode.head.text];
  for (const span of templateNode.templateSpans) {
    parts.push(' ');
    parts.push(span.literal.text);
  }
  return parts.join('');
}

function getSqlHead(rawText) {
  return rawText.trim().replace(/\s+/g, ' ').slice(0, 60);
}

/**
 * Parser-aware AST leaf-token collector.
 * Formatting whitespace/comments outside literals are discarded, while string,
 * template, and regular-expression literal contents are preserved verbatim.
 */
function collectAstLeafTokens(node, sf, out = []) {
  if (!node || node.kind === ts.SyntaxKind.EndOfFileToken) return out;
  if (
    node.kind === ts.SyntaxKind.RegularExpressionLiteral ||
    ts.isStringLiteralLike(node) ||
    ts.isTemplateHead(node) ||
    ts.isTemplateMiddle(node) ||
    ts.isTemplateTail(node) ||
    ts.isNumericLiteral(node) ||
    ts.isBigIntLiteral(node)
  ) {
    out.push(`${node.kind}:${node.getText(sf)}`);
    return out;
  }
  const children = node.getChildren(sf);
  if (children.length === 0) {
    out.push(`${node.kind}:${node.getText(sf)}`);
    return out;
  }
  for (const child of children) {
    collectAstLeafTokens(child, sf, out);
  }
  return out;
}

export function normalizeSignatureFull(rawText) {
  const sf = ts.createSourceFile('sig.ts', rawText, ts.ScriptTarget.ES2022, true, ts.ScriptKind.TS);
  return collectAstLeafTokens(sf, sf).join('\u001f');
}

export function computeSignatureHash(rawText) {
  const normalized = normalizeSignatureFull(rawText);
  return `sha256:${crypto.createHash('sha256').update(normalized).digest('hex')}`;
}

function computeNodeSignatureHash(sf, node, extraNode) {
  const baseTokens = collectAstLeafTokens(node, sf).join('\u001f');
  const combined = extraNode
    ? `${collectAstLeafTokens(extraNode, sf).join('\u001f')}\u001e${baseTokens}`
    : baseTokens;
  return `sha256:${crypto.createHash('sha256').update(combined).digest('hex')}`;
}

function getFullWriteExpressionNode(node) {
  let cur = node;
  while (cur.parent) {
    const p = cur.parent;
    if (
      (ts.isPropertyAccessExpression(p) || ts.isElementAccessExpression(p)) &&
      p.expression === cur
    ) {
      cur = p;
      continue;
    }
    if (ts.isCallExpression(p) && p.expression === cur) {
      cur = p;
      continue;
    }
    if (
      (ts.isParenthesizedExpression(p) ||
        ts.isAsExpression(p) ||
        ts.isNonNullExpression(p) ||
        ts.isSatisfiesExpression(p) ||
        ts.isTypeAssertionExpression(p)) &&
      p.expression === cur &&
      p.parent &&
      (((ts.isPropertyAccessExpression(p.parent) || ts.isElementAccessExpression(p.parent)) &&
        p.parent.expression === p) ||
        (ts.isCallExpression(p.parent) && p.parent.expression === p))
    ) {
      cur = p;
      continue;
    }
    break;
  }
  return cur;
}

/**
 * Pins the enclosing assignment / declaration / return / statement receiving a
 * write-builder transformation so discarding a filtered builder
 * (`const filtered = ...` instead of `abortQuery = ...`) changes the signature.
 */
function getBuilderTransformEnclosingNode(callNode) {
  let cur = callNode;
  while (cur.parent) {
    const p = cur.parent;
    if (
      ts.isParenthesizedExpression(p) ||
      ts.isAsExpression(p) ||
      ts.isNonNullExpression(p) ||
      ts.isSatisfiesExpression(p) ||
      ts.isTypeAssertionExpression(p) ||
      ts.isConditionalExpression(p)
    ) {
      cur = p;
      continue;
    }
    if (
      ts.isBinaryExpression(p) ||
      ts.isVariableDeclaration(p) ||
      ts.isReturnStatement(p) ||
      ts.isExpressionStatement(p)
    ) {
      return p;
    }
    break;
  }
  return callNode;
}

function unwrapExpr(expr) {
  let cur = expr;
  while (
    cur &&
    (ts.isAwaitExpression(cur) ||
      ts.isParenthesizedExpression(cur) ||
      ts.isAsExpression(cur) ||
      ts.isNonNullExpression(cur) ||
      ts.isSatisfiesExpression(cur) ||
      ts.isTypeAssertionExpression(cur))
  ) {
    cur = cur.expression;
  }
  return cur;
}

function unwrapExprKeepAwait(expr) {
  let cur = expr;
  while (
    cur &&
    (ts.isParenthesizedExpression(cur) ||
      ts.isAsExpression(cur) ||
      ts.isNonNullExpression(cur) ||
      ts.isSatisfiesExpression(cur) ||
      ts.isTypeAssertionExpression(cur))
  ) {
    cur = cur.expression;
  }
  return cur;
}

function collectBindingNames(nameNode, out = []) {
  if (!nameNode) return out;
  if (ts.isIdentifier(nameNode)) {
    out.push(nameNode.text);
  } else if (ts.isObjectBindingPattern(nameNode)) {
    for (const el of nameNode.elements) {
      collectBindingNames(el.name, out);
    }
  } else if (ts.isArrayBindingPattern(nameNode)) {
    for (const el of nameNode.elements) {
      if (ts.isBindingElement(el)) {
        collectBindingNames(el.name, out);
      }
    }
  }
  return out;
}

function getBindingPropName(el) {
  if (el.propertyName) {
    if (ts.isIdentifier(el.propertyName) || ts.isStringLiteralLike(el.propertyName)) {
      return el.propertyName.text;
    }
    return null;
  }
  return ts.isIdentifier(el.name) ? el.name.text : null;
}

function getObjectPropKeyName(prop) {
  if (!prop.name) return null;
  if (ts.isIdentifier(prop.name) || ts.isStringLiteralLike(prop.name)) {
    return prop.name.text;
  }
  return null;
}

function createEmptyBinding() {
  return {
    constStrings: new Set(),
    isSchema: false,
    isSql: false,
    isSqlRaw: false,
    isKyselyNs: false,
    isFsNs: false,
    isFsPromises: false,
    fsNamedWrite: new Set(),
    fsNamedOpen: new Set(),
    storeNamedWrite: new Set(),
    dbNamedWrite: new Set(),
    builderNamedExecute: new Set(),
    isPgNs: false,
    isPgClient: false,
    boundQueryKinds: new Set(),
    writeBuilders: new Set(),
    arrayElemWriteBuilders: new Set(),
    objectPropWriteBuilders: new Map(),
    isHonoCtx: false,
    isHonoReq: false,
    isHonoReqTainted: false,
  };
}

function addAllToSet(target, items) {
  let changed = false;
  for (const v of items) {
    if (!target.has(v)) {
      target.add(v);
      changed = true;
    }
  }
  return changed;
}

function mergeObjectPropWriteBuilders(targetMap, sourceMap) {
  let changed = false;
  for (const [key, tables] of sourceMap.entries()) {
    if (!tables || tables.size === 0) continue;
    let dst = targetMap.get(key);
    if (!dst) {
      dst = new Set();
      targetMap.set(key, dst);
    }
    changed = addAllToSet(dst, tables) || changed;
  }
  return changed;
}

/**
 * Sticky union merge so control-flow branches (`if (cond) later = abortQuery;
 * else later = tx.selectFrom(...);`) never erase write provenance.
 */
function mergeBindingProvenance(target, source) {
  let changed = false;
  changed = addAllToSet(target.constStrings, source.constStrings) || changed;
  if (source.isSchema && !target.isSchema) { target.isSchema = true; changed = true; }
  if (source.isSql && !target.isSql) { target.isSql = true; changed = true; }
  if (source.isSqlRaw && !target.isSqlRaw) { target.isSqlRaw = true; changed = true; }
  if (source.isKyselyNs && !target.isKyselyNs) { target.isKyselyNs = true; changed = true; }
  if (source.isFsNs && !target.isFsNs) { target.isFsNs = true; changed = true; }
  if (source.isFsPromises && !target.isFsPromises) { target.isFsPromises = true; changed = true; }
  changed = addAllToSet(target.fsNamedWrite, source.fsNamedWrite) || changed;
  changed = addAllToSet(target.fsNamedOpen, source.fsNamedOpen) || changed;
  changed = addAllToSet(target.storeNamedWrite, source.storeNamedWrite) || changed;
  changed = addAllToSet(target.dbNamedWrite, source.dbNamedWrite) || changed;
  changed = addAllToSet(target.builderNamedExecute, source.builderNamedExecute) || changed;
  if (source.isPgNs && !target.isPgNs) { target.isPgNs = true; changed = true; }
  if (source.isPgClient && !target.isPgClient) { target.isPgClient = true; changed = true; }
  changed = addAllToSet(target.boundQueryKinds, source.boundQueryKinds) || changed;
  changed = addAllToSet(target.writeBuilders, source.writeBuilders) || changed;
  changed = addAllToSet(target.arrayElemWriteBuilders, source.arrayElemWriteBuilders) || changed;
  changed = mergeObjectPropWriteBuilders(target.objectPropWriteBuilders, source.objectPropWriteBuilders) || changed;
  // Intentionally do NOT copy `isHonoCtx` or `isHonoReq` to aliases (fail closed).
  return changed;
}

class Scope {
  constructor(parent = null, isFunctionScope = false) {
    this.parent = parent;
    this.isFunctionScope = isFunctionScope;
    this.bindings = new Map();
  }

  declare(name) {
    let b = this.bindings.get(name);
    if (!b) {
      b = createEmptyBinding();
      this.bindings.set(name, b);
    }
    return b;
  }

  getOwn(name) {
    return this.bindings.get(name) ?? null;
  }

  resolve(name) {
    let cur = this;
    while (cur) {
      const found = cur.bindings.get(name);
      if (found) return found;
      cur = cur.parent;
    }
    return null;
  }
}

function isFunctionLikeNode(node) {
  return (
    ts.isFunctionDeclaration(node) ||
    ts.isFunctionExpression(node) ||
    ts.isArrowFunction(node) ||
    ts.isMethodDeclaration(node) ||
    ts.isGetAccessorDeclaration(node) ||
    ts.isSetAccessorDeclaration(node) ||
    ts.isConstructorDeclaration(node)
  );
}

function isBlockLikeNode(node) {
  return (
    ts.isBlock(node) ||
    ts.isModuleBlock(node) ||
    ts.isCaseClause(node) ||
    ts.isDefaultClause(node)
  );
}

function isLoopNode(node) {
  return ts.isForStatement(node) || ts.isForInStatement(node) || ts.isForOfStatement(node);
}

function isHonoPathArg(arg, constPaths) {
  if (!arg) return false;
  const inner = unwrapExprKeepAwait(arg);
  if (ts.isStringLiteralLike(inner)) {
    return inner.text.startsWith('/') || inner.text === '*';
  }
  if (ts.isIdentifier(inner) && constPaths.has(inner.text)) return true;
  return false;
}

function isHonoHttpVerbArg(arg) {
  if (!arg) return false;
  const inner = unwrapExprKeepAwait(arg);
  if (ts.isStringLiteralLike(inner)) return ENTRY_DISCOVERY_ON_HTTP_VERBS.has(inner.text.toUpperCase());
  if (ts.isArrayLiteralExpression(inner) && inner.elements.length > 0) {
    return inner.elements.every(
      (el) => ts.isStringLiteralLike(el) && ENTRY_DISCOVERY_ON_HTTP_VERBS.has(el.text.toUpperCase())
    );
  }
  return false;
}

function getDirectlyReturnedFunctions(fnNode, out = []) {
  if (!fnNode.body) return out;
  const bodyInner = unwrapExprKeepAwait(fnNode.body);
  if (ts.isArrowFunction(bodyInner) || ts.isFunctionExpression(bodyInner)) {
    out.push(bodyInner);
    return out;
  }
  if (ts.isBlock(fnNode.body)) {
    const collectReturns = (node) => {
      if (isFunctionLikeNode(node)) return;
      if (ts.isReturnStatement(node) && node.expression) {
        const expr = unwrapExprKeepAwait(node.expression);
        if (ts.isArrowFunction(expr) || ts.isFunctionExpression(expr)) {
          out.push(expr);
        }
        return;
      }
      ts.forEachChild(node, collectReturns);
    };
    collectReturns(fnNode.body);
  }
  return out;
}

function getHonoRouteHandlerInfo(callNode, constPaths, honoTypedNames) {
  if (!ts.isCallExpression(callNode) || !ts.isPropertyAccessExpression(callNode.expression)) {
    return null;
  }
  const m = callNode.expression.name.text.toLowerCase();
  const recvInner = unwrapExprKeepAwait(callNode.expression.expression);
  const isExplicitHono = Boolean(
    honoTypedNames && ts.isIdentifier(recvInner) && honoTypedNames.has(recvInner.text)
  );
  if (m === 'onerror' && callNode.arguments.length >= 1) {
    return { args: callNode.arguments, ctxParamIndex: 1 };
  }
  if (m === 'notfound' && callNode.arguments.length >= 1) {
    return { args: callNode.arguments, ctxParamIndex: 0 };
  }
  if (HTTP_ROUTE_METHODS.has(m) && callNode.arguments.length >= 2 && isHonoPathArg(callNode.arguments[0], constPaths)) {
    return { args: callNode.arguments.slice(1), ctxParamIndex: 0 };
  }
  if (
    m === 'on' &&
    callNode.arguments.length >= 3 &&
    isHonoHttpVerbArg(callNode.arguments[0]) &&
    isHonoPathArg(callNode.arguments[1], constPaths)
  ) {
    return { args: callNode.arguments.slice(2), ctxParamIndex: 0 };
  }
  if (m === 'use' && callNode.arguments.length >= 1 && !isHonoPathArg(callNode.arguments[0], constPaths)) {
    return { args: callNode.arguments, ctxParamIndex: 0 };
  }
  if (isExplicitHono && HTTP_ROUTE_METHODS.has(m) && callNode.arguments.length >= 1) {
    const first = unwrapExprKeepAwait(callNode.arguments[0]);
    if (
      ts.isArrowFunction(first) ||
      ts.isFunctionExpression(first) ||
      callNode.arguments.length === 1
    ) {
      return { args: callNode.arguments, ctxParamIndex: 0 };
    }
    if (callNode.arguments.length >= 2) {
      return { args: callNode.arguments.slice(1), ctxParamIndex: 0 };
    }
  }
  return null;
}

function getHonoRouteCallbackCtxIndex(node, constPaths, honoTypedNames) {
  if (!(ts.isArrowFunction(node) || ts.isFunctionExpression(node))) return -1;
  if (!node.parent || !ts.isCallExpression(node.parent)) return -1;
  const info = getHonoRouteHandlerInfo(node.parent, constPaths, honoTypedNames);
  if (!info) return -1;
  if (!info.args.some((arg) => unwrapExprKeepAwait(arg) === node)) return -1;
  const idx = info.ctxParamIndex;
  if (node.parameters.length <= idx) return -1;
  const paramName = node.parameters[idx].name;
  return ts.isIdentifier(paramName) || ts.isObjectBindingPattern(paramName) ? idx : -1;
}

function findNearestFunctionScope(scope) {
  let cur = scope;
  while (cur && !cur.isFunctionScope && cur.parent) {
    cur = cur.parent;
  }
  return cur;
}

function getDeclarationTargetScope(varDeclNode, scope) {
  if (
    varDeclNode.parent &&
    ts.isVariableDeclarationList(varDeclNode.parent) &&
    isVarDeclarationList(varDeclNode.parent)
  ) {
    return findNearestFunctionScope(scope);
  }
  return scope;
}

function isVarDeclarationList(declList) {
  return (declList.flags & ts.NodeFlags.BlockScoped) === 0;
}

function hoistVarDeclarations(node, fnScope, isRoot = false) {
  if (!isRoot && (isFunctionLikeNode(node) || ts.isClassStaticBlockDeclaration?.(node))) {
    return;
  }
  if (ts.isVariableDeclarationList(node) && isVarDeclarationList(node)) {
    for (const decl of node.declarations) {
      for (const name of collectBindingNames(decl.name)) {
        fnScope.declare(name);
      }
    }
  }
  ts.forEachChild(node, (child) => hoistVarDeclarations(child, fnScope, false));
}

function predeclareStatements(statements, scope) {
  if (!statements) return;
  for (const stmt of statements) {
    if (ts.isVariableStatement(stmt) && !isVarDeclarationList(stmt.declarationList)) {
      for (const decl of stmt.declarationList.declarations) {
        for (const name of collectBindingNames(decl.name)) {
          scope.declare(name);
        }
      }
    } else if (ts.isFunctionDeclaration(stmt) && stmt.name) {
      scope.declare(stmt.name.text);
    } else if (ts.isClassDeclaration(stmt) && stmt.name) {
      scope.declare(stmt.name.text);
    }
  }
}

function buildScopeTree(sf, rootScope) {
  const nodeToScope = new WeakMap();
  const constPaths = new Map();
  const honoTypedNames = new Set();
  const honoHandlerTypeNames = new Set();
  const honoFactoryHelperNames = new Set();
  const honoCreateFactoryNames = new Set();
  const honoFactoryInstanceBindings = new Set();

  for (const stmt of sf.statements) {
    if (
      ts.isImportDeclaration(stmt) &&
      ts.isStringLiteral(stmt.moduleSpecifier) &&
      stmt.importClause?.namedBindings &&
      ts.isNamedImports(stmt.importClause.namedBindings)
    ) {
      if (stmt.moduleSpecifier.text === 'hono') {
        for (const el of stmt.importClause.namedBindings.elements) {
          const orig = (el.propertyName ?? el.name).text;
          if (orig === 'Handler' || orig === 'MiddlewareHandler') {
            honoHandlerTypeNames.add(el.name.text);
          }
        }
      } else if (stmt.moduleSpecifier.text === 'hono/factory' && !stmt.importClause.isTypeOnly) {
        for (const el of stmt.importClause.namedBindings.elements) {
          if (el.isTypeOnly) continue;
          const orig = (el.propertyName ?? el.name).text;
          if (orig === 'createMiddleware' || orig === 'createHandlers') {
            honoFactoryHelperNames.add(el.name.text);
          } else if (orig === 'createFactory') {
            honoCreateFactoryNames.add(el.name.text);
          }
        }
      }
    }
  }

  const isUnshadowedRootName = (scope, name, allowedNames) => {
    if (!allowedNames.has(name)) return false;
    let cur = scope;
    while (cur && cur.parent) {
      if (cur.getOwn(name)) return false;
      cur = cur.parent;
    }
    return true;
  };

  const isHonoFactoryCall = (callNode, scope) => {
    if (!ts.isCallExpression(callNode)) return false;
    const callee = unwrapExprKeepAwait(callNode.expression);
    if (ts.isIdentifier(callee) && isUnshadowedRootName(scope, callee.text, honoFactoryHelperNames)) {
      return true;
    }
    if (ts.isPropertyAccessExpression(callee) || ts.isElementAccessExpression(callee)) {
      const methodName = ts.isPropertyAccessExpression(callee)
        ? callee.name.text
        : (callee.argumentExpression && ts.isStringLiteralLike(unwrapExprKeepAwait(callee.argumentExpression))
            ? unwrapExprKeepAwait(callee.argumentExpression).text
            : null);
      if (methodName !== 'createMiddleware' && methodName !== 'createHandlers') return false;
      const base = unwrapExprKeepAwait(callee.expression);
      if (ts.isIdentifier(base)) {
        const b = scope.resolve(base.text);
        return Boolean(b && honoFactoryInstanceBindings.has(b));
      }
      if (
        ts.isCallExpression(base) &&
        ts.isIdentifier(base.expression) &&
        isUnshadowedRootName(scope, base.expression.text, honoCreateFactoryNames)
      ) {
        return true;
      }
    }
    return false;
  };

  const typeHasAnyName = (typeNode, names) => {
    if (!typeNode || names.size === 0) return false;
    if (ts.isTypeReferenceNode(typeNode) && ts.isIdentifier(typeNode.typeName) && names.has(typeNode.typeName.text)) {
      return true;
    }
    let hit = false;
    ts.forEachChild(typeNode, (child) => {
      if (!hit && typeHasAnyName(child, names)) hit = true;
    });
    return hit;
  };

  const typeHasHono = (typeNode) => {
    if (!typeNode) return false;
    if (ts.isTypeReferenceNode(typeNode) && ts.isIdentifier(typeNode.typeName) && typeNode.typeName.text === 'Hono') {
      return true;
    }
    let hit = false;
    ts.forEachChild(typeNode, (child) => {
      if (!hit && typeHasHono(child)) hit = true;
    });
    return hit;
  };
  const collectPaths = (node) => {
    if (ts.isParameter(node) && ts.isIdentifier(node.name) && typeHasHono(node.type)) {
      honoTypedNames.add(node.name.text);
    }
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name)) {
      if (typeHasHono(node.type)) honoTypedNames.add(node.name.text);
      if (node.initializer) {
        const init = unwrapExprKeepAwait(node.initializer);
        if (ts.isNewExpression(init) && ts.isIdentifier(init.expression) && init.expression.text === 'Hono') {
          honoTypedNames.add(node.name.text);
        } else if (ts.isStringLiteralLike(init) && (init.text.startsWith('/') || init.text === '*')) {
          constPaths.set(node.name.text, init.text);
        }
      }
    }
    ts.forEachChild(node, collectPaths);
  };
  collectPaths(sf);

  const bindingToFnNodes = new Map(); // binding -> fnNode candidates (populated in walk)
  const bindingToPropFns = new Map(); // binding -> Map<propName, fnNode[]>
  const routeHandlerRefs = []; // { binding, ctxParamIndex }
  const routeMemberRefs = []; // { binding, propName, ctxParamIndex }
  const routeFactoryRefs = []; // { binding, ctxParamIndex }
  const typedHandlerFns = []; // fnNode whose param 0 is a Hono Context via Handler/MiddlewareHandler type
  const typedHandlerFactoryFns = []; // factory fnNode returning Handler/MiddlewareHandler

  const recordPropFn = (objBinding, propName, fnNode) => {
    if (!objBinding || !propName) return;
    let propMap = bindingToPropFns.get(objBinding);
    if (!propMap) { propMap = new Map(); bindingToPropFns.set(objBinding, propMap); }
    let list = propMap.get(propName);
    if (!list) { list = []; propMap.set(propName, list); }
    list.push(fnNode);
  };

  const walk = (node, scope) => {
    let nextScope = scope;

    if (node === sf) {
      nodeToScope.set(node, rootScope);
      predeclareStatements(sf.statements, rootScope);
      hoistVarDeclarations(sf, rootScope, true);
      ts.forEachChild(node, (child) => walk(child, rootScope));
      return;
    }

    if (isBlockLikeNode(node)) {
      nextScope = new Scope(scope, false);
      predeclareStatements(node.statements, nextScope);
    } else if (isLoopNode(node)) {
      nextScope = new Scope(scope, false);
      if (
        node.initializer &&
        ts.isVariableDeclarationList(node.initializer) &&
        !isVarDeclarationList(node.initializer)
      ) {
        for (const decl of node.initializer.declarations) {
          for (const name of collectBindingNames(decl.name)) {
            nextScope.declare(name);
          }
        }
      }
    } else if (ts.isCatchClause(node)) {
      nextScope = new Scope(scope, false);
      if (node.variableDeclaration) {
        for (const name of collectBindingNames(node.variableDeclaration.name)) {
          nextScope.declare(name);
        }
      }
    } else if (isFunctionLikeNode(node)) {
      nextScope = new Scope(scope, true);
      for (const param of node.parameters) {
        for (const name of collectBindingNames(param.name)) {
          nextScope.declare(name);
        }
      }
      const ctxIdx = getHonoRouteCallbackCtxIndex(node, constPaths, honoTypedNames);
      if (ctxIdx >= 0) {
        const paramName = node.parameters[ctxIdx].name;
        if (ts.isIdentifier(paramName)) {
          nextScope.getOwn(paramName.text).isHonoCtx = true;
        } else if (ts.isObjectBindingPattern(paramName)) {
          for (const el of paramName.elements) {
            if (
              !el.initializer &&
              !el.dotDotDotToken &&
              getBindingPropName(el) === 'req' &&
              ts.isIdentifier(el.name)
            ) {
              const reqBinding = nextScope.getOwn(el.name.text);
              if (reqBinding && !reqBinding.isHonoReqTainted) reqBinding.isHonoReq = true;
            }
          }
        }
      }
      if (honoHandlerTypeNames.size > 0) {
        if (
          (ts.isArrowFunction(node) || ts.isFunctionExpression(node)) &&
          node.parent &&
          ts.isVariableDeclaration(node.parent) &&
          typeHasAnyName(node.parent.type, honoHandlerTypeNames)
        ) {
          typedHandlerFns.push(node);
        } else if (typeHasAnyName(node.type, honoHandlerTypeNames)) {
          typedHandlerFactoryFns.push(node);
        }
      }
      if (node.body) {
        hoistVarDeclarations(node.body, nextScope, true);
      }

      // Record named handler / factory / callback declarations.
      if (ts.isFunctionDeclaration(node) && node.name) {
        const b = scope.resolve(node.name.text);
        if (b) {
          let list = bindingToFnNodes.get(b);
          if (!list) { list = []; bindingToFnNodes.set(b, list); }
          list.push(node);
        }
      } else if (
        (ts.isArrowFunction(node) || ts.isFunctionExpression(node)) &&
        node.parent &&
        ts.isVariableDeclaration(node.parent) &&
        ts.isIdentifier(node.parent.name)
      ) {
        const targetScope = getDeclarationTargetScope(node.parent, scope);
        const b = targetScope.resolve(node.parent.name.text);
        if (b) {
          let list = bindingToFnNodes.get(b);
          if (!list) { list = []; bindingToFnNodes.set(b, list); }
          list.push(node);
        }
      } else if (
        (ts.isArrowFunction(node) || ts.isFunctionExpression(node)) &&
        node.parent &&
        ts.isPropertyAssignment(node.parent) &&
        node.parent.parent &&
        ts.isObjectLiteralExpression(node.parent.parent) &&
        node.parent.parent.parent &&
        ts.isVariableDeclaration(node.parent.parent.parent) &&
        ts.isIdentifier(node.parent.parent.parent.name)
      ) {
        const varDecl = node.parent.parent.parent;
        const propName = getObjectPropKeyName(node.parent);
        const targetScope = getDeclarationTargetScope(varDecl, scope);
        recordPropFn(targetScope.resolve(varDecl.name.text), propName, node);
      } else if (
        ts.isMethodDeclaration(node) &&
        node.parent &&
        ts.isObjectLiteralExpression(node.parent) &&
        node.parent.parent &&
        ts.isVariableDeclaration(node.parent.parent) &&
        ts.isIdentifier(node.parent.parent.name) &&
        (ts.isIdentifier(node.name) || ts.isStringLiteralLike(node.name))
      ) {
        const varDecl = node.parent.parent;
        const targetScope = getDeclarationTargetScope(varDecl, scope);
        recordPropFn(targetScope.resolve(varDecl.name.text), node.name.text, node);
      }

      nodeToScope.set(node, nextScope);
      // Computed method/accessor names evaluate in the ENCLOSING class scope,
      // not inside the method's parameter scope.
      const hasOuterComputedName =
        (ts.isMethodDeclaration(node) ||
          ts.isGetAccessorDeclaration(node) ||
          ts.isSetAccessorDeclaration(node)) &&
        node.name &&
        ts.isComputedPropertyName(node.name);
      ts.forEachChild(node, (child) => {
        if (hasOuterComputedName && child === node.name) {
          walk(child, scope);
        } else {
          walk(child, nextScope);
        }
      });
      return;
    }

    if (
      honoCreateFactoryNames.size > 0 &&
      ts.isVariableDeclaration(node) &&
      ts.isIdentifier(node.name) &&
      node.initializer
    ) {
      const init = unwrapExprKeepAwait(node.initializer);
      if (
        ts.isCallExpression(init) &&
        ts.isIdentifier(init.expression) &&
        isUnshadowedRootName(nextScope, init.expression.text, honoCreateFactoryNames)
      ) {
        const targetScope = getDeclarationTargetScope(node, nextScope);
        const b = targetScope.getOwn(node.name.text) ?? targetScope.declare(node.name.text);
        honoFactoryInstanceBindings.add(b);
      }
    }

    if (ts.isCallExpression(node)) {
      const handlerInfo =
        getHonoRouteHandlerInfo(node, constPaths, honoTypedNames) ??
        (isHonoFactoryCall(node, nextScope) ? { args: node.arguments, ctxParamIndex: 0 } : null);
      if (handlerInfo) {
        for (const arg of handlerInfo.args) {
          const inner = unwrapExprKeepAwait(arg);
          if (ts.isArrowFunction(inner) || ts.isFunctionExpression(inner)) {
            if (isHonoFactoryCall(node, nextScope)) {
              typedHandlerFns.push(inner);
            }
          } else if (ts.isIdentifier(inner)) {
            const b = nextScope.resolve(inner.text);
            if (b) routeHandlerRefs.push({ binding: b, ctxParamIndex: handlerInfo.ctxParamIndex });
          } else if (
            (ts.isPropertyAccessExpression(inner) || ts.isElementAccessExpression(inner)) &&
            ts.isIdentifier(unwrapExprKeepAwait(inner.expression))
          ) {
            const base = unwrapExprKeepAwait(inner.expression);
            const propName = ts.isPropertyAccessExpression(inner)
              ? inner.name.text
              : (inner.argumentExpression && ts.isStringLiteralLike(unwrapExprKeepAwait(inner.argumentExpression))
                  ? unwrapExprKeepAwait(inner.argumentExpression).text
                  : null);
            const b = propName ? nextScope.resolve(base.text) : null;
            if (b && propName) {
              routeMemberRefs.push({ binding: b, propName, ctxParamIndex: handlerInfo.ctxParamIndex });
            }
          } else if (ts.isCallExpression(inner) && ts.isIdentifier(inner.expression)) {
            const fb = nextScope.resolve(inner.expression.text);
            if (fb) routeFactoryRefs.push({ binding: fb, ctxParamIndex: handlerInfo.ctxParamIndex });
          }
        }
      }
    }

    nodeToScope.set(node, nextScope);
    ts.forEachChild(node, (child) => walk(child, nextScope));
  };

  walk(sf, rootScope);

  const applyHonoCtxParam = (fnNode, fnScope, ctxParamIndex) => {
    if (!fnScope || fnNode.parameters.length <= ctxParamIndex) return;
    const paramName = fnNode.parameters[ctxParamIndex].name;
    if (ts.isIdentifier(paramName)) {
      const paramBinding = fnScope.getOwn(paramName.text);
      if (paramBinding) paramBinding.isHonoCtx = true;
    } else if (ts.isObjectBindingPattern(paramName)) {
      for (const el of paramName.elements) {
        if (
          !el.initializer &&
          !el.dotDotDotToken &&
          getBindingPropName(el) === 'req' &&
          ts.isIdentifier(el.name)
        ) {
          const reqBinding = fnScope.getOwn(el.name.text);
          if (reqBinding && !reqBinding.isHonoReqTainted) reqBinding.isHonoReq = true;
        }
      }
    }
  };

  const markFnCtxParam = (fnNode, ctxParamIndex) => {
    applyHonoCtxParam(fnNode, nodeToScope.get(fnNode), ctxParamIndex);
  };

  for (const ref of routeHandlerRefs) {
    const fnNodes = bindingToFnNodes.get(ref.binding);
    if (!fnNodes) continue;
    for (const fnNode of fnNodes) markFnCtxParam(fnNode, ref.ctxParamIndex);
  }

  for (const ref of routeMemberRefs) {
    const fnNodes = bindingToPropFns.get(ref.binding)?.get(ref.propName);
    if (!fnNodes) continue;
    for (const fnNode of fnNodes) markFnCtxParam(fnNode, ref.ctxParamIndex);
  }

  for (const ref of routeFactoryRefs) {
    const factoryFns = bindingToFnNodes.get(ref.binding);
    if (!factoryFns) continue;
    for (const factoryFn of factoryFns) {
      for (const returnedHandler of getDirectlyReturnedFunctions(factoryFn)) {
        markFnCtxParam(returnedHandler, ref.ctxParamIndex);
      }
    }
  }

  for (const fnNode of typedHandlerFns) {
    markFnCtxParam(fnNode, 0);
  }
  for (const factoryFn of typedHandlerFactoryFns) {
    for (const returnedHandler of getDirectlyReturnedFunctions(factoryFn)) {
      markFnCtxParam(returnedHandler, 0);
    }
  }

  return { nodeToScope, bindingToFnNodes };
}

function getPropertyMethodNames(expr, scope) {
  if (ts.isPropertyAccessExpression(expr)) {
    return [expr.name.text];
  }
  if (ts.isElementAccessExpression(expr) && expr.argumentExpression) {
    const arg = unwrapExprKeepAwait(expr.argumentExpression);
    if (ts.isStringLiteralLike(arg)) {
      return [arg.text];
    }
    if (ts.isIdentifier(arg)) {
      const b = scope.resolve(arg.text);
      if (b && b.constStrings.size > 0) return [...b.constStrings];
    }
  }
  return [];
}

function getSinglePropertyName(expr, scope) {
  const names = getPropertyMethodNames(expr, scope);
  return names.length === 1 ? names[0] : null;
}

function getDynamicImportModules(expr, scope) {
  const inner = unwrapExpr(expr);
  if (!inner || !ts.isCallExpression(inner)) return [];
  if (inner.expression.kind !== ts.SyntaxKind.ImportKeyword) return [];
  const arg0 = inner.arguments[0];
  if (!arg0) return [];
  const argInner = unwrapExprKeepAwait(arg0);
  if (ts.isStringLiteralLike(argInner)) return [argInner.text];
  if (ts.isIdentifier(argInner)) {
    const b = scope.resolve(argInner.text);
    if (b && b.constStrings.size > 0) return [...b.constStrings];
  }
  return [];
}

function isSchemaReceiver(expr, scope) {
  const inner = unwrapExprKeepAwait(expr);
  if (!inner) return false;
  if (ts.isIdentifier(inner)) {
    return Boolean(scope.resolve(inner.text)?.isSchema);
  }
  if (getPropertyMethodNames(inner, scope).includes('schema')) return true;
  if (ts.isCallExpression(inner)) {
    const callee = unwrapExprKeepAwait(inner.expression);
    if (ts.isPropertyAccessExpression(callee) || ts.isElementAccessExpression(callee)) {
      if (
        getPropertyMethodNames(callee, scope).includes('withSchema') &&
        isSchemaReceiver(callee.expression, scope)
      ) {
        return true;
      }
    }
  }
  return false;
}

function isFsNamespaceExpr(expr, scope) {
  const inner = unwrapExpr(expr);
  if (!inner) return false;
  if (ts.isIdentifier(inner) && scope.resolve(inner.text)?.isFsNs) return true;
  if (
    (ts.isPropertyAccessExpression(inner) || ts.isElementAccessExpression(inner)) &&
    getPropertyMethodNames(inner, scope).includes('default')
  ) {
    return isFsNamespaceExpr(inner.expression, scope);
  }
  const mods = getDynamicImportModules(expr, scope);
  return mods.some((m) => FS_MODULES.has(m) && !FS_PROMISE_MODULES.has(m));
}

function isFsPromisesExpr(expr, scope) {
  const inner = unwrapExpr(expr);
  if (!inner) return false;
  if (ts.isIdentifier(inner) && scope.resolve(inner.text)?.isFsPromises) return true;
  if (ts.isPropertyAccessExpression(inner) || ts.isElementAccessExpression(inner)) {
    const props = getPropertyMethodNames(inner, scope);
    if (props.includes('promises') && isFsNamespaceExpr(inner.expression, scope)) {
      return true;
    }
    if (props.includes('default') && isFsPromisesExpr(inner.expression, scope)) {
      return true;
    }
  }
  const mods = getDynamicImportModules(expr, scope);
  return mods.some((m) => FS_PROMISE_MODULES.has(m));
}

function isFsReceiver(expr, scope) {
  return isFsNamespaceExpr(expr, scope) || isFsPromisesExpr(expr, scope);
}

function isKyselyNsExpr(expr, scope) {
  const inner = unwrapExpr(expr);
  if (!inner) return false;
  if (ts.isIdentifier(inner) && scope.resolve(inner.text)?.isKyselyNs) return true;
  if (
    (ts.isPropertyAccessExpression(inner) || ts.isElementAccessExpression(inner)) &&
    getPropertyMethodNames(inner, scope).includes('default')
  ) {
    return isKyselyNsExpr(inner.expression, scope);
  }
  return getDynamicImportModules(expr, scope).includes('kysely');
}

function isKyselySqlExpr(expr, scope) {
  const inner = unwrapExprKeepAwait(expr);
  if (!inner) return false;
  if (ts.isIdentifier(inner)) {
    const b = scope.resolve(inner.text);
    if (b) return Boolean(b.isSql);
    return inner.text === 'sql';
  }
  if (
    (ts.isPropertyAccessExpression(inner) || ts.isElementAccessExpression(inner)) &&
    getPropertyMethodNames(inner, scope).includes('sql')
  ) {
    return isKyselyNsExpr(inner.expression, scope);
  }
  return false;
}

function isPgNsExpr(expr, scope) {
  const inner = unwrapExpr(expr);
  if (!inner) return false;
  if (ts.isIdentifier(inner) && scope.resolve(inner.text)?.isPgNs) return true;
  return getDynamicImportModules(expr, scope).includes('pg');
}

function isHonoReqExpr(exprNode, scope) {
  if (!exprNode) return false;
  const inner = unwrapExprKeepAwait(exprNode);
  if (!inner) return false;
  if (ts.isIdentifier(inner)) {
    const b = scope.resolve(inner.text);
    return Boolean(b && b.isHonoReq && !b.isHonoReqTainted);
  }
  if (
    (ts.isPropertyAccessExpression(inner) || ts.isElementAccessExpression(inner)) &&
    getPropertyMethodNames(inner, scope).includes('req')
  ) {
    const base = unwrapExprKeepAwait(inner.expression);
    if (base && ts.isIdentifier(base)) {
      return Boolean(scope.resolve(base.text)?.isHonoCtx);
    }
  }
  return false;
}

function isHonoReqQueryReceiver(recv, scope) {
  return isHonoReqExpr(recv, scope);
}

function collectWriteBuilders(expr, scope, sf, out = new Set()) {
  const inner = unwrapExprKeepAwait(expr);
  if (!inner) return out;
  if (ts.isIdentifier(inner)) {
    const b = scope.resolve(inner.text);
    if (b) {
      for (const t of b.writeBuilders) out.add(t);
    }
    return out;
  }
  if (ts.isConditionalExpression(inner)) {
    collectWriteBuilders(inner.whenTrue, scope, sf, out);
    collectWriteBuilders(inner.whenFalse, scope, sf, out);
    return out;
  }
  if (
    ts.isBinaryExpression(inner) &&
    (inner.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken ||
      inner.operatorToken.kind === ts.SyntaxKind.BarBarToken ||
      inner.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken)
  ) {
    collectWriteBuilders(inner.left, scope, sf, out);
    collectWriteBuilders(inner.right, scope, sf, out);
    return out;
  }
  if (ts.isPropertyAccessExpression(inner) || ts.isElementAccessExpression(inner)) {
    const baseInner = unwrapExprKeepAwait(inner.expression);
    const propNames = getPropertyMethodNames(inner, scope);
    if (propNames.length > 0) {
      if (ts.isIdentifier(baseInner)) {
        const b = scope.resolve(baseInner.text);
        if (b && b.objectPropWriteBuilders.size > 0) {
          for (const propName of propNames) {
            const tables = b.objectPropWriteBuilders.get(propName);
            if (tables) {
              for (const t of tables) out.add(t);
            }
          }
          if (out.size > 0) return out;
        }
      } else if (ts.isObjectLiteralExpression(baseInner)) {
        for (const propName of propNames) {
          const propExpr = getObjectLiteralPropExpr(baseInner, propName);
          if (propExpr) collectWriteBuilders(propExpr, scope, sf, out);
        }
        if (out.size > 0) return out;
      }
    }
    if (ts.isElementAccessExpression(inner)) {
      for (const t of getIterableWriteBuilders(inner.expression, scope, sf)) out.add(t);
      return out;
    }
  }
  if (ts.isCallExpression(inner)) {
    const callee = unwrapExprKeepAwait(inner.expression);
    if (ts.isPropertyAccessExpression(callee) || ts.isElementAccessExpression(callee)) {
      const methods = getPropertyMethodNames(callee, scope);
      for (const m of methods) {
        if (DB_WRITE_METHODS.has(m)) {
          const arg0 = inner.arguments[0];
          out.add(arg0 ? arg0.getText(sf).replace(/^['"]|['"]$/g, '') : '<unknown>');
        }
      }
      if (methods.some((m) => KYSELY_EXECUTE_METHODS.has(m))) {
        return out;
      }
      collectWriteBuilders(callee.expression, scope, sf, out);
    }
  }
  return out;
}

function getRootWriteBuilderVar(expr, scope) {
  const inner = unwrapExprKeepAwait(expr);
  if (!inner) return null;
  if (ts.isIdentifier(inner)) {
    const b = scope.resolve(inner.text);
    if (b && b.writeBuilders.size > 0) {
      return { name: inner.text, table: [...b.writeBuilders].sort().join('|') };
    }
    return null;
  }
  if (ts.isConditionalExpression(inner)) {
    const left = getRootWriteBuilderVar(inner.whenTrue, scope);
    const right = getRootWriteBuilderVar(inner.whenFalse, scope);
    if (left && right) {
      const names = [...new Set([left.name, right.name])].sort().join('|');
      const tables = [...new Set([...left.table.split('|'), ...right.table.split('|')])].sort().join('|');
      return { name: names, table: tables };
    }
    return left ?? right;
  }
  if (
    ts.isBinaryExpression(inner) &&
    (inner.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken ||
      inner.operatorToken.kind === ts.SyntaxKind.BarBarToken ||
      inner.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken)
  ) {
    const left = getRootWriteBuilderVar(inner.left, scope);
    const right = getRootWriteBuilderVar(inner.right, scope);
    if (left && right) {
      const names = [...new Set([left.name, right.name])].sort().join('|');
      const tables = [...new Set([...left.table.split('|'), ...right.table.split('|')])].sort().join('|');
      return { name: names, table: tables };
    }
    return left ?? right;
  }
  if (ts.isPropertyAccessExpression(inner) || ts.isElementAccessExpression(inner)) {
    const baseInner = unwrapExprKeepAwait(inner.expression);
    const propNames = getPropertyMethodNames(inner, scope);
    if (propNames.length > 0) {
      if (ts.isIdentifier(baseInner)) {
        const b = scope.resolve(baseInner.text);
        if (b && b.objectPropWriteBuilders.size > 0) {
          const tables = new Set();
          const matchedProps = [];
          for (const propName of propNames) {
            const found = b.objectPropWriteBuilders.get(propName);
            if (found && found.size > 0) {
              matchedProps.push(propName);
              for (const t of found) tables.add(t);
            }
          }
          if (tables.size > 0) {
            return {
              name: `${baseInner.text}.${matchedProps.sort().join('|')}`,
              table: [...tables].sort().join('|'),
            };
          }
        }
      } else if (ts.isObjectLiteralExpression(baseInner)) {
        const tables = new Set();
        const matchedProps = [];
        for (const propName of propNames) {
          const propExpr = getObjectLiteralPropExpr(baseInner, propName);
          if (!propExpr) continue;
          const info = getRootWriteBuilderVar(propExpr, scope);
          if (info) {
            matchedProps.push(propName);
            for (const t of info.table.split('|')) tables.add(t);
          }
        }
        if (tables.size > 0) {
          return {
            name: `{}.${matchedProps.sort().join('|')}`,
            table: [...tables].sort().join('|'),
          };
        }
      }
    }
    if (ts.isElementAccessExpression(inner)) {
      if (ts.isIdentifier(baseInner)) {
        const b = scope.resolve(baseInner.text);
        if (b && b.arrayElemWriteBuilders.size > 0) {
          return { name: `${baseInner.text}[]`, table: [...b.arrayElemWriteBuilders].sort().join('|') };
        }
      }
      return null;
    }
  }
  if (ts.isCallExpression(inner)) {
    const callee = unwrapExprKeepAwait(inner.expression);
    if (ts.isPropertyAccessExpression(callee) || ts.isElementAccessExpression(callee)) {
      return getRootWriteBuilderVar(callee.expression, scope);
    }
  }
  return null;
}

function isOutermostWriteBuilderCall(callNode, scope) {
  let cur = callNode;
  while (cur.parent) {
    const p = cur.parent;
    if (
      (ts.isParenthesizedExpression(p) ||
        ts.isAsExpression(p) ||
        ts.isNonNullExpression(p) ||
        ts.isSatisfiesExpression(p) ||
        ts.isTypeAssertionExpression(p)) &&
      p.expression === cur
    ) {
      cur = p;
      continue;
    }
    if (
      (ts.isPropertyAccessExpression(p) || ts.isElementAccessExpression(p)) &&
      p.expression === cur &&
      p.parent &&
      ts.isCallExpression(p.parent) &&
      p.parent.expression === p
    ) {
      const nextMethods = getPropertyMethodNames(p, scope);
      if (nextMethods.some((m) => PROMISE_CHAIN_METHODS.has(m))) {
        return true;
      }
      return false;
    }
    break;
  }
  return true;
}

function isReadOnlyOpenFlagExpr(flagArg, args) {
  if (args && args.slice(0, 2).some((a) => ts.isSpreadElement(a))) return false;
  if (!flagArg) return true;
  const inner = unwrapExprKeepAwait(flagArg);
  if (ts.isStringLiteralLike(inner)) {
    return READ_ONLY_OPEN_FLAGS.has(inner.text);
  }
  if (ts.isIdentifier(inner) && (inner.text === 'O_RDONLY' || inner.text === 'undefined')) return true;
  if (ts.isPropertyAccessExpression(inner) && inner.name.text === 'O_RDONLY') return true;
  if (ts.isArrowFunction(inner) || ts.isFunctionExpression(inner)) return true;
  return false;
}

function getEnclosingRouteOrFn(node, sf) {
  let cur = node.parent;
  while (cur) {
    if (ts.isCallExpression(cur) && ts.isPropertyAccessExpression(cur.expression)) {
      const m = cur.expression.name.text.toLowerCase();
      if (HTTP_ROUTE_METHODS.has(m) && cur.arguments.length >= 2 && ts.isStringLiteralLike(cur.arguments[0])) {
        return `${m.toUpperCase()} ${cur.arguments[0].text}`;
      }
    }
    if (ts.isFunctionDeclaration(cur) && cur.name) {
      return `fn:${cur.name.text}`;
    }
    if (ts.isMethodDeclaration(cur) && cur.name) {
      return `method:${cur.name.getText(sf)}`;
    }
    if (
      ts.isVariableDeclaration(cur) &&
      ts.isIdentifier(cur.name) &&
      cur.initializer &&
      (ts.isArrowFunction(cur.initializer) || ts.isFunctionExpression(cur.initializer))
    ) {
      return `fn:${cur.name.text}`;
    }
    cur = cur.parent;
  }
  return '<top-level>';
}

function makeFinding(relPath, sf, node, kind, target, signatureNodeOverride, extraSigNode) {
  const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;
  const sigNode = signatureNodeOverride ?? getFullWriteExpressionNode(node);
  const shortRaw = node.getText(sf);
  return {
    relPath,
    line,
    scope: getEnclosingRouteOrFn(node, sf),
    kind,
    target,
    signature: computeNodeSignatureHash(sf, sigNode, extraSigNode),
    snippet: shortRaw.replace(/\s+/g, ' ').slice(0, 100),
  };
}

function getExtractedMethods(expr, scope) {
  const inner = unwrapExprKeepAwait(expr);
  if (!inner) return null;
  if (ts.isPropertyAccessExpression(inner) || ts.isElementAccessExpression(inner)) {
    const names = getPropertyMethodNames(inner, scope);
    if (names.length === 0) return null;
    const isFs = isFsReceiver(inner.expression, scope);
    const rootBuilder = getRootWriteBuilderVar(inner.expression, scope);
    const out = {
      fsWrites: [],
      fsOpens: [],
      storeWrites: [],
      dbWrites: [],
      builderExecutes: [],
    };
    for (const m of names) {
      if (isFs && FS_WRITE_METHODS.has(m)) out.fsWrites.push(m);
      if (isFs && FS_OPEN_METHODS.has(m)) out.fsOpens.push(m);
      if (STORE_WRITE_METHODS.has(m)) out.storeWrites.push(m);
      if (DB_WRITE_METHODS.has(m)) out.dbWrites.push(m);
      if (rootBuilder && KYSELY_EXECUTE_METHODS.has(m)) out.builderExecutes.push(m);
    }
    if (
      out.fsWrites.length ||
      out.fsOpens.length ||
      out.storeWrites.length ||
      out.dbWrites.length ||
      out.builderExecutes.length
    ) {
      return out;
    }
  }
  return null;
}

function computeExprBinding(exprNode, scope, sf) {
  const next = createEmptyBinding();
  if (!exprNode) return next;
  const init = unwrapExprKeepAwait(exprNode);

  if (ts.isStringLiteralLike(init)) {
    next.constStrings.add(init.text);
    return next;
  }

  if (ts.isIdentifier(init)) {
    const src = scope.resolve(init.text);
    if (src) mergeBindingProvenance(next, src);
    return next;
  }

  if (ts.isConditionalExpression(init)) {
    mergeBindingProvenance(next, computeExprBinding(init.whenTrue, scope, sf));
    mergeBindingProvenance(next, computeExprBinding(init.whenFalse, scope, sf));
    addAllToSet(next.arrayElemWriteBuilders, getIterableWriteBuilders(init, scope, sf));
    return next;
  }

  if (
    ts.isBinaryExpression(init) &&
    (init.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken ||
      init.operatorToken.kind === ts.SyntaxKind.BarBarToken ||
      init.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken)
  ) {
    mergeBindingProvenance(next, computeExprBinding(init.left, scope, sf));
    mergeBindingProvenance(next, computeExprBinding(init.right, scope, sf));
    addAllToSet(next.arrayElemWriteBuilders, getIterableWriteBuilders(init, scope, sf));
    return next;
  }

  if (ts.isObjectLiteralExpression(init)) {
    for (const prop of init.properties) {
      if (ts.isSpreadAssignment(prop)) {
        const spreadBinding = computeExprBinding(prop.expression, scope, sf);
        mergeObjectPropWriteBuilders(next.objectPropWriteBuilders, spreadBinding.objectPropWriteBuilders);
        continue;
      }
      const key = getObjectPropKeyName(prop);
      const valExpr = ts.isPropertyAssignment(prop)
        ? prop.initializer
        : ts.isShorthandPropertyAssignment(prop)
          ? prop.name
          : null;
      if (!key || !valExpr) continue;
      const builders = collectWriteBuilders(valExpr, scope, sf);
      if (builders.size > 0) {
        let set = next.objectPropWriteBuilders.get(key);
        if (!set) {
          set = new Set();
          next.objectPropWriteBuilders.set(key, set);
        }
        addAllToSet(set, builders);
      }
    }
    return next;
  }

  if (ts.isAwaitExpression(init)) {
    const mods = getDynamicImportModules(init, scope);
    for (const m of mods) {
      if (FS_PROMISE_MODULES.has(m)) next.isFsPromises = true;
      else if (FS_MODULES.has(m)) next.isFsNs = true;
      else if (m === 'kysely') next.isKyselyNs = true;
      else if (m === 'pg') next.isPgNs = true;
    }
    if (mods.length > 0) return next;
  }

  if (isSchemaReceiver(init, scope)) next.isSchema = true;
  if (isKyselySqlExpr(init, scope)) next.isSql = true;
  if (
    (ts.isPropertyAccessExpression(init) || ts.isElementAccessExpression(init)) &&
    getPropertyMethodNames(init, scope).includes('raw') &&
    isKyselySqlExpr(init.expression, scope)
  ) {
    next.isSqlRaw = true;
  }
  if (isKyselyNsExpr(init, scope)) next.isKyselyNs = true;
  if (isFsPromisesExpr(init, scope)) next.isFsPromises = true;
  else if (isFsNamespaceExpr(init, scope)) next.isFsNs = true;
  if (isPgNsExpr(init, scope)) next.isPgNs = true;
  if (
    (ts.isPropertyAccessExpression(init) || ts.isElementAccessExpression(init)) &&
    isPgNsExpr(init.expression, scope) &&
    getPropertyMethodNames(init, scope).some((m) => PG_CLIENT_CLASSES.has(m))
  ) {
    next.isPgClient = true;
  }

  const extracted = getExtractedMethods(init, scope);
  if (extracted) {
    addAllToSet(next.fsNamedWrite, extracted.fsWrites);
    addAllToSet(next.fsNamedOpen, extracted.fsOpens);
    addAllToSet(next.storeNamedWrite, extracted.storeWrites);
    addAllToSet(next.dbNamedWrite, extracted.dbWrites);
    addAllToSet(next.builderNamedExecute, extracted.builderExecutes);
  }

  if (
    ts.isCallExpression(init) &&
    getPropertyMethodNames(init.expression, scope).includes('bind') &&
    (ts.isPropertyAccessExpression(init.expression) || ts.isElementAccessExpression(init.expression))
  ) {
    const boundTarget = unwrapExprKeepAwait(init.expression.expression);
    if (ts.isPropertyAccessExpression(boundTarget) || ts.isElementAccessExpression(boundTarget)) {
      const boundRecvIsFs = isFsReceiver(boundTarget.expression, scope);
      for (const boundMethod of getPropertyMethodNames(boundTarget, scope)) {
        if (boundMethod === 'executeQuery') {
          next.boundQueryKinds.add('executeQuery');
        } else if (boundMethod === 'query' && !isHonoReqQueryReceiver(boundTarget.expression, scope)) {
          next.boundQueryKinds.add('query');
        } else if (boundRecvIsFs && FS_WRITE_METHODS.has(boundMethod)) {
          next.fsNamedWrite.add(boundMethod);
        } else if (boundRecvIsFs && FS_OPEN_METHODS.has(boundMethod)) {
          next.fsNamedOpen.add(boundMethod);
        }
      }
    }
  }

  const builders = collectWriteBuilders(init, scope, sf);
  addAllToSet(next.writeBuilders, builders);
  addAllToSet(next.arrayElemWriteBuilders, getIterableWriteBuilders(init, scope, sf));

  return next;
}

const ARRAY_PRESERVING_METHODS = new Set([
  'filter',
  'slice',
  'flat',
  'reverse',
  'toReversed',
  'sort',
  'toSorted',
]);

function getIterableWriteBuilders(expr, scope, sf, seen = new Set()) {
  const inner = unwrapExprKeepAwait(expr);
  const out = new Set();
  if (!inner || seen.has(inner)) return out;
  seen.add(inner);

  if (ts.isArrayLiteralExpression(inner)) {
    for (const el of inner.elements) {
      if (ts.isSpreadElement(el)) {
        for (const t of getIterableWriteBuilders(el.expression, scope, sf, seen)) out.add(t);
        continue;
      }
      for (const t of collectWriteBuilders(el, scope, sf)) out.add(t);
    }
    return out;
  }
  if (ts.isConditionalExpression(inner)) {
    for (const t of getIterableWriteBuilders(inner.whenTrue, scope, sf, seen)) out.add(t);
    for (const t of getIterableWriteBuilders(inner.whenFalse, scope, sf, seen)) out.add(t);
    return out;
  }
  if (
    ts.isBinaryExpression(inner) &&
    (inner.operatorToken.kind === ts.SyntaxKind.BarBarToken ||
      inner.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken ||
      inner.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken)
  ) {
    for (const t of getIterableWriteBuilders(inner.left, scope, sf, seen)) out.add(t);
    for (const t of getIterableWriteBuilders(inner.right, scope, sf, seen)) out.add(t);
    return out;
  }
  if (ts.isCallExpression(inner)) {
    const callee = unwrapExprKeepAwait(inner.expression);
    if (ts.isPropertyAccessExpression(callee) || ts.isElementAccessExpression(callee)) {
      const methods = getPropertyMethodNames(callee, scope);
      if (methods.some((m) => ARRAY_PRESERVING_METHODS.has(m))) {
        return getIterableWriteBuilders(callee.expression, scope, sf, seen);
      }
      if (methods.includes('concat')) {
        for (const t of getIterableWriteBuilders(callee.expression, scope, sf, seen)) out.add(t);
        for (const arg of inner.arguments) {
          if (ts.isSpreadElement(arg)) {
            for (const t of getIterableWriteBuilders(arg.expression, scope, sf, seen)) out.add(t);
          } else {
            for (const t of getIterableWriteBuilders(arg, scope, sf, seen)) out.add(t);
            for (const t of collectWriteBuilders(arg, scope, sf)) out.add(t);
          }
        }
        return out;
      }
    }
  }
  if (ts.isIdentifier(inner)) {
    const b = scope.resolve(inner.text);
    if (b) {
      for (const t of b.arrayElemWriteBuilders) out.add(t);
    }
  }
  return out;
}

function getPatternSourceInfo(exprNode, scope) {
  if (!exprNode) return {};
  const inner = unwrapExprKeepAwait(exprNode);
  return {
    isFsNs: isFsNamespaceExpr(exprNode, scope),
    isFsPromises: isFsPromisesExpr(exprNode, scope),
    isKyselyNs: isKyselyNsExpr(exprNode, scope),
    isSql: isKyselySqlExpr(exprNode, scope),
    isPgNs: isPgNsExpr(exprNode, scope),
    isHonoCtx: Boolean(inner && ts.isIdentifier(inner) && scope.resolve(inner.text)?.isHonoCtx),
  };
}

function getObjectLiteralPropExpr(objLit, keyName) {
  for (const prop of objLit.properties) {
    if (ts.isPropertyAssignment(prop) && getObjectPropKeyName(prop) === keyName) {
      return prop.initializer;
    }
    if (ts.isShorthandPropertyAssignment(prop) && prop.name.text === keyName) {
      return prop.name;
    }
  }
  return null;
}

function propagatePatternToBindings(lhsNode, rhsNode, srcInfo, targetScope, sf, rhsScope = targetScope) {
  let changed = false;
  const rhsInner = rhsNode ? unwrapExprKeepAwait(rhsNode) : null;

  if (ts.isObjectBindingPattern(lhsNode) || ts.isObjectLiteralExpression(lhsNode)) {
    const elements = ts.isObjectBindingPattern(lhsNode) ? lhsNode.elements : lhsNode.properties;
    for (const el of elements) {
      let orig = null;
      let targetNode = null;
      if (ts.isBindingElement(el)) {
        orig = getBindingPropName(el);
        targetNode = el.name;
      } else if (ts.isPropertyAssignment(el)) {
        orig = getObjectPropKeyName(el);
        targetNode = el.initializer;
      } else if (ts.isShorthandPropertyAssignment(el)) {
        orig = el.name.text;
        targetNode = el.name;
      } else {
        continue;
      }

      const rhsPropExpr =
        orig && rhsInner && ts.isObjectLiteralExpression(rhsInner)
          ? getObjectLiteralPropExpr(rhsInner, orig)
          : null;

      if (ts.isIdentifier(targetNode)) {
        const b = ts.isBindingElement(el)
          ? (targetScope.getOwn(targetNode.text) ?? targetScope.declare(targetNode.text))
          : targetScope.resolve(targetNode.text);
        if (!b) continue;
        if (!ts.isBindingElement(el) && b.isHonoCtx) {
          b.isHonoCtx = false;
          changed = true;
        }
        const canBeHonoReq = !ts.isBindingElement(el) || (!el.initializer && !el.dotDotDotToken);
        if (orig === 'req' && srcInfo.isHonoCtx && canBeHonoReq) {
          if (!b.isHonoReqTainted && !b.isHonoReq) {
            b.isHonoReq = true;
            changed = true;
          }
        } else if (rhsPropExpr && isHonoReqExpr(rhsPropExpr, rhsScope) && canBeHonoReq) {
          if (!b.isHonoReqTainted && !b.isHonoReq) {
            b.isHonoReq = true;
            changed = true;
          }
        } else if (!(ts.isBindingElement(el) && srcInfo.isParamPattern)) {
          if (b.isHonoReq) { b.isHonoReq = false; changed = true; }
          if (!b.isHonoReqTainted) { b.isHonoReqTainted = true; changed = true; }
        }
        if (orig === 'schema' && !b.isSchema) { b.isSchema = true; changed = true; }
        if (orig === 'default') {
          if (srcInfo.isFsNs && !b.isFsNs) { b.isFsNs = true; changed = true; }
          if (srcInfo.isFsPromises && !b.isFsPromises) { b.isFsPromises = true; changed = true; }
          if (srcInfo.isKyselyNs && !b.isKyselyNs) { b.isKyselyNs = true; changed = true; }
          if (srcInfo.isPgNs && !b.isPgNs) { b.isPgNs = true; changed = true; }
        }
        if (srcInfo.isKyselyNs && orig === 'sql' && !b.isSql) { b.isSql = true; changed = true; }
        if (srcInfo.isSql && orig === 'raw' && !b.isSqlRaw) { b.isSqlRaw = true; changed = true; }
        if (srcInfo.isFsNs && orig === 'promises' && !b.isFsPromises) { b.isFsPromises = true; changed = true; }
        if (srcInfo.isFsNs || srcInfo.isFsPromises) {
          if (orig && FS_WRITE_METHODS.has(orig) && !b.fsNamedWrite.has(orig)) {
            b.fsNamedWrite.add(orig);
            changed = true;
          }
          if (orig && FS_OPEN_METHODS.has(orig) && !b.fsNamedOpen.has(orig)) {
            b.fsNamedOpen.add(orig);
            changed = true;
          }
        }
        if (srcInfo.isPgNs && orig && PG_CLIENT_CLASSES.has(orig) && !b.isPgClient) {
          b.isPgClient = true;
          changed = true;
        }
        if (orig && STORE_WRITE_METHODS.has(orig) && !b.storeNamedWrite.has(orig)) {
          b.storeNamedWrite.add(orig);
          changed = true;
        }
        if (orig && DB_WRITE_METHODS.has(orig) && !b.dbNamedWrite.has(orig)) {
          b.dbNamedWrite.add(orig);
          changed = true;
        }
        if (rhsPropExpr) {
          changed = mergeBindingProvenance(b, computeExprBinding(rhsPropExpr, rhsScope, sf)) || changed;
        } else if (orig && rhsInner) {
          let rhsPropBuilders = null;
          if (ts.isIdentifier(rhsInner)) {
            rhsPropBuilders = rhsScope.resolve(rhsInner.text)?.objectPropWriteBuilders.get(orig) ?? null;
          } else if (ts.isConditionalExpression(rhsInner) || ts.isBinaryExpression(rhsInner)) {
            rhsPropBuilders = computeExprBinding(rhsInner, rhsScope, sf).objectPropWriteBuilders.get(orig) ?? null;
          }
          if (rhsPropBuilders && rhsPropBuilders.size > 0) {
            changed = addAllToSet(b.writeBuilders, rhsPropBuilders) || changed;
          }
        }
      } else if (targetNode) {
        const nestedSrc =
          srcInfo.isFsNs && orig === 'promises'
            ? { isFsPromises: true }
            : orig === 'default'
              ? { ...srcInfo }
              : {};
        changed = propagatePatternToBindings(targetNode, rhsPropExpr, nestedSrc, targetScope, sf, rhsScope) || changed;
      }
    }
  } else if (ts.isArrayBindingPattern(lhsNode) || ts.isArrayLiteralExpression(lhsNode)) {
    const elems = lhsNode.elements;
    const rhsElems = rhsInner && ts.isArrayLiteralExpression(rhsInner) ? rhsInner.elements : [];
    for (let i = 0; i < elems.length; i += 1) {
      const el = elems[i];
      if (!el || ts.isOmittedExpression(el)) continue;
      const targetNode = ts.isBindingElement(el) ? el.name : el;
      const rhsEl = rhsElems[i] ?? null;
      if (ts.isIdentifier(targetNode)) {
        const b = ts.isBindingElement(el)
          ? (targetScope.getOwn(targetNode.text) ?? targetScope.declare(targetNode.text))
          : targetScope.resolve(targetNode.text);
        if (!b || !rhsEl) continue;
        if (!ts.isBindingElement(el) && b.isHonoCtx) {
          b.isHonoCtx = false;
          changed = true;
        }
        const canBeHonoReq = !ts.isBindingElement(el) || (!el.initializer && !el.dotDotDotToken);
        if (rhsEl && isHonoReqExpr(rhsEl, rhsScope) && canBeHonoReq) {
          if (!b.isHonoReqTainted && !b.isHonoReq) {
            b.isHonoReq = true;
            changed = true;
          }
        } else if (!(ts.isBindingElement(el) && srcInfo.isParamPattern)) {
          if (b.isHonoReq) { b.isHonoReq = false; changed = true; }
          if (!b.isHonoReqTainted) { b.isHonoReqTainted = true; changed = true; }
        }
        changed = mergeBindingProvenance(b, computeExprBinding(rhsEl, rhsScope, sf)) || changed;
      } else {
        changed = propagatePatternToBindings(targetNode, rhsEl, {}, targetScope, sf, rhsScope) || changed;
      }
    }
  }

  return changed;
}

function scanSingleFile(file) {
  const { relPath, sourceText } = file;
  const sf = ts.createSourceFile(relPath, sourceText, ts.ScriptTarget.ES2022, true, ts.ScriptKind.TS);
  const findings = [];
  const rootScope = new Scope(null, true);

  // Default ambient `sql` binding unless shadowed/imported locally.
  rootScope.declare('sql').isSql = true;

  // Pass 0: collect top-level imports into rootScope.
  for (const stmt of sf.statements) {
    if (!ts.isImportDeclaration(stmt) || !ts.isStringLiteral(stmt.moduleSpecifier)) continue;
    const mod = stmt.moduleSpecifier.text;
    const clause = stmt.importClause;
    if (!clause || clause.isTypeOnly) continue;

    if (mod === 'kysely') {
      if (clause.namedBindings) {
        if (ts.isNamespaceImport(clause.namedBindings)) {
          rootScope.declare(clause.namedBindings.name.text).isKyselyNs = true;
        } else if (ts.isNamedImports(clause.namedBindings)) {
          for (const el of clause.namedBindings.elements) {
            if (el.isTypeOnly) continue;
            const orig = (el.propertyName ?? el.name).text;
            if (orig === 'sql') {
              rootScope.declare(el.name.text).isSql = true;
            }
          }
        }
      }
    } else if (FS_MODULES.has(mod)) {
      const isPromisesMod = FS_PROMISE_MODULES.has(mod);
      if (clause.name) {
        const b = rootScope.declare(clause.name.text);
        if (isPromisesMod) b.isFsPromises = true;
        else b.isFsNs = true;
      }
      if (clause.namedBindings) {
        if (ts.isNamespaceImport(clause.namedBindings)) {
          const b = rootScope.declare(clause.namedBindings.name.text);
          if (isPromisesMod) b.isFsPromises = true;
          else b.isFsNs = true;
        } else if (ts.isNamedImports(clause.namedBindings)) {
          for (const el of clause.namedBindings.elements) {
            if (el.isTypeOnly) continue;
            const orig = (el.propertyName ?? el.name).text;
            if (!isPromisesMod && orig === 'promises') {
              rootScope.declare(el.name.text).isFsPromises = true;
            } else if (FS_WRITE_METHODS.has(orig)) {
              rootScope.declare(el.name.text).fsNamedWrite.add(orig);
              findings.push(makeFinding(relPath, sf, el, 'fs_write_import', `${mod}:${orig}`, el));
            } else if (FS_OPEN_METHODS.has(orig)) {
              rootScope.declare(el.name.text).fsNamedOpen.add(orig);
            }
          }
        }
      }
    } else if (mod === 'pg') {
      if (clause.name) {
        rootScope.declare(clause.name.text).isPgNs = true;
      }
      if (clause.namedBindings) {
        if (ts.isNamespaceImport(clause.namedBindings)) {
          rootScope.declare(clause.namedBindings.name.text).isPgNs = true;
        } else if (ts.isNamedImports(clause.namedBindings)) {
          for (const el of clause.namedBindings.elements) {
            if (el.isTypeOnly) continue;
            const orig = (el.propertyName ?? el.name).text;
            if (PG_CLIENT_CLASSES.has(orig)) {
              rootScope.declare(el.name.text).isPgClient = true;
              findings.push(makeFinding(relPath, sf, el, 'pg_direct_import', `pg:${orig}`, el));
            }
          }
        }
      }
    }
  }

  // Pass 1: build complete lexical scope tree with var hoisting & outer computed method names.
  const { nodeToScope, bindingToFnNodes } = buildScopeTree(sf, rootScope);

  // Pass 2 (Fixpoint): propagate sticky union provenance across declarations,
  // assignments, destructuring, dynamic imports, and control-flow branches.
  const propagateNode = (node) => {
    let changed = false;
    const scope = nodeToScope.get(node) ?? rootScope;

    if (isFunctionLikeNode(node)) {
      for (const param of node.parameters) {
        if (ts.isObjectBindingPattern(param.name) || ts.isArrayBindingPattern(param.name)) {
          changed = propagatePatternToBindings(param.name, null, { isParamPattern: true }, scope, sf) || changed;
        }
      }
    }

    if (ts.isForOfStatement(node)) {
      if (ts.isIdentifier(node.initializer)) {
        const b = scope.resolve(node.initializer.text);
        if (b) {
          if (b.isHonoCtx) { b.isHonoCtx = false; changed = true; }
          if (b.isHonoReq) { b.isHonoReq = false; changed = true; }
          if (!b.isHonoReqTainted) { b.isHonoReqTainted = true; changed = true; }
        }
      }
      const mergedBuilders = getIterableWriteBuilders(node.expression, scope, sf);
      if (mergedBuilders.size > 0) {
        if (ts.isVariableDeclarationList(node.initializer) && node.initializer.declarations.length === 1) {
          const decl = node.initializer.declarations[0];
          const declScope = getDeclarationTargetScope(decl, scope);
          if (ts.isIdentifier(decl.name)) {
            const b = declScope.getOwn(decl.name.text) ?? declScope.declare(decl.name.text);
            changed = addAllToSet(b.writeBuilders, mergedBuilders) || changed;
          }
        } else if (ts.isIdentifier(node.initializer)) {
          const b = scope.resolve(node.initializer.text);
          if (b) {
            changed = addAllToSet(b.writeBuilders, mergedBuilders) || changed;
          }
        }
      }
    }

    if (
      ts.isCallExpression(node) &&
      (ts.isPropertyAccessExpression(node.expression) || ts.isElementAccessExpression(node.expression)) &&
      node.arguments.length >= 1
    ) {
      const methods = getPropertyMethodNames(node.expression, scope);
      if (methods.some((m) => ARRAY_CALLBACK_METHODS.has(m))) {
        const elemBuilders = getIterableWriteBuilders(node.expression.expression, scope, sf);
        if (elemBuilders.size > 0) {
          const cb = unwrapExprKeepAwait(node.arguments[0]);
          if (
            (ts.isArrowFunction(cb) || ts.isFunctionExpression(cb)) &&
            cb.parameters.length >= 1 &&
            ts.isIdentifier(cb.parameters[0].name)
          ) {
            const cbScope = nodeToScope.get(cb);
            const paramB = cbScope?.getOwn(cb.parameters[0].name.text);
            if (paramB) {
              changed = addAllToSet(paramB.writeBuilders, elemBuilders) || changed;
            }
          } else if (ts.isIdentifier(cb)) {
            const cbBinding = scope.resolve(cb.text);
            const fnNodes = cbBinding ? bindingToFnNodes.get(cbBinding) : null;
            if (fnNodes) {
              for (const fnNode of fnNodes) {
                if (fnNode.parameters.length >= 1 && ts.isIdentifier(fnNode.parameters[0].name)) {
                  const fnScope = nodeToScope.get(fnNode);
                  const paramB = fnScope?.getOwn(fnNode.parameters[0].name.text);
                  if (paramB) {
                    changed = addAllToSet(paramB.writeBuilders, elemBuilders) || changed;
                  }
                }
              }
            }
          }
        }
      }
      if (methods.some((m) => ARRAY_MUTATE_METHODS.has(m))) {
        const recvInner = unwrapExprKeepAwait(node.expression.expression);
        if (ts.isIdentifier(recvInner)) {
          const recvB = scope.resolve(recvInner.text);
          if (recvB) {
            for (const arg of node.arguments) {
              if (ts.isSpreadElement(arg)) {
                changed = addAllToSet(recvB.arrayElemWriteBuilders, getIterableWriteBuilders(arg.expression, scope, sf)) || changed;
              } else {
                changed = addAllToSet(recvB.arrayElemWriteBuilders, collectWriteBuilders(arg, scope, sf)) || changed;
              }
            }
          }
        }
      }
    }

    if (ts.isVariableDeclaration(node) && node.initializer) {
      const targetScope = getDeclarationTargetScope(node, scope);
      if (ts.isIdentifier(node.name)) {
        const b = targetScope.getOwn(node.name.text) ?? targetScope.declare(node.name.text);
        if (isHonoReqExpr(node.initializer, scope)) {
          if (!b.isHonoReqTainted && !b.isHonoReq) {
            b.isHonoReq = true;
            changed = true;
          }
        } else {
          if (b.isHonoReq) { b.isHonoReq = false; changed = true; }
          if (!b.isHonoReqTainted) { b.isHonoReqTainted = true; changed = true; }
        }
        changed = mergeBindingProvenance(b, computeExprBinding(node.initializer, scope, sf)) || changed;
      } else {
        const srcInfo = getPatternSourceInfo(node.initializer, scope);
        changed = propagatePatternToBindings(node.name, node.initializer, srcInfo, targetScope, sf, scope) || changed;
      }
    } else if (
      ts.isBinaryExpression(node) &&
      node.operatorToken.kind === ts.SyntaxKind.EqualsToken
    ) {
      if (ts.isIdentifier(node.left)) {
        const targetBinding = scope.resolve(node.left.text);
        if (targetBinding) {
          if (targetBinding.isHonoCtx) {
            targetBinding.isHonoCtx = false;
            changed = true;
          }
          if (isHonoReqExpr(node.right, scope)) {
            if (!targetBinding.isHonoReqTainted && !targetBinding.isHonoReq) {
              targetBinding.isHonoReq = true;
              changed = true;
            }
          } else {
            if (targetBinding.isHonoReq) { targetBinding.isHonoReq = false; changed = true; }
            if (!targetBinding.isHonoReqTainted) { targetBinding.isHonoReqTainted = true; changed = true; }
          }
          changed = mergeBindingProvenance(targetBinding, computeExprBinding(node.right, scope, sf)) || changed;
        }
      } else if (
        ts.isObjectLiteralExpression(node.left) ||
        ts.isArrayLiteralExpression(node.left)
      ) {
        const srcInfo = getPatternSourceInfo(node.right, scope);
        changed = propagatePatternToBindings(node.left, node.right, srcInfo, scope, sf) || changed;
      }
    }

    ts.forEachChild(node, (child) => {
      changed = propagateNode(child) || changed;
    });
    return changed;
  };

  for (let iter = 0; iter < 6; iter += 1) {
    if (!propagateNode(sf)) break;
  }

  const checkRawQueryCall = (node, recvText) => {
    const arg0 = node.arguments[0];
    if (!arg0 || !ts.isStringLiteralLike(arg0) || isMutatingSqlText(arg0.text)) {
      const target =
        arg0 && ts.isStringLiteralLike(arg0)
          ? getSqlHead(arg0.text)
          : `${recvText}.query(<dynamic>)`;
      findings.push(makeFinding(relPath, sf, node, 'db_raw_query', target));
    }
  };

  const emitPatternFindings = (patternNode, srcInfo, srcLabel) => {
    if (!patternNode) return;
    if (ts.isObjectBindingPattern(patternNode)) {
      for (const el of patternNode.elements) {
        const orig = getBindingPropName(el);
        if (orig && FORBIDDEN_DESTRUCTURED_NAMES.has(orig)) {
          const kind = DB_WRITE_METHODS.has(orig)
            ? 'db_destructured_write'
            : 'store_destructured_write';
          findings.push(makeFinding(relPath, sf, el, kind, orig, el));
        }
        if (ts.isIdentifier(el.name)) {
          if ((srcInfo.isFsNs || srcInfo.isFsPromises) && orig && FS_WRITE_METHODS.has(orig)) {
            findings.push(makeFinding(relPath, sf, el, 'fs_write_import', `${srcLabel}:${orig}`, el));
          }
          if (srcInfo.isPgNs && orig && PG_CLIENT_CLASSES.has(orig)) {
            findings.push(makeFinding(relPath, sf, el, 'pg_direct_import', `${srcLabel}:${orig}`, el));
          }
        } else {
          const nestedSrc =
            srcInfo.isFsNs && orig === 'promises' ? { isFsPromises: true } : {};
          const nestedLabel =
            srcInfo.isFsNs && orig === 'promises' ? `${srcLabel}.promises` : srcLabel;
          emitPatternFindings(el.name, nestedSrc, nestedLabel);
        }
      }
    } else if (ts.isArrayBindingPattern(patternNode)) {
      for (const el of patternNode.elements) {
        if (ts.isBindingElement(el)) {
          emitPatternFindings(el.name, {}, srcLabel);
        }
      }
    }
  };

  // Pass 3: single detection pass using converged lexical bindings.
  const detect = (node) => {
    const scope = nodeToScope.get(node) ?? rootScope;

    if (isFunctionLikeNode(node)) {
      for (const param of node.parameters) {
        emitPatternFindings(param.name, {}, '<param>');
      }
    }

    if (ts.isVariableDeclaration(node) && node.initializer) {
      if (ts.isIdentifier(node.name)) {
        const extracted = getExtractedMethods(node.initializer, scope);
        if (extracted) {
          for (const m of extracted.fsWrites) {
            findings.push(makeFinding(relPath, sf, node.initializer, 'fs_write_import', `fs:${m}`, node.initializer));
          }
          for (const m of extracted.storeWrites) {
            findings.push(makeFinding(relPath, sf, node.initializer, 'store_extracted_write', m, node.initializer));
          }
          for (const m of extracted.dbWrites) {
            findings.push(makeFinding(relPath, sf, node.initializer, 'db_extracted_write', m, node.initializer));
          }
        }
      } else {
        const srcInfo = getPatternSourceInfo(node.initializer, scope);
        const init = unwrapExprKeepAwait(node.initializer);
        const srcLabel = ts.isIdentifier(init) ? init.text : init.getText(sf);
        emitPatternFindings(node.name, srcInfo, srcLabel);
      }
    } else if (
      ts.isBinaryExpression(node) &&
      node.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
      ts.isIdentifier(node.left)
    ) {
      const extracted = getExtractedMethods(node.right, scope);
      if (extracted) {
        for (const m of extracted.fsWrites) {
          findings.push(makeFinding(relPath, sf, node.right, 'fs_write_import', `fs:${m}`, node.right));
        }
        for (const m of extracted.storeWrites) {
          findings.push(makeFinding(relPath, sf, node.right, 'store_extracted_write', m, node.right));
        }
        for (const m of extracted.dbWrites) {
          findings.push(makeFinding(relPath, sf, node.right, 'db_extracted_write', m, node.right));
        }
      }
    }

    // Bound DB / store / builder-execute / executeQuery methods.
    if (
      ts.isCallExpression(node) &&
      getPropertyMethodNames(node.expression, scope).includes('bind') &&
      (ts.isPropertyAccessExpression(node.expression) || ts.isElementAccessExpression(node.expression))
    ) {
      const boundTarget = unwrapExprKeepAwait(node.expression.expression);
      for (const boundMethod of getPropertyMethodNames(boundTarget, scope)) {
        if (DB_WRITE_METHODS.has(boundMethod) || STORE_WRITE_METHODS.has(boundMethod)) {
          const kind = DB_WRITE_METHODS.has(boundMethod) ? 'db_bound_write' : 'store_bound_write';
          findings.push(makeFinding(relPath, sf, node, kind, boundMethod, node));
        } else if (boundMethod === 'executeQuery') {
          findings.push(makeFinding(relPath, sf, node, 'db_bound_write', boundMethod, node));
        } else if (
          KYSELY_EXECUTE_METHODS.has(boundMethod) &&
          (ts.isPropertyAccessExpression(boundTarget) || ts.isElementAccessExpression(boundTarget)) &&
          getRootWriteBuilderVar(boundTarget.expression, scope)
        ) {
          findings.push(makeFinding(relPath, sf, node, 'db_bound_write', boundMethod, node));
        }
      }
    }

    // Direct `new Pool()` / `new Client()` / `new pg.Client()` (requires PostgreSQL provenance)
    if (ts.isNewExpression(node)) {
      const expr = unwrapExprKeepAwait(node.expression);
      if (ts.isIdentifier(expr) && scope.resolve(expr.text)?.isPgClient) {
        findings.push(makeFinding(relPath, sf, node, 'pg_direct_client', expr.text, node));
      } else if (
        ts.isPropertyAccessExpression(expr) &&
        isPgNsExpr(expr.expression, scope) &&
        PG_CLIENT_CLASSES.has(expr.name.text)
      ) {
        findings.push(
          makeFinding(relPath, sf, node, 'pg_direct_client', `${expr.expression.getText(sf)}.${expr.name.text}`, node)
        );
      }
    }

    if (ts.isCallExpression(node)) {
      const expr = unwrapExprKeepAwait(node.expression);

      // Direct method callbacks passed as call arguments, e.g. `Promise.all(keys.map(store.deleteSessionChunks))`.
      // Exclude pure presence checks like `Boolean(this.noteAttachmentStore?.deleteObject)`.
      const isBooleanPresenceCheck =
        ts.isIdentifier(expr) && expr.text === 'Boolean' && node.arguments.length === 1;
      if (!isBooleanPresenceCheck) {
        for (const arg of node.arguments) {
          const argInner = unwrapExprKeepAwait(arg);
          if (ts.isPropertyAccessExpression(argInner) || ts.isElementAccessExpression(argInner)) {
            const extracted = getExtractedMethods(argInner, scope);
            if (extracted) {
              for (const m of extracted.fsWrites) {
                findings.push(makeFinding(relPath, sf, argInner, 'fs_write_import', `fs:${m}`, argInner));
              }
              for (const m of extracted.storeWrites) {
                findings.push(makeFinding(relPath, sf, argInner, 'store_extracted_write', m, argInner));
              }
              for (const m of extracted.dbWrites) {
                findings.push(makeFinding(relPath, sf, argInner, 'db_extracted_write', m, argInner));
              }
              for (const m of extracted.builderExecutes) {
                findings.push(makeFinding(relPath, sf, argInner, 'db_builder_execute', m, argInner));
              }
            }
          }
        }
      }

      // Immediately invoked `.bind()` call, e.g. `client.query.bind(client)('DELETE FROM files')`.
      if (
        ts.isCallExpression(expr) &&
        (ts.isPropertyAccessExpression(expr.expression) || ts.isElementAccessExpression(expr.expression)) &&
        getPropertyMethodNames(expr.expression, scope).includes('bind')
      ) {
        const boundTarget = unwrapExprKeepAwait(expr.expression.expression);
        if (ts.isPropertyAccessExpression(boundTarget) || ts.isElementAccessExpression(boundTarget)) {
          const recv = unwrapExprKeepAwait(boundTarget.expression);
          for (const boundMethod of getPropertyMethodNames(boundTarget, scope)) {
            if (boundMethod === 'query' && !isHonoReqQueryReceiver(recv, scope)) {
              checkRawQueryCall(node, recv.getText(sf));
            } else if (boundMethod === 'executeQuery') {
              findings.push(makeFinding(relPath, sf, node, 'db_executeQuery', recv.getText(sf)));
            } else if (FS_WRITE_METHODS.has(boundMethod) && isFsReceiver(recv, scope)) {
              findings.push(makeFinding(relPath, sf, node, 'fs_write', `${recv.getText(sf)}.${boundMethod}`));
            } else if (
              FS_OPEN_METHODS.has(boundMethod) &&
              isFsReceiver(recv, scope) &&
              !isReadOnlyOpenFlagExpr(node.arguments[1], node.arguments)
            ) {
              findings.push(makeFinding(relPath, sf, node, 'fs_write', `${recv.getText(sf)}.${boundMethod}`));
            }
          }
        }
      }

      const methodNames = getPropertyMethodNames(expr, scope);
      if (
        methodNames.length > 0 &&
        (ts.isPropertyAccessExpression(expr) || ts.isElementAccessExpression(expr))
      ) {
        const recv = unwrapExprKeepAwait(expr.expression);
        const isHonoReqQuery = isHonoReqQueryReceiver(recv, scope);
        let handledBuilder = false;

        for (const methodName of methodNames) {
          if (DB_WRITE_METHODS.has(methodName)) {
            const arg0 = node.arguments[0];
            const target = arg0 ? arg0.getText(sf).replace(/^['"]|['"]$/g, '') : '<unknown>';
            findings.push(makeFinding(relPath, sf, node, `db_${methodName}`, target));
            handledBuilder = true;
          } else if (KYSELY_EXECUTE_METHODS.has(methodName)) {
            const rootBuilder = getRootWriteBuilderVar(recv, scope);
            if (rootBuilder) {
              findings.push(
                makeFinding(
                  relPath,
                  sf,
                  node,
                  'db_builder_execute',
                  `${rootBuilder.name}:${rootBuilder.table}`,
                  node
                )
              );
              handledBuilder = true;
            }
          } else if (methodName !== 'bind' && isOutermostWriteBuilderCall(node, scope) && !handledBuilder) {
            const rootBuilder = getRootWriteBuilderVar(recv, scope);
            if (rootBuilder) {
              const enclosingNode = getBuilderTransformEnclosingNode(node);
              findings.push(
                makeFinding(
                  relPath,
                  sf,
                  node,
                  'db_builder_transform',
                  `${rootBuilder.name}:${rootBuilder.table}`,
                  node,
                  enclosingNode
                )
              );
              handledBuilder = true;
            }
          }

          if (SCHEMA_DDL_METHODS.has(methodName) && isSchemaReceiver(recv, scope)) {
            const arg0 = node.arguments[0];
            const target = arg0 ? arg0.getText(sf).replace(/^['"]|['"]$/g, '') : '<unknown>';
            findings.push(makeFinding(relPath, sf, node, 'db_schema_ddl', `${methodName}(${target})`));
          } else if (STORE_WRITE_METHODS.has(methodName)) {
            const target = recv.getText(sf);
            findings.push(makeFinding(relPath, sf, node, `store_${methodName}`, target));
          } else if (methodName === 'raw' && isKyselySqlExpr(recv, scope)) {
            const arg0 = node.arguments[0];
            if (!arg0 || !ts.isStringLiteralLike(arg0) || isMutatingSqlText(arg0.text)) {
              const target = arg0 && ts.isStringLiteralLike(arg0) ? getSqlHead(arg0.text) : '<dynamic>';
              findings.push(makeFinding(relPath, sf, node, 'db_raw_sql', target));
            }
          } else if (methodName === 'executeQuery') {
            findings.push(makeFinding(relPath, sf, node, 'db_executeQuery', recv.getText(sf)));
          } else if (methodName === 'query' && !isHonoReqQuery) {
            checkRawQueryCall(node, recv.getText(sf));
          } else if (FS_WRITE_METHODS.has(methodName) && isFsReceiver(recv, scope)) {
            findings.push(makeFinding(relPath, sf, node, 'fs_write', `${recv.getText(sf)}.${methodName}`));
          } else if (
            FS_OPEN_METHODS.has(methodName) &&
            isFsReceiver(recv, scope) &&
            !isReadOnlyOpenFlagExpr(node.arguments[1], node.arguments)
          ) {
            findings.push(makeFinding(relPath, sf, node, 'fs_write', `${recv.getText(sf)}.${methodName}`));
          }
        }
      } else if (ts.isIdentifier(expr)) {
        const b = scope.resolve(expr.text);
        if (b) {
          for (const m of b.fsNamedWrite) {
            findings.push(makeFinding(relPath, sf, node, 'fs_write', m));
          }
          if (b.fsNamedOpen.size > 0 && !isReadOnlyOpenFlagExpr(node.arguments[1], node.arguments)) {
            for (const m of b.fsNamedOpen) {
              findings.push(makeFinding(relPath, sf, node, 'fs_write', m));
            }
          }
          for (const m of b.storeNamedWrite) {
            findings.push(makeFinding(relPath, sf, node, `store_${m}`, expr.text));
          }
          for (const m of b.dbNamedWrite) {
            const arg0 = node.arguments[0];
            const target = arg0 ? arg0.getText(sf).replace(/^['"]|['"]$/g, '') : '<unknown>';
            findings.push(makeFinding(relPath, sf, node, `db_${m}`, target));
          }
          for (const m of b.builderNamedExecute) {
            findings.push(makeFinding(relPath, sf, node, 'db_builder_execute', `${expr.text}:${m}`, node));
          }
          for (const kind of b.boundQueryKinds) {
            if (kind === 'executeQuery') {
              findings.push(makeFinding(relPath, sf, node, 'db_executeQuery', expr.text));
            } else {
              checkRawQueryCall(node, expr.text);
            }
          }
          if (b.isSqlRaw) {
            const arg0 = node.arguments[0];
            if (!arg0 || !ts.isStringLiteralLike(arg0) || isMutatingSqlText(arg0.text)) {
              const target = arg0 && ts.isStringLiteralLike(arg0) ? getSqlHead(arg0.text) : '<dynamic>';
              findings.push(makeFinding(relPath, sf, node, 'db_raw_sql', target));
            }
          }
        }
      }
    } else if (ts.isTaggedTemplateExpression(node) && isKyselySqlExpr(node.tag, scope)) {
      const fullStatic = extractStaticSqlFromTemplate(node.template);
      if (isMutatingSqlText(fullStatic)) {
        const headText = ts.isNoSubstitutionTemplateLiteral(node.template)
          ? node.template.text
          : node.template.head.text;
        findings.push(makeFinding(relPath, sf, node, 'db_raw_sql', getSqlHead(headText)));
      }
    }

    ts.forEachChild(node, detect);
  };

  detect(sf);

  return findings;
}

export function scanEntryLayerWritesFromFiles(files) {
  const all = [];
  for (const file of files) {
    if (!isEntryLayerSource(file.relPath, file.sourceText)) continue;
    all.push(...scanSingleFile(file));
  }
  return all;
}

function makeBaselineKey(entry) {
  return `${entry.relPath}\0${entry.scope}\0${entry.kind}\0${entry.target}\0${entry.signature}`;
}

export function isValidBaselineEntry(entry) {
  return Boolean(
    entry &&
      typeof entry.relPath === 'string' &&
      entry.relPath.trim().length > 0 &&
      typeof entry.scope === 'string' &&
      entry.scope.trim().length > 0 &&
      typeof entry.kind === 'string' &&
      entry.kind.trim().length > 0 &&
      typeof entry.target === 'string' &&
      entry.target.trim().length > 0 &&
      typeof entry.signature === 'string' &&
      SIGNATURE_HASH_RE.test(entry.signature) &&
      Number.isSafeInteger(entry.expectedCount) &&
      entry.expectedCount >= 1 &&
      typeof entry.domain === 'string' &&
      VALID_BASELINE_DOMAINS.has(entry.domain) &&
      typeof entry.issue === 'string' &&
      ISSUE_REF_RE.test(entry.issue)
  );
}

export function evaluateEntryLayerWriteGuard(findings, baseline = LEGACY_ENTRY_WRITE_BASELINE) {
  const malformedBaseline = [];
  const baselineMap = new Map();
  const byDomain = {};
  let totalBaselineExpected = 0;

  for (let i = 0; i < baseline.length; i += 1) {
    const entry = baseline[i];
    if (!isValidBaselineEntry(entry)) {
      malformedBaseline.push({
        index: i,
        reason: 'invalid baseline entry fields, domain, issue ref, signature hash, or non-positive expectedCount',
        entry,
      });
      continue;
    }
    const key = makeBaselineKey(entry);
    if (baselineMap.has(key)) {
      malformedBaseline.push({ index: i, reason: 'duplicate baseline entry key', entry });
      continue;
    }
    baselineMap.set(key, entry);
    totalBaselineExpected += entry.expectedCount;
    byDomain[entry.domain] = (byDomain[entry.domain] ?? 0) + entry.expectedCount;
  }

  const grouped = new Map();
  for (const f of findings) {
    const key = makeBaselineKey(f);
    let bucket = grouped.get(key);
    if (!bucket) {
      bucket = [];
      grouped.set(key, bucket);
    }
    bucket.push(f);
  }

  const violations = [];
  const staleBaseline = [];
  let matchedBaselineCount = 0;

  for (const [key, items] of grouped.entries()) {
    const base = baselineMap.get(key);
    if (!base) {
      for (const item of items) {
        violations.push({
          reason: 'new_entry_layer_write',
          expectedCount: 0,
          actualCount: items.length,
          finding: item,
        });
      }
      continue;
    }
    if (items.length > base.expectedCount) {
      matchedBaselineCount += base.expectedCount;
      for (const item of items.slice(base.expectedCount)) {
        violations.push({
          reason: 'baseline_count_exceeded',
          expectedCount: base.expectedCount,
          actualCount: items.length,
          finding: item,
        });
      }
    } else {
      matchedBaselineCount += items.length;
    }
  }

  for (const [key, base] of baselineMap.entries()) {
    const actualCount = grouped.get(key)?.length ?? 0;
    if (actualCount < base.expectedCount) {
      staleBaseline.push({
        reason: 'stale_baseline_entry',
        expectedCount: base.expectedCount,
        actualCount,
        entry: base,
      });
    }
  }

  return {
    ok: violations.length === 0 && staleBaseline.length === 0 && malformedBaseline.length === 0,
    totalFindings: findings.length,
    totalBaselineExpected,
    matchedBaselineCount,
    byDomain,
    violations,
    staleBaseline,
    malformedBaseline,
  };
}

/**
 * Verifies that a proposed baseline only shrinks monotonically relative to a
 * previous baseline. Fails closed on invalid or duplicate entries in EITHER
 * `previousBaseline` or `nextBaseline`.
 */
export function compareBaselineMonotonicity(previousBaseline, nextBaseline) {
  const regressions = [];
  const prevMap = new Map();
  for (const entry of previousBaseline) {
    if (!isValidBaselineEntry(entry)) {
      regressions.push({
        reason: 'invalid_previous_baseline_entry',
        previousCount: 0,
        nextCount: 0,
        entry,
      });
      continue;
    }
    const key = makeBaselineKey(entry);
    if (prevMap.has(key)) {
      regressions.push({
        reason: 'duplicate_previous_baseline_entry',
        previousCount: prevMap.get(key).expectedCount,
        nextCount: entry.expectedCount,
        entry,
      });
      continue;
    }
    prevMap.set(key, entry);
  }

  const nextSeen = new Set();
  for (const entry of nextBaseline) {
    if (!isValidBaselineEntry(entry)) {
      regressions.push({
        reason: 'invalid_baseline_entry',
        previousCount: 0,
        nextCount: 0,
        entry,
      });
      continue;
    }
    const key = makeBaselineKey(entry);
    if (nextSeen.has(key)) {
      regressions.push({
        reason: 'duplicate_baseline_entry',
        previousCount: prevMap.get(key)?.expectedCount ?? 0,
        nextCount: entry.expectedCount,
        entry,
      });
      continue;
    }
    nextSeen.add(key);

    const prev = prevMap.get(key);
    if (!prev) {
      regressions.push({
        reason: 'baseline_entry_added',
        previousCount: 0,
        nextCount: entry.expectedCount,
        entry,
      });
    } else if (entry.expectedCount > prev.expectedCount) {
      regressions.push({
        reason: 'baseline_count_increased',
        previousCount: prev.expectedCount,
        nextCount: entry.expectedCount,
        entry,
      });
    }
  }
  return {
    ok: regressions.length === 0,
    regressions,
  };
}

/**
 * Safely parses `export const LEGACY_ENTRY_WRITE_BASELINE = [...]` from a
 * previous revision's source text via the TypeScript AST (never executes code).
 * Fails closed on any parse diagnostic or non-literal expression.
 */
export function extractBaselineFromSource(sourceText) {
  const sf = ts.createSourceFile('base-guard.mjs', sourceText, ts.ScriptTarget.ES2022, true, ts.ScriptKind.JS);
  if (Array.isArray(sf.parseDiagnostics) && sf.parseDiagnostics.length > 0) {
    return { ok: false, error: 'Syntax error in base revision guard module' };
  }
  for (const stmt of sf.statements) {
    if (!ts.isVariableStatement(stmt)) continue;
    for (const decl of stmt.declarationList.declarations) {
      if (!ts.isIdentifier(decl.name) || decl.name.text !== 'LEGACY_ENTRY_WRITE_BASELINE') continue;
      if (!decl.initializer || !ts.isArrayLiteralExpression(decl.initializer)) {
        return { ok: false, error: 'LEGACY_ENTRY_WRITE_BASELINE initializer is not an array literal' };
      }
      const baseline = [];
      for (const el of decl.initializer.elements) {
        if (!ts.isObjectLiteralExpression(el)) {
          return { ok: false, error: 'LEGACY_ENTRY_WRITE_BASELINE contains a non-object element' };
        }
        const obj = {};
        for (const prop of el.properties) {
          if (!ts.isPropertyAssignment(prop)) {
            return { ok: false, error: 'LEGACY_ENTRY_WRITE_BASELINE contains a non-literal property' };
          }
          const key = ts.isIdentifier(prop.name) || ts.isStringLiteralLike(prop.name)
            ? prop.name.text
            : null;
          if (!key) {
            return { ok: false, error: 'LEGACY_ENTRY_WRITE_BASELINE contains a computed property name' };
          }
          const valNode = prop.initializer;
          if (ts.isStringLiteralLike(valNode)) {
            obj[key] = valNode.text;
          } else if (ts.isNumericLiteral(valNode)) {
            obj[key] = Number(valNode.text);
          } else {
            return { ok: false, error: `LEGACY_ENTRY_WRITE_BASELINE property "${key}" is not a literal` };
          }
        }
        baseline.push(obj);
      }
      return { ok: true, baseline };
    }
  }
  return { ok: false, error: 'LEGACY_ENTRY_WRITE_BASELINE export not found in base revision' };
}

function tryResolveGitRef(repoRoot, ref) {
  try {
    execFileSync('git', ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`], {
      cwd: repoRoot,
      stdio: 'ignore',
    });
    return true;
  } catch {
    return false;
  }
}

/**
 * Checks monotonicity of `nextBaseline` against a trusted git base revision.
 * Uses `git ls-tree` to distinguish true initial introduction (exit 0 + empty
 * output) from git errors (fail closed).
 */
export function checkBaselineAgainstBase({ repoRoot, baseRef, nextBaseline = LEGACY_ENTRY_WRITE_BASELINE }) {
  let resolvedRef = baseRef || null;
  if (!resolvedRef) {
    const candidates = [];
    if (process.env.GITHUB_BASE_REF) {
      candidates.push(`origin/${process.env.GITHUB_BASE_REF}`);
    }
    candidates.push('origin/main', 'main');
    resolvedRef = candidates.find((ref) => tryResolveGitRef(repoRoot, ref)) ?? null;
  }

  if (!resolvedRef) {
    return {
      ok: false,
      status: 'error',
      baseRef: null,
      error: 'Unable to resolve base git ref for baseline monotonicity check',
      regressions: [],
    };
  }

  if (!tryResolveGitRef(repoRoot, resolvedRef)) {
    return {
      ok: false,
      status: 'error',
      baseRef: resolvedRef,
      error: `Base git ref "${resolvedRef}" does not resolve to a commit`,
      regressions: [],
    };
  }

  let listed;
  try {
    listed = execFileSync(
      'git',
      ['ls-tree', '--name-only', resolvedRef, '--', GUARD_MODULE_REPO_PATH],
      { cwd: repoRoot, encoding: 'utf8' }
    ).trim();
  } catch (err) {
    return {
      ok: false,
      status: 'error',
      baseRef: resolvedRef,
      error: `Failed to inspect ${GUARD_MODULE_REPO_PATH} at ${resolvedRef}: ${err instanceof Error ? err.message : String(err)}`,
      regressions: [],
    };
  }

  if (!listed) {
    return {
      ok: true,
      status: 'skipped_initial_introduction',
      baseRef: resolvedRef,
      regressions: [],
    };
  }

  let baseSource;
  try {
    baseSource = execFileSync('git', ['show', `${resolvedRef}:${GUARD_MODULE_REPO_PATH}`], {
      cwd: repoRoot,
      encoding: 'utf8',
    });
  } catch (err) {
    return {
      ok: false,
      status: 'error',
      baseRef: resolvedRef,
      error: `Failed to read ${GUARD_MODULE_REPO_PATH} at ${resolvedRef}: ${err instanceof Error ? err.message : String(err)}`,
      regressions: [],
    };
  }

  const parsed = extractBaselineFromSource(baseSource);
  if (!parsed.ok) {
    return {
      ok: false,
      status: 'error',
      baseRef: resolvedRef,
      error: parsed.error,
      regressions: [],
    };
  }

  const cmp = compareBaselineMonotonicity(parsed.baseline, nextBaseline);
  return {
    ok: cmp.ok,
    status: 'checked',
    baseRef: resolvedRef,
    previousBaselineCount: parsed.baseline.reduce(
      (sum, entry) => sum + (isValidBaselineEntry(entry) ? entry.expectedCount : 0),
      0
    ),
    regressions: cmp.regressions,
  };
}
