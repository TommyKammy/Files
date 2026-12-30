import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const ts = require('../../node_modules/typescript');

/**
 * Audited single-invariant double-defense groups (`C-12d`).
 * Non-exclusive: a shared outer guard (e.g. `finalizeToolResponse`) may appear in
 * multiple distinct invariant groups, each verified by its own `requiredKilledBy` test.
 */
export const DOUBLE_DEFENSE_GROUPS = [
  {
    id: 'mcp-secret-leak-guards',
    reason:
      'assertNoSecretLeaks, assertNoSecretLeaksInValue, and finalizeToolResponse each enforce pre-audit secret-leak blocking in mcp/server.ts',
    requiredKilledBy: /MCP guard: blocks secret leaks pre-audit/,
    match: (t) =>
      t.category === 'worker_cli_guard' &&
      t.relPath === 'mcp/server.ts' &&
      (t.enclosingFn === 'assertNoSecretLeaks' ||
        t.enclosingFn === 'assertNoSecretLeaksInValue' ||
        t.enclosingFn === 'finalizeToolResponse'),
  },
  {
    id: 'mcp-version-list-output-budget-guards',
    reason:
      'list_file_versions byte budget check and outer finalizeToolResponse enforce the same maxOutputBytes invariant before auditAndVerifyDelivery',
    requiredKilledBy: /MCP guard: enforces list_file_versions maxOutputBytes pre-audit/,
    match: (t) =>
      t.category === 'worker_cli_guard' &&
      t.relPath === 'mcp/server.ts' &&
      ((t.branchTag === 'list_file_versions' &&
        t.snippet.includes('totalBytes > config.maxOutputBytes')) ||
        t.enclosingFn === 'finalizeToolResponse'),
  },
  {
    id: 'mcp-file-search-output-budget-guards',
    reason:
      'find_files byte budget check and outer finalizeToolResponse enforce the same maxOutputBytes invariant before auditAndVerifyDelivery',
    requiredKilledBy: /MCP guard: enforces find_files maxOutputBytes pre-audit/,
    match: (t) =>
      t.category === 'worker_cli_guard' &&
      t.relPath === 'mcp/server.ts' &&
      ((t.enclosingFn === 'runTool' &&
        !t.branchTag &&
        t.snippet.includes('totalBytes > config.maxOutputBytes')) ||
        t.enclosingFn === 'finalizeToolResponse'),
  },
  {
    id: 'mcp-tools-call-disabled-guard',
    reason:
      'handleMessage (tools/call) and runTool both reject requests when config.enabled is false; runTool is unreachable via handleMessage while tools/call rejects disabled servers',
    requiredKilledBy: /MCP guard: rejects tools\/call when disabled/,
    match: (t) =>
      t.category === 'worker_cli_guard' &&
      t.relPath === 'mcp/server.ts' &&
      t.snippet === '!config.enabled' &&
      (t.enclosingFn === 'runTool' || t.branchTag === 'tools/call'),
  },
  {
    id: 'sync-bootstrap-root-folder-list-guards',
    reason:
      'getSyncBootstrap enforces rootAccess.accessMode === full && folder.list in both the compound sync-root guard and the immediately following folder.list guard',
    requiredKilledBy:
      /C-12d double-defense: rejects path-only caller lacking folder\.list on sync root in getSyncBootstrap and getSyncDelta/,
    keepIndividual: (t) =>
      typeof t.fullCondition === 'string' && t.fullCondition.includes("'item.download'"),
    match: (t) =>
      t.category === 'authz' &&
      t.relPath === 'repositories/sync-repository.ts' &&
      t.enclosingFn === 'getSyncBootstrap' &&
      typeof t.fullCondition === 'string' &&
      (t.fullCondition ===
        normalizeTsTokens(
          "rootAccess.accessMode !== 'full' || !can(rootAccess.capabilities, 'folder.list') || !can(rootAccess.capabilities, 'item.download')"
        ) ||
        t.fullCondition ===
          normalizeTsTokens(
            "rootAccess.accessMode !== 'full' || !can(rootAccess.capabilities, 'folder.list')"
          )),
  },
  {
    id: 'sync-delta-root-folder-list-guards',
    reason:
      'getSyncDelta enforces rootAccess.accessMode === full && folder.list in both the compound sync-root guard and the immediately following folder.list guard',
    requiredKilledBy:
      /C-12d double-defense: rejects path-only caller lacking folder\.list on sync root in getSyncBootstrap and getSyncDelta/,
    keepIndividual: (t) =>
      typeof t.fullCondition === 'string' && t.fullCondition.includes("'item.download'"),
    match: (t) =>
      t.category === 'authz' &&
      t.relPath === 'repositories/sync-repository.ts' &&
      t.enclosingFn === 'getSyncDelta' &&
      typeof t.fullCondition === 'string' &&
      (t.fullCondition ===
        normalizeTsTokens(
          "rootAccess.accessMode !== 'full' || !can(rootAccess.capabilities, 'folder.list') || !can(rootAccess.capabilities, 'item.download')"
        ) ||
        t.fullCondition ===
          normalizeTsTokens(
            "rootAccess.accessMode !== 'full' || !can(rootAccess.capabilities, 'folder.list')"
          )),
  },
];

const AUTHZ_PREDICATE_CALL_NAMES = new Set([
  'can',
  'isTenantAdmin',
  'requireTenantAdmin',
  'requireActiveSysAdminMemberInTx',
  'checkGovernanceAdminInTx',
  'checkRequesterPurposeAccess',
  'loadActiveMemberUser',
  'verifyApiTokenLiveInTx',
  'tokenHasScope',
  'tokenHasAnyScope',
  'resolveApiTokenRouteRequirement',
  'isFolderInTokenScopeInTx',
  'authenticateSessionToken',
  'authenticateApiToken',
  'authenticateScimBearerToken',
  'verifyInternalBearerToken',
  'requireWebSession',
  'enforceRead',
  'enforceWrite',
  'validateWrite',
  'assertAuthorized',
  'checkAccess',
  'authorizeGovernancePreFlight',
]);

const AUTHZ_CALL_NAME_RE =
  /^(?:authorize|checkAuthz|checkGovernanceAdmin|checkRequesterPurposeAccess|verifyAccess|assertAuthorized)/;

const WORKER_CLI_FILE_PATTERNS = [
  /^server\.ts$/,
  /^security\/startup-guards\.ts$/,
  /^mcp\/stdio-server\.ts$/,
  /^mcp\/config\.ts$/,
  /^mcp\/server\.ts$/,
  /^mcp\/http-client\.ts$/,
  /^outbox\/.*-worker\.ts$/,
  /^db\/migrate\.ts$/,
];

const PURE_WORKER_CLI_SEED_PATTERNS = [
  /^security\/startup-guards\.ts$/,
  /^outbox\/.*-worker\.ts$/,
  /^mcp\/.*\.ts$/,
  /^db\/migrate\.ts$/,
];

const HTTP_ENTRY_FILES = new Set(['app.ts', 'web-bff-routes.ts']);

const DENIAL_STATUS_CODES = new Set([401, 403, 404]);

export const MODULE_LOAD_ERROR_RE =
  /Cannot find module|exports is not defined|SyntaxError:|Transform failed|Failed to load url|\bERR_(?:MODULE_NOT_FOUND|PACKAGE_PATH_NOT_EXPORTED|PACKAGE_IMPORT_NOT_DEFINED|UNKNOWN_BUILTIN_MODULE|UNKNOWN_FILE_EXTENSION|IMPORT_ATTRIBUTE_MISSING|IMPORT_ATTRIBUTE_UNSUPPORTED|IMPORT_ATTRIBUTE_TYPE_INCOMPATIBLE|UNSUPPORTED_ESM_URL_SCHEME|UNSUPPORTED_DIR_IMPORT|UNSUPPORTED_RESOLVE_REQUEST|INVALID_MODULE_SPECIFIER|INVALID_PACKAGE_CONFIG|INVALID_PACKAGE_TARGET|INVALID_FILE_URL_HOST|INVALID_FILE_URL_PATH|REQUIRE_ESM|REQUIRE_ASYNC_MODULE|REQUIRE_CYCLE_MODULE|LOAD_URL)\b/i;

const INFRA_ERROR_PATTERNS = [
  /password authentication failed/i,
  /role .+ already exists/i,
  /too many clients/i,
  /connection slots/i,
  /cannot allocate memory/i,
  /heap out of memory/i,
  /ECONNREFUSED/,
  /\bETIMEDOUT\b/i,
  /ENOENT/,
  /EADDRINUSE/,
  /ECONNRESET/,
  /socket hang up/i,
  /57P01/,
  /terminating connection due to administrator command/i,
  MODULE_LOAD_ERROR_RE,
  /\bChildProcessSignalError:/,
  /\bChildProcessInfraError:/,
];

const TIMEOUT_ERROR_PATTERNS = [/Test timed out/i, /Hook timed out/i, /timed out in \d+ms/i];

const PAREN_STACK_FRAME_RE =
  /^\s*at\s+.*?\(((?:file:\/\/)?(?:[A-Za-z]:)?\/[^\r\n]+:\d+:\d+)\)\s*$/;
const BARE_STACK_FRAME_RE =
  /^\s*at\s+((?:file:\/\/)?(?:[A-Za-z]:)?\/[^\r\n]+:\d+:\d+)\s*$/;

function extractStackFrameFilePath(line) {
  const m = line.match(PAREN_STACK_FRAME_RE) ?? line.match(BARE_STACK_FRAME_RE);
  if (!m) return null;
  const raw = m[1];
  if (raw.includes('node:') || raw.includes('node:internal/')) return null;
  return raw;
}

function isAssertionFailureMessage(msg) {
  if (/Assertion\.__(?:VITEST_REJECTS|VITEST_RESOLVES)__/.test(msg)) return true;
  const trimmed = msg.trimStart();
  if (/^AssertionError\b/.test(trimmed)) return true;
  if (/^(?:Error|TypeError|RangeError|ReferenceError|SyntaxError|URIError|EvalError):/.test(trimmed)) {
    return false;
  }
  return /^(?:expected .+ to (?:be|equal|deeply equal|strictly equal|match|throw|reject|resolve|contain|have|include|satisfy)\b|promise resolved .+ instead of rejecting|promise rejected .+ instead of resolving)/i.test(
    trimmed
  );
}

function isMutatedSourceRuntimeError(msg, mutatedRelPaths) {
  if (!Array.isArray(mutatedRelPaths) || mutatedRelPaths.length === 0) return false;
  if (!/\b(?:TypeError|RangeError|ReferenceError|Error):/.test(msg)) return false;
  let originPath = null;
  for (const line of msg.split('\n')) {
    const p = extractStackFrameFilePath(line);
    if (p) {
      originPath = p;
      break;
    }
  }
  if (!originPath) return false;
  const normalizedFrame = originPath.replace(/\\/g, '/');
  return mutatedRelPaths.some((rel) => {
    const clean = rel.replace(/\\/g, '/').replace(/^\/+/, '');
    return normalizedFrame.includes(`/src/${clean}:`);
  });
}

function normalizeRelPath(p) {
  return p.split(path.sep).join('/');
}

function walkTsFiles(dir, rootDir, acc = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walkTsFiles(full, rootDir, acc);
    } else if (entry.name.endsWith('.ts')) {
      const relPath = normalizeRelPath(path.relative(rootDir, full));
      if (relPath.startsWith('db/migrations/') || relPath === 'db/types.ts') {
        continue;
      }
      acc.push({ relPath, sourceText: fs.readFileSync(full, 'utf8') });
    }
  }
  return acc.sort((a, b) => a.relPath.localeCompare(b.relPath));
}

function getLine(sf, pos) {
  return sf.getLineAndCharacterOfPosition(pos).line + 1;
}

/**
 * Token-aware TypeScript normalization using the full TypeScript AST parser:
 * strips comments and collapses inter-token whitespace while preserving every
 * character inside string, template, and regex literals verbatim.
 */
function collectAstLeafTokens(node, sf, out) {
  const children = node.getChildren(sf);
  if (children.length === 0) {
    if (node.kind === ts.SyntaxKind.EndOfFileToken) return;
    const text = node.getText(sf);
    if (text) out.push(text);
    return;
  }
  for (const child of children) {
    collectAstLeafTokens(child, sf, out);
  }
}

function normalizeTsTokenList(text, existingNode = null, existingSf = null) {
  const tokens = [];
  if (existingNode && existingSf) {
    collectAstLeafTokens(existingNode, existingSf, tokens);
    return tokens;
  }
  const sf = ts.createSourceFile(
    '__norm__.ts',
    String(text),
    ts.ScriptTarget.Latest,
    true,
    ts.ScriptKind.TS
  );
  collectAstLeafTokens(sf, sf, tokens);
  return tokens;
}

function normalizeTsTokens(text, existingNode = null, existingSf = null) {
  return normalizeTsTokenList(text, existingNode, existingSf).join(' ');
}

function findTokenSubsequence(haystackTokens, needleTokens, fromIdx = 0) {
  if (needleTokens.length === 0) return fromIdx;
  const limit = haystackTokens.length - needleTokens.length;
  outer: for (let i = fromIdx; i <= limit; i += 1) {
    for (let j = 0; j < needleTokens.length; j += 1) {
      if (haystackTokens[i + j] !== needleTokens[j]) continue outer;
    }
    return i;
  }
  return -1;
}

function normalizeEnclosingIfHeader(header) {
  const m = String(header)
    .trim()
    .match(/^(then|else)\s+of\s+if\s*\(([\s\S]+)\)$/);
  if (!m) return normalizeTsTokens(header);
  return `${m[1]} of if (${normalizeTsTokens(m[2])})`;
}

function extractIfStructuralIdentity(ifNode, sf) {
  const fullCondition = normalizeTsTokens('', ifNode.expression, sf);
  const statementText = normalizeTsTokens('', ifNode, sf);
  let precedingStatementText = '';
  let followingStatementText = '';
  if (ifNode.parent && ts.isBlock(ifNode.parent)) {
    const idx = ifNode.parent.statements.indexOf(ifNode);
    if (idx > 0) {
      precedingStatementText = normalizeTsTokens('', ifNode.parent.statements[idx - 1], sf);
    }
    if (idx >= 0 && idx + 1 < ifNode.parent.statements.length) {
      followingStatementText = normalizeTsTokens('', ifNode.parent.statements[idx + 1], sf);
    }
  }
  let enclosingIfHeader = '';
  const ancestorPrecedingStatements = [];
  let child = ifNode;
  let cur = ifNode.parent;
  while (cur && !ts.isSourceFile(cur)) {
    if (ts.isFunctionLike(cur)) {
      const parentCall = cur.parent;
      const isInlineTxCallback =
        parentCall &&
        ts.isCallExpression(parentCall) &&
        ts.isIdentifier(parentCall.expression) &&
        parentCall.expression.text === 'withTenantTransaction';
      if (!isInlineTxCallback) {
        break;
      }
      // Resume ordinary ancestor traversal from the `withTenantTransaction(...)` call
      // so intervening concise arrow functions still terminate traversal at `isFunctionLike`.
      child = parentCall;
      cur = parentCall.parent;
      continue;
    }
    if (!enclosingIfHeader && ts.isIfStatement(cur)) {
      const branch = cur.elseStatement === child ? 'else' : 'then';
      enclosingIfHeader = `${branch} of if (${normalizeTsTokens('', cur.expression, sf)})`;
    }
    if (ts.isBlock(cur)) {
      const idx = cur.statements.indexOf(child);
      if (idx > 0) {
        const blockPreceding = [];
        for (let i = 0; i < idx; i += 1) {
          blockPreceding.push(normalizeTsTokens('', cur.statements[i], sf));
        }
        ancestorPrecedingStatements.unshift(...blockPreceding);
      }
    }
    child = cur;
    cur = cur.parent;
  }
  return {
    fullCondition,
    statementText,
    precedingStatementText,
    followingStatementText,
    enclosingIfHeader,
    ancestorPrecedingStatements,
  };
}

function compactSnippet(text, maxLen = 110) {
  const oneLine = text.replace(/\s+/g, ' ').trim();
  return oneLine.length <= maxLen ? oneLine : `${oneLine.slice(0, maxLen - 3)}...`;
}

function isFnScopeNode(node) {
  return (
    ts.isSourceFile(node) ||
    ts.isFunctionDeclaration(node) ||
    ts.isFunctionExpression(node) ||
    ts.isArrowFunction(node) ||
    ts.isMethodDeclaration(node) ||
    ts.isConstructorDeclaration(node) ||
    ts.isGetAccessorDeclaration(node) ||
    ts.isSetAccessorDeclaration(node)
  );
}

function isRuntimeParameter(paramNode) {
  const parent = paramNode.parent;
  if (!parent) return false;
  return Boolean(
    (ts.isFunctionDeclaration(parent) ||
      ts.isFunctionExpression(parent) ||
      ts.isArrowFunction(parent) ||
      ts.isMethodDeclaration(parent) ||
      ts.isConstructorDeclaration(parent) ||
      ts.isGetAccessorDeclaration(parent) ||
      ts.isSetAccessorDeclaration(parent)) &&
      parent.body
  );
}

function isLexicalScopeNode(node) {
  return (
    isFnScopeNode(node) ||
    ts.isBlock(node) ||
    ts.isCaseBlock(node) ||
    ts.isForStatement(node) ||
    ts.isForInStatement(node) ||
    ts.isForOfStatement(node) ||
    ts.isCatchClause(node)
  );
}

function getEnclosingLexicalScope(node) {
  let cur = node.parent;
  while (cur) {
    if (isLexicalScopeNode(cur)) return cur;
    cur = cur.parent;
  }
  return null;
}

function getEnclosingFunctionNode(node) {
  let cur = node.parent;
  while (cur) {
    if (ts.isFunctionLike(cur)) return cur;
    cur = cur.parent;
  }
  return null;
}

function isAsyncOrMethodContext(node) {
  const fn = getEnclosingFunctionNode(node);
  if (!fn) return false;
  if (ts.isMethodDeclaration(fn)) return true;
  return Boolean(fn.modifiers?.some((m) => m.kind === ts.SyntaxKind.AsyncKeyword));
}

function getEnclosingFunctionName(node) {
  let cur = node.parent;
  while (cur) {
    if (ts.isFunctionDeclaration(cur) && cur.name) {
      return cur.name.text;
    }
    if (ts.isMethodDeclaration(cur) && cur.name) {
      return cur.name.getText();
    }
    if (
      (ts.isArrowFunction(cur) || ts.isFunctionExpression(cur)) &&
      cur.parent &&
      ts.isVariableDeclaration(cur.parent) &&
      ts.isIdentifier(cur.parent.name)
    ) {
      return cur.parent.name.text;
    }
    cur = cur.parent;
  }
  return '<module>';
}

function getEnclosingBranchTag(node, sf) {
  let cur = node;
  while (cur.parent) {
    const p = cur.parent;
    if (ts.isIfStatement(p) && cur === p.thenStatement) {
      const condText = p.expression.getText(sf);
      const m = condText.match(
        /(?:\btoolName|\breq\.method)\s*===\s*(['"`])([^'"`]+)\1/
      );
      if (m) return m[2];
    }
    if (isFnScopeNode(p)) break;
    cur = p;
  }
  return undefined;
}

function getCalleeName(callNode) {
  if (ts.isIdentifier(callNode.expression)) {
    return callNode.expression.text;
  }
  if (ts.isPropertyAccessExpression(callNode.expression)) {
    return callNode.expression.name.text;
  }
  return null;
}

function isCallTo(node, targetName) {
  return ts.isCallExpression(node) && getCalleeName(node) === targetName;
}

function containsCallToEvenInCallbacks(rootNode, targetName) {
  let found = false;
  function visit(n) {
    if (found) return;
    if (isCallTo(n, targetName)) {
      found = true;
      return;
    }
    ts.forEachChild(n, visit);
  }
  visit(rootNode);
  return found;
}

function returnsNonVoidValue(fnNode) {
  let hasValue = false;
  function visit(n) {
    if (hasValue) return;
    if (n !== fnNode && ts.isFunctionLike(n)) return;
    if (ts.isReturnStatement(n) && n.expression) {
      hasValue = true;
      return;
    }
    ts.forEachChild(n, visit);
  }
  if (fnNode.body) visit(fnNode.body);
  return hasValue;
}

function isAuthzCallNode(node) {
  if (!ts.isCallExpression(node)) return false;
  const callee = getCalleeName(node);
  if (!callee) return false;
  return AUTHZ_PREDICATE_CALL_NAMES.has(callee) || AUTHZ_CALL_NAME_RE.test(callee);
}

function exprContainsAuthzCall(expr) {
  if (ts.isFunctionLike(expr)) return false;
  let matched = false;
  function scan(x) {
    if (matched) return;
    if (x !== expr && ts.isFunctionLike(x)) return;
    if (isAuthzCallNode(x)) {
      matched = true;
      return;
    }
    ts.forEachChild(x, scan);
  }
  scan(expr);
  return matched;
}

function collectBindingIdentifiers(nameNode, out = []) {
  if (!nameNode) return out;
  if (ts.isIdentifier(nameNode)) {
    out.push(nameNode.text);
  } else if (ts.isObjectBindingPattern(nameNode)) {
    for (const el of nameNode.elements) {
      collectBindingIdentifiers(el.name, out);
    }
  } else if (ts.isArrayBindingPattern(nameNode)) {
    for (const el of nameNode.elements) {
      if (ts.isBindingElement(el)) {
        collectBindingIdentifiers(el.name, out);
      }
    }
  }
  return out;
}

function findVarDeclaringScope(node, sf) {
  let cur = node.parent;
  while (cur) {
    if (isFnScopeNode(cur)) return cur;
    cur = cur.parent;
  }
  return sf;
}

function findBindingScopeForRef(name, node, scopeMap) {
  let cur = node;
  while (cur) {
    if (isLexicalScopeNode(cur)) {
      const e = scopeMap.get(cur);
      if (e && e.bindings.has(name)) return cur;
    }
    cur = cur.parent;
  }
  return null;
}

function exprReferencesAuthzBinding(expr, nodeForScope, scopeMap) {
  if (ts.isFunctionLike(expr)) return false;
  let matched = false;
  function scan(x) {
    if (matched) return;
    if (x !== expr && ts.isFunctionLike(x)) return;
    if (isAuthzCallNode(x)) {
      matched = true;
      return;
    }
    if (ts.isIdentifier(x)) {
      if (
        x.parent &&
        ts.isPropertyAccessExpression(x.parent) &&
        x.parent.name === x
      ) {
        return;
      }
      if (isAuthzVarInScope(x.text, x, scopeMap)) {
        matched = true;
        return;
      }
    }
    if (x !== expr && ts.isFunctionLike(x)) return;
    ts.forEachChild(x, scan);
  }
  scan(expr);
  return matched;
}

/**
 * Two-pass declaration-bound lexical scope table:
 * - Pass 1 registers every declared binding (parameters, let/const/var, destructuring)
 *   in its true declaring scope with initial `'authz' | 'non_authz'` status.
 * - Pass 2 tracks assignments (`id = rhs`) onto the declaring scope of `id`
 *   (handling block-crossing assignments like `let approver; try { approver = await ... }`),
 *   running to fixed point for chained authz expressions.
 */
function collectAuthzVariablesByScope(sf) {
  const scopeMap = new Map(); // LexicalScopeNode -> { bindings: Map<string, 'authz' | 'non_authz'> }
  function entry(scope) {
    if (!scopeMap.has(scope)) {
      scopeMap.set(scope, { bindings: new Map() });
    }
    return scopeMap.get(scope);
  }

  const varDecls = [];
  const assignments = [];

  function pass1(n) {
    if (ts.isFunctionLike(n)) {
      const fnEntry = entry(n);
      for (const p of n.parameters) {
        for (const id of collectBindingIdentifiers(p.name)) {
          fnEntry.bindings.set(id, 'non_authz');
        }
      }
    }
    if (ts.isVariableDeclaration(n)) {
      const isVar =
        n.parent &&
        ts.isVariableDeclarationList(n.parent) &&
        (n.parent.flags & ts.NodeFlags.BlockScoped) === 0;
      const scope = isVar ? findVarDeclaringScope(n, sf) : (getEnclosingLexicalScope(n) ?? sf);
      const e = entry(scope);
      const names = collectBindingIdentifiers(n.name);
      const initIsAuthz = Boolean(n.initializer && exprContainsAuthzCall(n.initializer));
      for (const id of names) {
        if (!e.bindings.has(id) || initIsAuthz) {
          e.bindings.set(id, initIsAuthz ? 'authz' : 'non_authz');
        }
      }
      if (n.initializer && ts.isIdentifier(n.name)) {
        varDecls.push({ scope, name: n.name.text, expr: n.initializer, node: n });
      }
    }
    if (
      ts.isBinaryExpression(n) &&
      n.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
      ts.isIdentifier(n.left)
    ) {
      assignments.push({ name: n.left.text, expr: n.right, node: n });
    }
    ts.forEachChild(n, pass1);
  }
  pass1(sf);

  const maxIter = assignments.length + varDecls.length + 1;
  for (let iter = 0; iter < maxIter; iter += 1) {
    let changed = false;
    for (const a of assignments) {
      const targetScope =
        findBindingScopeForRef(a.name, a.node, scopeMap) ??
        findVarDeclaringScope(a.node, sf);
      const e = entry(targetScope);
      if (
        e.bindings.get(a.name) !== 'authz' &&
        (exprContainsAuthzCall(a.expr) ||
          exprReferencesAuthzBinding(a.expr, a.node, scopeMap) ||
          hasDirectAuthzPredicate(a.expr, sf, scopeMap))
      ) {
        e.bindings.set(a.name, 'authz');
        changed = true;
      }
    }
    for (const d of varDecls) {
      if (ts.isFunctionLike(d.expr)) continue;
      const e = entry(d.scope);
      if (
        e.bindings.get(d.name) !== 'authz' &&
        (exprReferencesAuthzBinding(d.expr, d.node, scopeMap) ||
          hasDirectAuthzPredicate(d.expr, sf, scopeMap))
      ) {
        e.bindings.set(d.name, 'authz');
        changed = true;
      }
    }
    if (!changed) break;
  }

  return scopeMap;
}

function isAuthzVarInScope(name, node, scopeMap) {
  let cur = node;
  while (cur) {
    if (isLexicalScopeNode(cur)) {
      const e = scopeMap.get(cur);
      if (e && e.bindings.has(name)) {
        return e.bindings.get(name) === 'authz';
      }
    }
    cur = cur.parent;
  }
  return false;
}

function hasDirectAuthzPredicate(expr, sf, scopeMap) {
  if (ts.isFunctionLike(expr)) return false;
  let matched = false;
  function visit(n) {
    if (matched) return;
    if (n !== expr && ts.isFunctionLike(n)) return;
    if (isAuthzCallNode(n)) {
      matched = true;
      return;
    }
    if (
      ts.isCallExpression(n) &&
      ts.isPropertyAccessExpression(n.expression) &&
      n.expression.name.text === 'has' &&
      /ROLE|ADMIN/i.test(n.expression.expression.getText(sf))
    ) {
      matched = true;
      return;
    }
    if (ts.isIdentifier(n)) {
      const isPropName =
        n.parent &&
        ts.isPropertyAccessExpression(n.parent) &&
        n.parent.name === n;
      if (!isPropName && isAuthzVarInScope(n.text, n, scopeMap)) {
        matched = true;
        return;
      }
    }
    if (ts.isBinaryExpression(n)) {
      const op = n.operatorToken.kind;
      if (
        op === ts.SyntaxKind.EqualsEqualsEqualsToken ||
        op === ts.SyntaxKind.ExclamationEqualsEqualsToken
      ) {
        const left = n.left.getText(sf);
        const right = n.right.getText(sf);
        const pair = `${left} ${right}`;
        if (
          (/\baccessMode\b/.test(pair) && /'full'/.test(pair)) ||
          (/\buser_type\b|\buserType\b/.test(pair) && /'guest'/.test(pair)) ||
          (/\bstatus\b/.test(pair) && /'active'/.test(pair)) ||
          (/\b(?:role|effectiveRole|granteeRole)\b/.test(pair) &&
            /'(?:sys_admin|sec_admin|owner|co_owner)'/.test(pair)) ||
          (/\b(?:caller|user|actor|effectiveUser|liveUser|authUser|sessionUser|currentUser|principal)\.id\b/.test(
            pair
          ) &&
            /\b(?:requested_by|requestedBy|created_by|createdBy|owner_id|ownerId|user_id|userId|actor_id|actorId)\b/.test(
              pair
            )) ||
          (/\b(?:decided_by|decidedBy|approver_id|approverId)\b/.test(pair) &&
            /\b(?:requested_by|requestedBy)\b/.test(pair))
        ) {
          matched = true;
          return;
        }
      }
    }
    if (ts.isPropertyAccessExpression(n)) {
      const txt = n.getText(sf);
      if (
        txt === 'caller.apiToken' ||
        txt === 'user.apiToken' ||
        txt === 'effectiveUser.apiToken'
      ) {
        matched = true;
        return;
      }
    }
    ts.forEachChild(n, visit);
  }
  visit(expr);
  return matched;
}

function isDirectDenialBranch(stmt, sf) {
  let hasDenial = false;
  function visit(n) {
    if (hasDenial) return;
    if (ts.isIfStatement(n) || ts.isFunctionLike(n)) return;
    if (ts.isThrowStatement(n)) {
      hasDenial = true;
      return;
    }
    if (ts.isReturnStatement(n) && n.expression) {
      const txt = n.expression.getText(sf);
      if (
        /\bdenied\b/.test(txt) ||
        /\ballowed\s*:\s*false\b/.test(txt) ||
        /\bok\s*:\s*false\b/.test(txt) ||
        /\bstatus\s*:\s*['"]refused['"]/.test(txt) ||
        /\bstatus\s*:\s*(401|403|404)\b/.test(txt) ||
        /\breturn\s+null\b/.test(n.getText(sf)) ||
        /\breturn\s+false\b/.test(n.getText(sf)) ||
        /c\.json\([\s\S]*,\s*(401|403|404)\s*\)/.test(txt) ||
        /scimJson\([\s\S]*,\s*(401|403|404)\s*\)/.test(txt) ||
        /recordWebNoteDenial\(/.test(txt) ||
        /\b\w*(?:Refusal|Denial|Forbidden|Unauthorized)\s*\(/i.test(txt)
      ) {
        hasDenial = true;
        return;
      }
      if (ts.isCallExpression(n.expression)) {
        for (const arg of n.expression.arguments) {
          if (ts.isNumericLiteral(arg) && DENIAL_STATUS_CODES.has(Number(arg.text))) {
            hasDenial = true;
            return;
          }
        }
      }
    }
    ts.forEachChild(n, visit);
  }
  visit(stmt);
  return hasDenial;
}

function hasNestedDirectDenial(stmt, sf) {
  if (!ts.isBlock(stmt)) return false;
  for (const child of stmt.statements) {
    if (ts.isIfStatement(child) && isDirectDenialBranch(child.thenStatement, sf)) {
      return true;
    }
  }
  return false;
}

function isHappyPathResultContinue(stmt, sf) {
  if (!ts.isBlock(stmt)) return false;
  const blockText = stmt.getText(sf);
  if (/(?:deny|denied|reject|error|reason|block|fail|invalid|forbidden|abort)/i.test(blockText)) {
    return false;
  }
  let hasContinue = false;
  let hasResultIndexedAssign = false;
  function visit(n) {
    if (ts.isIfStatement(n) || ts.isFunctionLike(n)) return;
    if (ts.isContinueStatement(n)) hasContinue = true;
    if (
      ts.isBinaryExpression(n) &&
      n.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
      ts.isElementAccessExpression(n.left) &&
      ts.isIdentifier(n.left.expression) &&
      /^(?:result|results|out|acc|map)$/.test(n.left.expression.text)
    ) {
      hasResultIndexedAssign = true;
    }
    ts.forEachChild(n, visit);
  }
  visit(stmt);
  return hasContinue && hasResultIndexedAssign;
}

function isDirectStopBranch(stmt, sf, ifCondText = '', asyncOrMethod = false) {
  const isPureDelimiterCond = /\bnlIdx\s*===\s*-1\b|^\s*done\s*$/.test(ifCondText.trim());
  const isLifecycleCond = /\b(?:aborted|stopped|closed|disposed)\b/.test(ifCondText);
  const blockHasFailOutbox =
    ts.isBlock(stmt) && /\bfailOutboxEvent\s*\(/.test(stmt.getText(sf));
  let hasStop = false;
  function visit(n) {
    if (hasStop) return;
    if (ts.isIfStatement(n) || ts.isFunctionLike(n)) return;
    if (ts.isThrowStatement(n)) {
      hasStop = true;
      return;
    }
    if (ts.isBreakStatement(n)) {
      if (!isPureDelimiterCond) {
        hasStop = true;
      }
      return;
    }
    if (ts.isContinueStatement(n)) {
      if (!isHappyPathResultContinue(stmt, sf)) {
        hasStop = true;
      }
      return;
    }
    if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression)) {
      if (
        ts.isIdentifier(n.expression.expression) &&
        n.expression.expression.text === 'process' &&
        n.expression.name.text === 'exit'
      ) {
        hasStop = true;
        return;
      }
    }
    if (ts.isReturnStatement(n)) {
      if (!n.expression) {
        if (isLifecycleCond) {
          hasStop = true;
        }
        return;
      }
      const txt = n.expression.getText(sf).trim();
      if (
        /\bstatus\s*:\s*['"](?:retry|rejected|denied|blocked|failed|skipped|stale_discarded|skipped_classified|dead_letter)['"]/.test(
          txt
        ) ||
        /\bok\s*:\s*false\b/.test(txt) ||
        /\ballowed\s*:\s*false\b/.test(txt) ||
        /\bapplied\s*:\s*false\b/.test(txt) ||
        /\bkind\s*:\s*['"]done['"]/.test(txt) ||
        /^['"](?:dead_letter|empty|released|retried)['"]$/.test(txt) ||
        /^transitionTerminal\s*\(/.test(txt) ||
        /\btoToolErrorResult\s*\(/.test(txt) ||
        /\btoJsonRpcError\s*\(/.test(txt) ||
        /^retry\s*\(/.test(txt) ||
        (() => {
          const okNegMatch = ifCondText.trim().match(/^!\s*([A-Za-z_$][A-Za-z0-9_$]*)\.ok$/);
          return Boolean(okNegMatch && txt === okNegMatch[1]);
        })() ||
        (blockHasFailOutbox && txt === 'outcome') ||
        (asyncOrMethod && (txt === 'null' || txt === 'undefined' || txt === 'false'))
      ) {
        hasStop = true;
        return;
      }
    }
    ts.forEachChild(n, visit);
  }
  visit(stmt);
  return hasStop;
}

function isWorkerCliFile(relPath) {
  return WORKER_CLI_FILE_PATTERNS.some((re) => re.test(relPath));
}

function isPureWorkerCliSeedFile(relPath) {
  return PURE_WORKER_CLI_SEED_PATTERNS.some((re) => re.test(relPath));
}

function resolveRelativeTsModule(fromRelPath, specifier, fileSet) {
  if (!specifier.startsWith('.')) return null;
  const baseDir = path.posix.dirname(fromRelPath);
  const joined = path.posix.normalize(path.posix.join(baseDir, specifier));
  const candidates = [
    joined.replace(/\.js$/, '.ts'),
    joined.endsWith('.ts') ? joined : `${joined}.ts`,
    `${joined}/index.ts`,
  ];
  for (const c of candidates) {
    if (fileSet.has(c)) return c;
  }
  return null;
}

function unwrapExpression(expr) {
  let cur = expr;
  while (
    cur &&
    (ts.isParenthesizedExpression(cur) ||
      ts.isAsExpression(cur) ||
      ts.isNonNullExpression(cur) ||
      ts.isAwaitExpression(cur))
  ) {
    cur = cur.expression;
  }
  return cur;
}

function getTypeNameFromTypeNode(typeNode) {
  if (!typeNode) return null;
  if (ts.isTypeReferenceNode(typeNode) && ts.isIdentifier(typeNode.typeName)) {
    return typeNode.typeName.text;
  }
  if (ts.isUnionTypeNode(typeNode)) {
    for (const t of typeNode.types) {
      if (
        t.kind === ts.SyntaxKind.UndefinedKeyword ||
        (ts.isLiteralTypeNode(t) && t.literal.kind === ts.SyntaxKind.NullKeyword)
      ) {
        continue;
      }
      return getTypeNameFromTypeNode(t);
    }
  }
  return null;
}

function buildModuleIndex(parsed) {
  const fileSet = new Set(parsed.map((p) => p.relPath));
  const rawNamedImports = new Map();
  const rawTypeImports = new Map();
  const nsImports = new Map();
  const localExports = new Map();
  const reExportsNamed = new Map();
  const reExportsStar = new Map();
  const reExportsStarNs = new Map();
  const definedKeys = new Set();
  const localDeclaredFns = new Map(); // relPath -> Set<fnName> (includes nested closures for diagnostics)
  const classMethods = new Map();
  const factoryReturns = new Map();
  const factoryWrapperCalls = new Map();
  const typeMembers = new Map();
  const directAuditKeys = new Set();

  function hasExportModifier(node) {
    return Boolean(node.modifiers?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword));
  }

  for (const { relPath, sf } of parsed) {
    const locals = new Map();
    const typeLocals = new Map();
    const nss = new Map();
    const exp = new Map();
    const reNamed = [];
    const reStar = [];
    const reStarNs = new Map();
    const localFns = new Set();
    rawNamedImports.set(relPath, locals);
    rawTypeImports.set(relPath, typeLocals);
    nsImports.set(relPath, nss);
    localExports.set(relPath, exp);
    reExportsNamed.set(relPath, reNamed);
    reExportsStar.set(relPath, reStar);
    reExportsStarNs.set(relPath, reStarNs);
    localDeclaredFns.set(relPath, localFns);

    function collectLocalFns(node) {
      if (ts.isFunctionDeclaration(node) && node.name) {
        localFns.add(node.name.text);
      } else if (
        ts.isVariableDeclaration(node) &&
        ts.isIdentifier(node.name) &&
        node.initializer &&
        ts.isFunctionLike(node.initializer)
      ) {
        localFns.add(node.name.text);
      }
      ts.forEachChild(node, collectLocalFns);
    }
    collectLocalFns(sf);

    for (const stmt of sf.statements) {
      if (ts.isImportDeclaration(stmt) && ts.isStringLiteral(stmt.moduleSpecifier)) {
        const targetRel = resolveRelativeTsModule(relPath, stmt.moduleSpecifier.text, fileSet);
        if (targetRel && stmt.importClause?.namedBindings) {
          const nb = stmt.importClause.namedBindings;
          if (ts.isNamedImports(nb)) {
            for (const el of nb.elements) {
              const imported = (el.propertyName ?? el.name).text;
              if (stmt.importClause.isTypeOnly || el.isTypeOnly) {
                typeLocals.set(el.name.text, { targetRel, imported });
              } else {
                locals.set(el.name.text, { targetRel, imported });
              }
            }
          } else if (ts.isNamespaceImport(nb)) {
            nss.set(nb.name.text, targetRel);
          }
        }
      }
      if (ts.isExportDeclaration(stmt) && stmt.moduleSpecifier && ts.isStringLiteral(stmt.moduleSpecifier)) {
        const targetRel = resolveRelativeTsModule(relPath, stmt.moduleSpecifier.text, fileSet);
        if (targetRel) {
          if (!stmt.exportClause) {
            reStar.push(targetRel);
          } else if (ts.isNamespaceExport(stmt.exportClause)) {
            reStarNs.set(stmt.exportClause.name.text, targetRel);
          } else if (ts.isNamedExports(stmt.exportClause)) {
            for (const el of stmt.exportClause.elements) {
              const imported = (el.propertyName ?? el.name).text;
              reNamed.push({ exportName: el.name.text, targetRel, imported });
            }
          }
        }
      }
      if (ts.isExportDeclaration(stmt) && !stmt.moduleSpecifier && stmt.exportClause && ts.isNamedExports(stmt.exportClause)) {
        for (const el of stmt.exportClause.elements) {
          const localName = (el.propertyName ?? el.name).text;
          const imp = locals.get(localName);
          if (imp) {
            reNamed.push({ exportName: el.name.text, targetRel: imp.targetRel, imported: imp.imported });
          } else {
            exp.set(el.name.text, `${relPath}::${localName}`);
          }
        }
      }
      if (ts.isFunctionDeclaration(stmt) && stmt.name) {
        const k = `${relPath}::${stmt.name.text}`;
        definedKeys.add(k);
        if (stmt.name.text === 'recordAuditLog') directAuditKeys.add(k);
        if (hasExportModifier(stmt)) exp.set(stmt.name.text, k);

        if (stmt.body) {
          const nestedFns = new Map();
          for (const inner of stmt.body.statements) {
            if (ts.isFunctionDeclaration(inner) && inner.name) {
              const nk = `${relPath}::${inner.name.text}`;
              definedKeys.add(nk);
              nestedFns.set(inner.name.text, nk);
            } else if (ts.isVariableStatement(inner)) {
              for (const d of inner.declarationList.declarations) {
                if (ts.isIdentifier(d.name) && d.initializer && ts.isFunctionLike(d.initializer)) {
                  const nk = `${relPath}::${d.name.text}`;
                  definedKeys.add(nk);
                  nestedFns.set(d.name.text, nk);
                }
              }
            }
          }
          let returnedObj = null;
          let returnedCall = null;
          for (const inner of stmt.body.statements) {
            if (ts.isReturnStatement(inner) && inner.expression) {
              const unwrapped = unwrapExpression(inner.expression);
              if (ts.isObjectLiteralExpression(unwrapped)) {
                returnedObj = unwrapped;
              } else if (ts.isCallExpression(unwrapped) && ts.isIdentifier(unwrapped.expression)) {
                returnedCall = unwrapped.expression.text;
              }
            }
          }
          if (returnedObj && nestedFns.size > 0) {
            const members = new Map();
            for (const prop of returnedObj.properties) {
              if (ts.isShorthandPropertyAssignment(prop)) {
                const nk = nestedFns.get(prop.name.text);
                if (nk) members.set(prop.name.text, { targetKey: nk });
              } else if (ts.isPropertyAssignment(prop) && ts.isIdentifier(prop.name)) {
                const init = unwrapExpression(prop.initializer);
                if (ts.isIdentifier(init) && nestedFns.has(init.text)) {
                  members.set(prop.name.text, { targetKey: nestedFns.get(init.text) });
                } else if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) {
                  const body = unwrapExpression(init.body);
                  if (body && ts.isIdentifier(body) && nestedFns.has(body.text)) {
                    members.set(prop.name.text, {
                      targetKey: `${relPath}::${stmt.name.text}.${prop.name.text}`,
                      returnsKey: nestedFns.get(body.text),
                    });
                  }
                }
              }
            }
            if (members.size > 0) {
              factoryReturns.set(k, members);
              const rt = getTypeNameFromTypeNode(stmt.type);
              if (rt) {
                typeMembers.set(`${relPath}::${rt}`, members);
              }
            }
          } else if (returnedCall) {
            factoryWrapperCalls.set(k, { callee: returnedCall, relPath });
          }
        }
      }
      if (ts.isClassDeclaration(stmt) && stmt.name) {
        const ck = `${relPath}::${stmt.name.text}`;
        definedKeys.add(ck);
        if (hasExportModifier(stmt)) exp.set(stmt.name.text, ck);
        const methods = new Map();
        for (const member of stmt.members) {
          if (ts.isMethodDeclaration(member) && member.name) {
            const mName = member.name.getText(sf);
            const mk = `${relPath}::${stmt.name.text}.${mName}`;
            definedKeys.add(mk);
            methods.set(mName, mk);
          }
        }
        classMethods.set(ck, methods);
      }
      if (ts.isVariableStatement(stmt)) {
        const exported = hasExportModifier(stmt);
        for (const decl of stmt.declarationList.declarations) {
          if (ts.isIdentifier(decl.name)) {
            if (decl.initializer && ts.isFunctionLike(decl.initializer)) {
              const k = `${relPath}::${decl.name.text}`;
              definedKeys.add(k);
              if (decl.name.text === 'recordAuditLog') directAuditKeys.add(k);
              if (exported) exp.set(decl.name.text, k);
            } else if (exported) {
              exp.set(decl.name.text, `${relPath}::${decl.name.text}`);
            }
          }
        }
      }
    }
  }

  const exportCache = new Map();
  function resolveExport(targetRel, exportName, visiting = new Set()) {
    const cacheKey = `${targetRel}::${exportName}`;
    if (exportCache.has(cacheKey)) return exportCache.get(cacheKey);
    if (visiting.has(cacheKey)) return null;
    visiting.add(cacheKey);

    const direct = localExports.get(targetRel)?.get(exportName);
    if (direct) {
      exportCache.set(cacheKey, direct);
      return direct;
    }
    for (const re of reExportsNamed.get(targetRel) ?? []) {
      if (re.exportName === exportName) {
        const resolved = resolveExport(re.targetRel, re.imported, visiting);
        if (resolved) {
          exportCache.set(cacheKey, resolved);
          return resolved;
        }
      }
    }
    for (const starRel of reExportsStar.get(targetRel) ?? []) {
      const resolved = resolveExport(starRel, exportName, visiting);
      if (resolved) {
        exportCache.set(cacheKey, resolved);
        return resolved;
      }
    }
    exportCache.set(cacheKey, null);
    return null;
  }

  const namedImports = new Map();
  const typeImports = new Map();
  for (const { relPath } of parsed) {
    const m = new Map();
    for (const [localName, imp] of rawNamedImports.get(relPath).entries()) {
      const resolved = resolveExport(imp.targetRel, imp.imported);
      m.set(localName, resolved ?? `${imp.targetRel}::${imp.imported}`);
    }
    namedImports.set(relPath, m);

    const tm = new Map();
    for (const [localName, imp] of rawTypeImports.get(relPath).entries()) {
      tm.set(localName, `${imp.targetRel}::${imp.imported}`);
    }
    typeImports.set(relPath, tm);
  }

  for (let i = 0; i < 4; i += 1) {
    let changed = false;
    for (const [wrapperKey, info] of factoryWrapperCalls.entries()) {
      if (factoryReturns.has(wrapperKey)) continue;
      const targetKey =
        namedImports.get(info.relPath)?.get(info.callee) ??
        (definedKeys.has(`${info.relPath}::${info.callee}`)
          ? `${info.relPath}::${info.callee}`
          : null);
      if (targetKey && factoryReturns.has(targetKey)) {
        factoryReturns.set(wrapperKey, factoryReturns.get(targetKey));
        changed = true;
      }
    }
    if (!changed) break;
  }

  const varBindings = new Map();
  const scopedVarBindings = new Map(); // LexicalScopeNode -> Map<varName, binding>
  const paramPropTypes = new Map();

  function lookupScopedVar(relPath, name, atNode) {
    let cur = atNode;
    while (cur) {
      if (isLexicalScopeNode(cur)) {
        const sm = scopedVarBindings.get(cur);
        if (sm?.has(name)) return sm.get(name);
      }
      cur = cur.parent;
    }
    return varBindings.get(relPath)?.get(name) ?? null;
  }

  function recordScopedBinding(scopeNode, name, binding) {
    if (!scopedVarBindings.has(scopeNode)) {
      scopedVarBindings.set(scopeNode, new Map());
    }
    scopedVarBindings.get(scopeNode).set(name, binding);
  }

  function hasLocalScopeBinding(name, atNode) {
    let cur = atNode;
    while (cur && !ts.isSourceFile(cur)) {
      if (isLexicalScopeNode(cur)) {
        const sm = scopedVarBindings.get(cur);
        if (sm?.has(name)) return true;
      }
      cur = cur.parent;
    }
    return false;
  }

  function resolveUnshadowedNsRel(relPath, name, atNode) {
    if (atNode && hasLocalScopeBinding(name, atNode)) return null;
    return (
      nsImports.get(relPath)?.get(name) ??
      reExportsStarNs.get(relPath)?.get(name) ??
      null
    );
  }

  function resolveSymbolKey(relPath, localName) {
    const locals = namedImports.get(relPath);
    if (locals?.has(localName)) return locals.get(localName);
    const sameFile = `${relPath}::${localName}`;
    if (definedKeys.has(sameFile)) return sameFile;
    return null;
  }

  function resolveTypeKey(relPath, typeName) {
    if (!typeName) return null;
    const same = `${relPath}::${typeName}`;
    if (typeMembers.has(same)) return same;
    const imp = typeImports.get(relPath)?.get(typeName) ?? namedImports.get(relPath)?.get(typeName);
    if (imp && typeMembers.has(imp)) return imp;
    return null;
  }

  function getMemberMapForBinding(binding) {
    if (!binding) return null;
    if (binding.classKey && classMethods.has(binding.classKey)) {
      const m = new Map();
      for (const [name, key] of classMethods.get(binding.classKey).entries()) {
        m.set(name, { targetKey: key });
      }
      return m;
    }
    if (binding.factoryKey && factoryReturns.has(binding.factoryKey)) {
      return factoryReturns.get(binding.factoryKey);
    }
    if (binding.typeKey && typeMembers.has(binding.typeKey)) {
      return typeMembers.get(binding.typeKey);
    }
    return null;
  }

  function bindingFromExpr(relPath, expr, fileVars, fileParamProps, atNode = expr) {
    const u = unwrapExpression(expr);
    if (!u) return null;
    if (ts.isConditionalExpression(u)) {
      return (
        bindingFromExpr(relPath, u.whenTrue, fileVars, fileParamProps, u.whenTrue) ??
        bindingFromExpr(relPath, u.whenFalse, fileVars, fileParamProps, u.whenFalse)
      );
    }
    if (ts.isNewExpression(u) && ts.isIdentifier(u.expression)) {
      const ck = resolveSymbolKey(relPath, u.expression.text);
      if (ck && classMethods.has(ck)) return { classKey: ck };
    }
    if (ts.isCallExpression(u)) {
      if (ts.isIdentifier(u.expression)) {
        const fk = resolveSymbolKey(relPath, u.expression.text);
        if (fk && factoryReturns.has(fk)) return { factoryKey: fk };
      } else if (ts.isPropertyAccessExpression(u.expression)) {
        const obj = u.expression.expression;
        const prop = u.expression.name.text;
        let objBinding = null;
        if (ts.isIdentifier(obj)) {
          const found = lookupScopedVar(relPath, obj.text, atNode);
          objBinding = found && !found.shadowed ? found : null;
        } else if (ts.isPropertyAccessExpression(obj) && ts.isIdentifier(obj.expression)) {
          const tk = fileParamProps.get(`${obj.expression.text}.${obj.name.text}`);
          if (tk) objBinding = { typeKey: tk };
        }
        const mm = getMemberMapForBinding(objBinding);
        const member = mm?.get(prop);
        if (member?.returnsKey) return { fnKey: member.returnsKey };
      }
    }
    if (ts.isPropertyAccessExpression(u) && ts.isIdentifier(u.expression)) {
      const nsRel = resolveUnshadowedNsRel(relPath, u.expression.text, atNode);
      if (nsRel) {
        const resolved = resolveExport(nsRel, u.name.text);
        return { fnKey: resolved ?? `${nsRel}::${u.name.text}` };
      }
    }
    if (ts.isIdentifier(u)) {
      const existing = lookupScopedVar(relPath, u.text, atNode);
      if (existing) return existing;
      const sk = resolveSymbolKey(relPath, u.text);
      if (sk) return { fnKey: sk };
    }
    return null;
  }

  for (const { relPath, sf } of parsed) {
    const fileVars = new Map();
    const fileParamProps = new Map();
    varBindings.set(relPath, fileVars);
    paramPropTypes.set(relPath, fileParamProps);

    function scanBindings(n) {
      if (
        ts.isTypeNode(n) ||
        ts.isInterfaceDeclaration(n) ||
        ts.isTypeAliasDeclaration(n)
      ) {
        return;
      }
      if (ts.isParameter(n)) {
        if (!isRuntimeParameter(n)) return;
        const fnScope = getEnclosingLexicalScope(n) ?? sf;
        if (ts.isIdentifier(n.name) && n.type) {
          const pName = n.name.text;
          if (ts.isTypeLiteralNode(n.type)) {
            recordScopedBinding(fnScope, pName, { shadowed: true });
            for (const member of n.type.members) {
              if (ts.isPropertySignature(member) && ts.isIdentifier(member.name) && member.type) {
                const tk = resolveTypeKey(relPath, getTypeNameFromTypeNode(member.type));
                if (tk) fileParamProps.set(`${pName}.${member.name.text}`, tk);
              }
            }
          } else {
            const tk = resolveTypeKey(relPath, getTypeNameFromTypeNode(n.type));
            if (tk) {
              fileVars.set(pName, { typeKey: tk });
              recordScopedBinding(fnScope, pName, { typeKey: tk });
            } else {
              recordScopedBinding(fnScope, pName, { shadowed: true });
            }
          }
        } else {
          for (const id of collectBindingIdentifiers(n.name)) {
            recordScopedBinding(fnScope, id, { shadowed: true });
          }
        }
      }
      if (ts.isCatchClause(n) && n.variableDeclaration) {
        for (const id of collectBindingIdentifiers(n.variableDeclaration.name)) {
          recordScopedBinding(n, id, { shadowed: true });
        }
      }
      if (ts.isVariableDeclaration(n)) {
        const isVar =
          n.parent &&
          ts.isVariableDeclarationList(n.parent) &&
          (n.parent.flags & ts.NodeFlags.BlockScoped) === 0;
        const declScope = isVar
          ? findVarDeclaringScope(n, sf)
          : (getEnclosingLexicalScope(n) ?? sf);
        if (!n.initializer) {
          for (const id of collectBindingIdentifiers(n.name)) {
            recordScopedBinding(declScope, id, { shadowed: true });
          }
        } else if (ts.isIdentifier(n.name)) {
          const b = bindingFromExpr(relPath, n.initializer, fileVars, fileParamProps, n);
          if (b && !b.shadowed) {
            recordScopedBinding(declScope, n.name.text, b);
            if (declScope === sf) fileVars.set(n.name.text, b);
          } else {
            // Explicitly shadow outer binding with non-tracked local value
            recordScopedBinding(declScope, n.name.text, { shadowed: true });
          }
        } else if (ts.isObjectBindingPattern(n.name)) {
          const init = unwrapExpression(n.initializer);
          const nsRel =
            init && ts.isIdentifier(init)
              ? resolveUnshadowedNsRel(relPath, init.text, n)
              : null;
          if (nsRel) {
            for (const el of n.name.elements) {
              if (ts.isIdentifier(el.name)) {
                const imported =
                  el.propertyName && ts.isIdentifier(el.propertyName)
                    ? el.propertyName.text
                    : el.name.text;
                const resolved = resolveExport(nsRel, imported);
                const b = { fnKey: resolved ?? `${nsRel}::${imported}` };
                recordScopedBinding(declScope, el.name.text, b);
                if (declScope === sf) fileVars.set(el.name.text, b);
              } else {
                for (const id of collectBindingIdentifiers(el.name)) {
                  recordScopedBinding(declScope, id, { shadowed: true });
                }
              }
            }
          } else {
            for (const id of collectBindingIdentifiers(n.name)) {
              recordScopedBinding(declScope, id, { shadowed: true });
            }
          }
        } else if (ts.isArrayBindingPattern(n.name)) {
          for (const id of collectBindingIdentifiers(n.name)) {
            recordScopedBinding(declScope, id, { shadowed: true });
          }
        }
      }
      ts.forEachChild(n, scanBindings);
    }
    scanBindings(sf);
  }

  function findEnclosingClassName(node) {
    let cur = node.parent;
    while (cur) {
      if (ts.isClassDeclaration(cur) && cur.name) return cur.name.text;
      cur = cur.parent;
    }
    return null;
  }

  function resolvePropertyTarget(relPath, propAccessNode) {
    const prop = propAccessNode.name.text;
    const obj = unwrapExpression(propAccessNode.expression);
    if (!obj) return [];

    if (ts.isIdentifier(obj)) {
      const nsRel = resolveUnshadowedNsRel(relPath, obj.text, propAccessNode);
      if (nsRel) {
        const resolved = resolveExport(nsRel, prop);
        return [resolved ?? `${nsRel}::${prop}`];
      }
    }

    if (obj.kind === ts.SyntaxKind.ThisKeyword) {
      const cls = findEnclosingClassName(propAccessNode);
      if (cls) {
        const mk = `${relPath}::${cls}.${prop}`;
        if (definedKeys.has(mk)) return [mk];
      }
    }

    if (ts.isNewExpression(obj) && ts.isIdentifier(obj.expression)) {
      const ck = resolveSymbolKey(relPath, obj.expression.text);
      const mk = ck ? classMethods.get(ck)?.get(prop) : null;
      if (mk) return [mk];
    }

    const fileParamProps = paramPropTypes.get(relPath);
    if (ts.isIdentifier(obj)) {
      const b = lookupScopedVar(relPath, obj.text, propAccessNode);
      const mm = getMemberMapForBinding(b && !b.shadowed ? b : null);
      const member = mm?.get(prop);
      if (member) return [member.targetKey];
    }

    if (ts.isPropertyAccessExpression(obj) && ts.isIdentifier(obj.expression)) {
      const tk = fileParamProps?.get(`${obj.expression.text}.${obj.name.text}`);
      const mm = tk ? typeMembers.get(tk) : null;
      const member = mm?.get(prop);
      if (member) return [member.targetKey];
    }

    return [];
  }

  function resolveCallKeys(relPath, callNode) {
    if (ts.isIdentifier(callNode.expression)) {
      const name = callNode.expression.text;
      const vb = lookupScopedVar(relPath, name, callNode);
      if (vb?.fnKey) return [vb.fnKey];
      if (vb?.shadowed) {
        const sk = resolveSymbolKey(relPath, name);
        return sk && !definedKeys.has(`${relPath}::${name}`) ? [] : (sk ? [sk] : []);
      }
      const sk = resolveSymbolKey(relPath, name);
      if (sk) return [sk];
      return [];
    }
    if (ts.isPropertyAccessExpression(callNode.expression)) {
      return resolvePropertyTarget(relPath, callNode.expression);
    }
    return [];
  }

  function resolveIdentKeys(relPath, name, atNode = null) {
    const vb = atNode ? lookupScopedVar(relPath, name, atNode) : varBindings.get(relPath)?.get(name);
    if (vb?.fnKey) return [vb.fnKey];
    if (vb?.shadowed) return [];
    const sk = resolveSymbolKey(relPath, name);
    if (sk) return [sk];
    return [];
  }

  function resolveArgKeys(relPath, argNode) {
    const u = unwrapExpression(argNode);
    if (!u) return [];
    if (ts.isIdentifier(u)) return resolveIdentKeys(relPath, u.text, argNode);
    if (ts.isPropertyAccessExpression(u)) return resolvePropertyTarget(relPath, u);
    return [];
  }

  function isWorkerConstructorCall(relPath, newNode) {
    if (!ts.isIdentifier(newNode.expression)) return false;
    const ck = resolveSymbolKey(relPath, newNode.expression.text);
    if (!ck) return false;
    const targetRel = ck.split('::')[0];
    return isPureWorkerCliSeedFile(targetRel);
  }

  return {
    namedImports,
    nsImports,
    definedKeys,
    classMethods,
    directAuditKeys,
    varBindings,
    resolveCallKeys,
    resolveIdentKeys,
    resolveArgKeys,
    isWorkerConstructorCall,
    resolveSymbolKey,
    hasLocalDeclaredFn: (relPath, name) => Boolean(localDeclaredFns.get(relPath)?.has(name)),
    isShadowedNamespaceImport: (relPath, name, atNode) =>
      Boolean(
        (nsImports.get(relPath)?.has(name) || reExportsStarNs.get(relPath)?.has(name)) &&
          hasLocalScopeBinding(name, atNode)
      ),
  };
}

/**
 * Module-aware transitive call-graph discovery distinguishing worker/CLI-only
 * functions (`workerReachable \ httpReachable`) from HTTP-shared helpers.
 * Follows bare calls, class/factory/namespace methods, callback args (bare and property access),
 * and worker DI constructor arguments (e.g. `new OutboxWorker({ sinks: { retraced: retracedSink } })`).
 */
function findWorkerOnlyFunctions(parsed, modIndex) {
  const calleeGraph = new Map();
  const workerSeeds = new Set();
  const httpSeeds = new Set();

  for (const { relPath, sf } of parsed) {
    const isSeedWorker = isPureWorkerCliSeedFile(relPath);
    const isHttpEntry = HTTP_ENTRY_FILES.has(relPath);

    function addEdge(callerKey, tgt) {
      if (isSeedWorker) workerSeeds.add(tgt);
      if (isHttpEntry) httpSeeds.add(tgt);
      if (callerKey) {
        if (!calleeGraph.has(callerKey)) calleeGraph.set(callerKey, new Set());
        calleeGraph.get(callerKey).add(tgt);
      }
    }

    function collectDiSeedsFromNode(node) {
      if (ts.isIdentifier(node)) {
        for (const tgt of modIndex.resolveIdentKeys(relPath, node.text, node)) {
          workerSeeds.add(tgt);
        }
        return;
      }
      if (ts.isPropertyAccessExpression(node)) {
        for (const tgt of modIndex.resolveArgKeys(relPath, node)) {
          workerSeeds.add(tgt);
        }
        return;
      }
      ts.forEachChild(node, collectDiSeedsFromNode);
    }

    function visit(n) {
      if (ts.isNewExpression(n) && modIndex.isWorkerConstructorCall(relPath, n)) {
        for (const arg of n.arguments ?? []) {
          collectDiSeedsFromNode(arg);
        }
      }
      if (ts.isCallExpression(n)) {
        const callerKey = getEnclosingFunctionKey(n, relPath);
        for (const tgt of modIndex.resolveCallKeys(relPath, n)) {
          addEdge(callerKey, tgt);
        }
        for (const arg of n.arguments) {
          for (const tgt of modIndex.resolveArgKeys(relPath, arg)) {
            addEdge(callerKey, tgt);
          }
        }
      }
      ts.forEachChild(n, visit);
    }
    visit(sf);
  }

  function expand(seeds) {
    const visited = new Set(seeds);
    const queue = [...seeds];
    while (queue.length > 0) {
      const cur = queue.shift();
      const nexts = calleeGraph.get(cur);
      if (!nexts) continue;
      for (const nxt of nexts) {
        if (!visited.has(nxt)) {
          visited.add(nxt);
          queue.push(nxt);
        }
      }
    }
    return visited;
  }

  const workerReachable = expand(workerSeeds);
  const httpReachable = expand(httpSeeds);

  const workerOnly = new Set();
  for (const key of workerReachable) {
    if (!httpReachable.has(key)) {
      workerOnly.add(key);
    }
  }
  return workerOnly;
}

function getEnclosingFunctionKey(node, relPath) {
  let cur = node.parent;
  while (cur) {
    if (ts.isFunctionDeclaration(cur) && cur.name) {
      return `${relPath}::${cur.name.text}`;
    }
    if (ts.isMethodDeclaration(cur) && cur.name) {
      const mName = cur.name.getText();
      if (cur.parent && ts.isClassDeclaration(cur.parent) && cur.parent.name) {
        return `${relPath}::${cur.parent.name.text}.${mName}`;
      }
      return `${relPath}::${mName}`;
    }
    if (
      (ts.isArrowFunction(cur) || ts.isFunctionExpression(cur)) &&
      cur.parent &&
      ts.isVariableDeclaration(cur.parent) &&
      ts.isIdentifier(cur.parent.name)
    ) {
      return `${relPath}::${cur.parent.name.text}`;
    }
    cur = cur.parent;
  }
  return null;
}

function isInsideFunctionKeySet(node, relPath, fnKeySet) {
  let cur = node.parent;
  while (cur) {
    if (ts.isFunctionDeclaration(cur) && cur.name) {
      if (fnKeySet.has(`${relPath}::${cur.name.text}`)) return true;
    }
    if (ts.isMethodDeclaration(cur) && cur.name) {
      const mName = cur.name.getText();
      if (cur.parent && ts.isClassDeclaration(cur.parent) && cur.parent.name) {
        if (fnKeySet.has(`${relPath}::${cur.parent.name.text}.${mName}`)) return true;
      }
      if (fnKeySet.has(`${relPath}::${mName}`)) return true;
    }
    if (
      (ts.isArrowFunction(cur) || ts.isFunctionExpression(cur)) &&
      cur.parent &&
      ts.isVariableDeclaration(cur.parent) &&
      ts.isIdentifier(cur.parent.name)
    ) {
      if (fnKeySet.has(`${relPath}::${cur.parent.name.text}`)) return true;
    }
    cur = cur.parent;
  }
  return false;
}

function makeTargetId(category, relPath, fnName, line, ordinal) {
  const safePath = relPath.replace(/[^a-zA-Z0-9]+/g, '_').replace(/^_|_$/g, '');
  const safeFn = fnName.replace(/[^a-zA-Z0-9]+/g, '_').replace(/^_|_$/g, '');
  return `${category}:${safePath}:${safeFn}:L${line}#${ordinal}`;
}

function isDirectAuditCall(callNode, relPath, modIndex) {
  if (!ts.isCallExpression(callNode)) return false;
  if (modIndex.directAuditKeys.size > 0) {
    const resolved = modIndex.resolveCallKeys(relPath, callNode);
    return resolved.some((k) => modIndex.directAuditKeys.has(k));
  }
  return getCalleeName(callNode) === 'recordAuditLog' && ts.isIdentifier(callNode.expression);
}

function containsDirectAuditCallEvenInCallbacks(rootNode, relPath, modIndex) {
  let found = false;
  function visit(n) {
    if (found) return;
    if (isDirectAuditCall(n, relPath, modIndex)) {
      found = true;
      return;
    }
    ts.forEachChild(n, visit);
  }
  visit(rootNode);
  return found;
}

function findAllDirectAuditCallRanges(fnNode, relPath, sf, modIndex) {
  const hits = [];
  function visit(n) {
    if (isDirectAuditCall(n, relPath, modIndex)) {
      const parent = n.parent;
      if (ts.isAwaitExpression(parent)) {
        hits.push({ start: parent.getStart(sf), end: parent.getEnd(), isAwait: true });
      } else {
        hits.push({ start: n.getStart(sf), end: n.getEnd(), isAwait: false });
      }
      return;
    }
    ts.forEachChild(n, visit);
  }
  visit(fnNode.body);
  return hits;
}

/**
 * Pure AST-based discovery returning both mutation targets and fail-closed diagnostics
 * (e.g. unresolved audit helper / `recordAuditLog` calls).
 */
export function inspectSecurityMutationTargetsFromFiles(fileEntries) {
  const parsed = fileEntries.map((entry) => ({
    ...entry,
    sf: ts.createSourceFile(
      entry.relPath,
      entry.sourceText,
      ts.ScriptTarget.Latest,
      true,
      ts.ScriptKind.TS
    ),
  }));

  const modIndex = buildModuleIndex(parsed);
  const AUDIT_HELPER_NAME_RE =
    /^(?:record|persist|write)[A-Za-z0-9_]*(?:Audit|Denie[ds]|Denial)[A-Za-z0-9_]*$/;

  const pureAuditHelpers = new Map();
  const multiEffectAuditHelpers = new Map();
  const diagnostics = [];

  for (const { relPath, sf } of parsed) {
    function visitHelpers(n) {
      let fnName = null;
      let fnNode = null;
      if (ts.isFunctionDeclaration(n) && n.name && n.body) {
        fnName = n.name.text;
        fnNode = n;
      } else if (
        ts.isVariableDeclaration(n) &&
        ts.isIdentifier(n.name) &&
        n.initializer &&
        ts.isFunctionLike(n.initializer)
      ) {
        fnName = n.name.text;
        fnNode = n.initializer;
      }
      if (
        fnName &&
        fnNode &&
        fnName !== 'recordAuditLog' &&
        AUDIT_HELPER_NAME_RE.test(fnName) &&
        containsDirectAuditCallEvenInCallbacks(fnNode.body, relPath, modIndex) &&
        !returnsNonVoidValue(fnNode)
      ) {
        const key = `${relPath}::${fnName}`;
        const callRanges = findAllDirectAuditCallRanges(fnNode, relPath, sf, modIndex);
        const hasOutbox = containsCallToEvenInCallbacks(fnNode.body, 'enqueueOutboxEvent');
        if (hasOutbox) {
          const inputParam = fnNode.parameters[fnNode.parameters.length - 1];
          const paramName =
            inputParam && ts.isIdentifier(inputParam.name) ? inputParam.name.text : null;
          if (callRanges.length > 0 && paramName) {
            multiEffectAuditHelpers.set(key, {
              relPath,
              fnName,
              paramName,
              calls: callRanges.map((r) => ({
                recordStart: r.start,
                recordEnd: r.end,
                recordText: sf.text.slice(r.start, r.end),
              })),
            });
          }
        } else {
          pureAuditHelpers.set(key, {
            relPath,
            fnName,
            calls: callRanges.map((r) => ({
              recordStart: r.start,
              recordEnd: r.end,
              recordText: sf.text.slice(r.start, r.end),
              isAwait: r.isAwait,
            })),
          });
        }
      }
      ts.forEachChild(n, visitHelpers);
    }
    visitHelpers(sf);
  }

  function isInsideHelperSet(node, relPath, helperKeySet) {
    let cur = node.parent;
    while (cur) {
      if (ts.isFunctionDeclaration(cur) && cur.name && helperKeySet.has(`${relPath}::${cur.name.text}`)) {
        return true;
      }
      if (
        (ts.isArrowFunction(cur) || ts.isFunctionExpression(cur)) &&
        cur.parent &&
        ts.isVariableDeclaration(cur.parent) &&
        ts.isIdentifier(cur.parent.name) &&
        helperKeySet.has(`${relPath}::${cur.parent.name.text}`)
      ) {
        return true;
      }
      cur = cur.parent;
    }
    return false;
  }

  const allClassifiedHelperKeys = new Set([
    ...pureAuditHelpers.keys(),
    ...multiEffectAuditHelpers.keys(),
  ]);
  const workerOnlyFns = findWorkerOnlyFunctions(parsed, modIndex);

  const targets = [];
  let ordinal = 0;

  for (const { relPath, sf } of parsed) {
    const workerCliFile = isWorkerCliFile(relPath);
    const authzScopeMap = collectAuthzVariablesByScope(sf);

    function visit(n) {
      if (ts.isCallExpression(n) && !isInsideHelperSet(n, relPath, allClassifiedHelperKeys)) {
        const callee = getCalleeName(n);
        const resolvedKeys = modIndex.resolveCallKeys(relPath, n);

        const isDirectRecordAuditLog = isDirectAuditCall(n, relPath, modIndex);
        const matchedPureKey = resolvedKeys.find((k) => pureAuditHelpers.has(k));
        const matchedMultiKey = resolvedKeys.find((k) => multiEffectAuditHelpers.has(k));

        if (isDirectRecordAuditLog) {
          const line = getLine(sf, n.getStart(sf));
          const enclosingFn = getEnclosingFunctionName(n);
          const parent = n.parent;
          let start = n.getStart(sf);
          let end = n.getEnd();
          let replacement = 'undefined';
          if (ts.isAwaitExpression(parent)) {
            start = parent.getStart(sf);
            end = parent.getEnd();
            replacement = '(await Promise.resolve(undefined))';
          } else if (ts.isReturnStatement(parent)) {
            replacement = 'Promise.resolve(undefined)';
          }
          const actionHint = extractActionHint(n, sf);
          ordinal += 1;
          targets.push({
            id: makeTargetId('audit', relPath, enclosingFn, line, ordinal),
            category: 'audit',
            relPath,
            line,
            enclosingFn,
            description: `omit recordAuditLog(...)${actionHint}`,
            snippet: compactSnippet(n.getText(sf)),
            edits: [{ relPath, start, end, replacement }],
          });
        } else if (matchedPureKey) {
          const meta = pureAuditHelpers.get(matchedPureKey);
          const line = getLine(sf, n.getStart(sf));
          const enclosingFn = getEnclosingFunctionName(n);
          const actionHint = extractActionHint(n, sf);
          if (meta.calls.length <= 1) {
            const parent = n.parent;
            let start = n.getStart(sf);
            let end = n.getEnd();
            let replacement = 'undefined';
            if (ts.isAwaitExpression(parent)) {
              start = parent.getStart(sf);
              end = parent.getEnd();
              replacement = '(await Promise.resolve(undefined))';
            } else if (ts.isReturnStatement(parent)) {
              replacement = 'Promise.resolve(undefined)';
            }
            ordinal += 1;
            targets.push({
              id: makeTargetId('audit', relPath, enclosingFn, line, ordinal),
              category: 'audit',
              relPath,
              line,
              enclosingFn,
              description: `omit ${meta.fnName}(...)${actionHint}`,
              snippet: compactSnippet(n.getText(sf)),
              edits: [{ relPath, start, end, replacement }],
            });
          } else {
            const safeHelper = meta.fnName.replace(/[^a-zA-Z0-9_]/g, '_');
            const alsVar = `__mutAuditAls_${safeHelper}`;
            const alsHeader =
              `import { AsyncLocalStorage as __MutAuditAls } from 'node:async_hooks';\n` +
              `const ${alsVar} = ((globalThis as Record<string, unknown>).${alsVar} ??= new __MutAuditAls<number>()) as __MutAuditAls<number>;\n`;
            meta.calls.forEach((c, idx) => {
              const helperGuard = c.isAwait
                ? `(${alsVar}.getStore() === ${idx} ? (await Promise.resolve(undefined)) : (${c.recordText}))`
                : `(${alsVar}.getStore() === ${idx} ? Promise.resolve(undefined) : (${c.recordText}))`;
              const argTexts = n.arguments.map((a) => a.getText(sf));
              let callerWrap;
              if (argTexts.length === 0) {
                callerWrap = `${alsVar}.run(${idx}, () => (${n.getText(sf)}))`;
              } else if (ts.isPropertyAccessExpression(n.expression)) {
                const objText = n.expression.expression.getText(sf);
                const propName = n.expression.name.text;
                callerWrap = `((__mutObj: any, __mutArgs: any[]) => ${alsVar}.run(${idx}, () => __mutObj.${propName}(...__mutArgs)))(${objText}, [${argTexts.join(', ')}])`;
              } else {
                const fnText = n.expression.getText(sf);
                callerWrap = `((...__mutArgs: any[]) => ${alsVar}.run(${idx}, () => (${fnText})(...__mutArgs)))(${argTexts.join(', ')})`;
              }
              const edits = [
                { relPath: meta.relPath, start: 0, end: 0, replacement: alsHeader },
                { relPath: meta.relPath, start: c.recordStart, end: c.recordEnd, replacement: helperGuard },
                { relPath, start: n.getStart(sf), end: n.getEnd(), replacement: callerWrap },
              ];
              if (relPath !== meta.relPath) {
                edits.push({ relPath, start: 0, end: 0, replacement: alsHeader });
              }
              ordinal += 1;
              targets.push({
                id: makeTargetId('audit', relPath, enclosingFn, line, ordinal),
                category: 'audit',
                relPath,
                line,
                enclosingFn,
                description: `omit audit-only #${idx + 1} inside ${meta.fnName}(...)${actionHint}`,
                snippet: compactSnippet(n.getText(sf)),
                edits,
              });
            });
          }
        } else if (matchedMultiKey) {
          const meta = multiEffectAuditHelpers.get(matchedMultiKey);
          if (n.arguments.length === 0) {
            diagnostics.push({
              kind: 'unresolved_audit_call',
              relPath,
              line: getLine(sf, n.getStart(sf)),
              callee: callee ?? meta.fnName,
              reason: `multi-effect audit helper ${meta.fnName}() called with 0 arguments`,
            });
          } else {
            const optsArg = n.arguments[n.arguments.length - 1];
            const line = getLine(sf, n.getStart(sf));
            const enclosingFn = getEnclosingFunctionName(n);
            const actionHint = extractActionHint(n, sf);

            if (meta.calls.length === 1) {
              const c = meta.calls[0];
              const flagGuard = `if (!(${meta.paramName} as { __mutSkipAudit?: boolean }).__mutSkipAudit) { ${c.recordText}; }`;
              const callerEdit = ts.isObjectLiteralExpression(optsArg)
                ? {
                    relPath,
                    start: optsArg.getStart(sf) + 1,
                    end: optsArg.getStart(sf) + 1,
                    replacement: ' __mutSkipAudit: true,',
                  }
                : {
                    relPath,
                    start: optsArg.getStart(sf),
                    end: optsArg.getEnd(),
                    replacement: `{ ...(${optsArg.getText(sf)}), __mutSkipAudit: true }`,
                  };
              ordinal += 1;
              targets.push({
                id: makeTargetId('audit', relPath, enclosingFn, line, ordinal),
                category: 'audit',
                relPath,
                line,
                enclosingFn,
                description: `omit audit-only inside ${meta.fnName}(...)${actionHint}`,
                snippet: compactSnippet(n.getText(sf)),
                edits: [
                  {
                    relPath: meta.relPath,
                    start: c.recordStart,
                    end: c.recordEnd,
                    replacement: flagGuard,
                  },
                  callerEdit,
                ],
              });
            } else {
              meta.calls.forEach((c, idx) => {
                const flagGuard = `if ((${meta.paramName} as { __mutSkipAuditIdx?: number }).__mutSkipAuditIdx !== ${idx}) { ${c.recordText}; }`;
                const callerEdit = ts.isObjectLiteralExpression(optsArg)
                  ? {
                      relPath,
                      start: optsArg.getStart(sf) + 1,
                      end: optsArg.getStart(sf) + 1,
                      replacement: ` __mutSkipAuditIdx: ${idx},`,
                    }
                  : {
                      relPath,
                      start: optsArg.getStart(sf),
                      end: optsArg.getEnd(),
                      replacement: `{ ...(${optsArg.getText(sf)}), __mutSkipAuditIdx: ${idx} }`,
                    };
                ordinal += 1;
                targets.push({
                  id: makeTargetId('audit', relPath, enclosingFn, line, ordinal),
                  category: 'audit',
                  relPath,
                  line,
                  enclosingFn,
                  description: `omit audit-only #${idx + 1} inside ${meta.fnName}(...)${actionHint}`,
                  snippet: compactSnippet(n.getText(sf)),
                  edits: [
                    {
                      relPath: meta.relPath,
                      start: c.recordStart,
                      end: c.recordEnd,
                      replacement: flagGuard,
                    },
                    callerEdit,
                  ],
                });
              });
            }
          }
        } else if (
          callee &&
          (callee === 'recordAuditLog' || AUDIT_HELPER_NAME_RE.test(callee)) &&
          resolvedKeys.length === 0 &&
          !(ts.isIdentifier(n.expression) && modIndex.hasLocalDeclaredFn(relPath, callee)) &&
          !(
            ts.isPropertyAccessExpression(n.expression) &&
            ts.isIdentifier(n.expression.expression) &&
            modIndex.isShadowedNamespaceImport(relPath, n.expression.expression.text, n)
          )
        ) {
          diagnostics.push({
            kind: 'unresolved_audit_call',
            relPath,
            line: getLine(sf, n.getStart(sf)),
            callee,
            reason: `Could not resolve audit call target "${callee}" to a known declaration, import, or re-export`,
          });
        }
      }

      // Category 2 & 3
      if (ts.isIfStatement(n)) {
        const line = getLine(sf, n.getStart(sf));
        const enclosingFn = getEnclosingFunctionName(n);
        const branchTag = getEnclosingBranchTag(n, sf);
        const cond = n.expression;
        const condText = cond.getText(sf);

        const denyOnThen =
          isDirectDenialBranch(n.thenStatement, sf) ||
          hasNestedDirectDenial(n.thenStatement, sf);
        const denyOnElse = n.elseStatement ? isDirectDenialBranch(n.elseStatement, sf) : false;
        const isAuthzGuard =
          hasDirectAuthzPredicate(cond, sf, authzScopeMap) && (denyOnThen || denyOnElse);

        if (isAuthzGuard) {
          const replacement = denyOnThen ? 'false' : 'true';
          const structural = extractIfStructuralIdentity(n, sf);
          ordinal += 1;
          targets.push({
            id: makeTargetId('authz', relPath, enclosingFn, line, ordinal),
            category: 'authz',
            relPath,
            line,
            enclosingFn,
            ...(branchTag ? { branchTag } : {}),
            description: `bypass authz if (${compactSnippet(condText, 70)}) -> ${replacement}`,
            snippet: compactSnippet(condText),
            fullCondition: structural.fullCondition,
            statementText: structural.statementText,
            precedingStatementText: structural.precedingStatementText,
            followingStatementText: structural.followingStatementText,
            enclosingIfHeader: structural.enclosingIfHeader,
            ancestorPrecedingStatements: structural.ancestorPrecedingStatements,
            edits: [{ relPath, start: cond.getStart(sf), end: cond.getEnd(), replacement }],
          });
        }

        const inWorkerScope =
          !HTTP_ENTRY_FILES.has(relPath) &&
          (workerCliFile || isInsideFunctionKeySet(n, relPath, workerOnlyFns));
        if (
          inWorkerScope &&
          isDirectStopBranch(n.thenStatement, sf, condText, isAsyncOrMethodContext(n)) &&
          !isAuthzGuard
        ) {
          ordinal += 1;
          targets.push({
            id: makeTargetId('worker_cli_guard', relPath, enclosingFn, line, ordinal),
            category: 'worker_cli_guard',
            relPath,
            line,
            enclosingFn,
            ...(branchTag ? { branchTag } : {}),
            description: `disable stop guard if (${compactSnippet(condText, 70)}) -> false`,
            snippet: compactSnippet(condText),
            edits: [{ relPath, start: cond.getStart(sf), end: cond.getEnd(), replacement: 'false' }],
          });
        }
      }

      ts.forEachChild(n, visit);
    }

    visit(sf);
  }

  return { targets, diagnostics };
}

export function discoverSecurityMutationTargetsFromFiles(fileEntries) {
  const { targets, diagnostics } = inspectSecurityMutationTargetsFromFiles(fileEntries);
  Object.defineProperty(targets, 'diagnostics', {
    value: diagnostics,
    enumerable: false,
    configurable: true,
  });
  return targets;
}

function extractActionHint(callNode, sf) {
  const argsText = callNode.arguments.map((a) => a.getText(sf)).join(', ');
  const actionMatch = argsText.match(/action\s*:\s*(['"`])([^'"`]+)\1/);
  if (actionMatch) return ` [action=${actionMatch[2]}]`;
  const ternaryActionMatch = argsText.match(
    /action\s*:\s*[^,\n}]*\?\s*(['"`])([^'"`]+)\1\s*:\s*(['"`])([^'"`]+)\3/
  );
  if (ternaryActionMatch) return ` [action=${ternaryActionMatch[2]}|${ternaryActionMatch[4]}]`;
  return '';
}

/**
 * Non-exclusive double-defense grouping: a shared outer guard (e.g. `finalizeToolResponse`)
 * may belong to multiple single-invariant groups, each verified by its own `requiredKilledBy`.
 */
export function groupDoubleDefenseTargets(targets, groups = DOUBLE_DEFENSE_GROUPS) {
  if (!groups || groups.length === 0) return targets;
  const coveredByGroup = new Set();
  const grouped = [];

  for (const group of groups) {
    const members = targets.filter((t) => group.match(t));
    if (members.length < 2) {
      continue;
    }
    for (const m of members) {
      if (!group.keepIndividual || !group.keepIndividual(m)) {
        coveredByGroup.add(m.id);
      }
    }
    grouped.push({
      id: `group:${group.id}`,
      category: members[0].category,
      relPath: [...new Set(members.map((m) => m.relPath))].join(','),
      line: members[0].line,
      enclosingFn: [...new Set(members.map((m) => m.enclosingFn))].join(','),
      description: `[double-defense: ${group.id}] ${group.reason} (${members.length} sites)`,
      snippet: members.map((m) => `${m.relPath}:${m.line}`).join(' + '),
      memberIds: members.map((m) => m.id),
      ...(group.requiredKilledBy ? { requiredKilledBy: group.requiredKilledBy } : {}),
      edits: members.flatMap((m) => m.edits),
    });
  }

  const remaining = targets.filter((t) => !coveredByGroup.has(t.id));
  return [...grouped, ...remaining];
}

const VALID_EXCLUSION_CLASSIFICATIONS = new Set([
  'duplicate_guard',
  'mathematically_equivalent',
  'unreachable_defense_in_depth',
]);

/**
 * Audited equivalent / unreachable defense-in-depth `authz` exclusions (Issue #51 PR 3/3).
 *
 * Production `apps/api-oltp/src/*` defense-in-depth checks are preserved verbatim.
 * Every entry MUST uniquely match EXACTLY ONE discovered target structurally via token-aware TS
 * normalization (preserving string/template/regex literal contents verbatim):
 * - exact complete AST condition equality (`fullCondition`, never truncated),
 * - exact complete `IfStatement` AST equality (`statementText`, never a substring),
 * - optional exact AST parent-`if` header (`enclosingIfHeader`) and/or immediately preceding
 *   sibling statement (`precedingStatementText`), and
 * - `requiredSourceInvariants` pinning non-adjacent locking, earlier-check, UUID-generation, or
 *   cross-file capability contracts whose drift invalidates the exclusion justification.
 * 0 matches (`stale_audited_exclusion`), missing prerequisite invariants (`stale_audited_exclusion`),
 * or >=2 matches (`ambiguous_audited_exclusion`) emit blocking diagnostics so drift fails closed.
 */
const UPLOAD_VERSION_CAPABILITY_INVARIANTS = {
  scope: 'file',
  relPath: 'domain/capabilities.ts',
  snippets: [
    "export const CAPABILITIES = [ 'folder.list', 'folder.traverse', 'folder.create', 'folder.rename', 'folder.move', 'folder.delete', 'folder.delete_root', 'folder.settings', 'item.preview', 'item.download', 'item.upload_new', 'item.upload_version', 'item.edit_content', 'item.rename', 'item.move', 'item.delete', 'metadata.edit', 'classification.edit', 'permission.view', 'permission.invite', 'permission.manage', 'share_link.create', 'share_link.manage', 'trash.restore', 'trash.purge', 'owner.transfer', ] as const;",
    'const OWNER_CAPABILITIES = capabilitySet(...CAPABILITIES);',
    "const CO_OWNER_CAPABILITIES = capabilitySet( ...CAPABILITIES.filter( (capability) => capability !== 'owner.transfer' && capability !== 'folder.delete_root' ) );",
    "const EDITOR_CAPABILITIES = capabilitySet( 'folder.list', 'folder.traverse', 'folder.create', 'folder.rename', 'folder.move', 'folder.delete', 'item.preview', 'item.download', 'item.upload_new', 'item.upload_version', 'item.edit_content', 'item.rename', 'item.move', 'item.delete', 'metadata.edit', 'classification.edit', 'permission.view', 'share_link.create', 'share_link.manage', 'trash.restore' );",
    "const VIEWER_UPLOADER_CAPABILITIES = capabilitySet( 'folder.list', 'folder.traverse', 'folder.create', 'item.preview', 'item.download', 'item.upload_new', 'item.upload_version', 'item.edit_content', 'permission.view', 'share_link.create' );",
    "const PREVIEWER_UPLOADER_CAPABILITIES = capabilitySet( 'folder.list', 'folder.traverse', 'folder.create', 'item.preview', 'item.upload_new' );",
    "const VIEWER_CAPABILITIES = capabilitySet( 'folder.list', 'folder.traverse', 'item.preview', 'item.download', 'permission.view' );",
    "const PREVIEWER_CAPABILITIES = capabilitySet( 'folder.list', 'folder.traverse', 'item.preview' );",
    "const UPLOADER_CAPABILITIES = capabilitySet( 'folder.list', 'folder.traverse', 'folder.create', 'item.upload_new' );",
    'export const ROLE_CAPABILITIES: Record<ResourceRole, ReadonlySet<Capability>> = { owner: OWNER_CAPABILITIES, co_owner: CO_OWNER_CAPABILITIES, editor: EDITOR_CAPABILITIES, viewer_uploader: VIEWER_UPLOADER_CAPABILITIES, previewer_uploader: PREVIEWER_UPLOADER_CAPABILITIES, viewer: VIEWER_CAPABILITIES, previewer: PREVIEWER_CAPABILITIES, uploader: UPLOADER_CAPABILITIES, };',
  ],
};

const UPLOAD_INIT_TARGET_FILE_ID_DECL_STMT =
  "const targetFileId = typeof body?.targetFileId === 'string' && body.targetFileId.trim().length > 0 ? body.targetFileId.trim() : null;";

const UPLOAD_INIT_TARGET_FILE_CONFLICT_POLICY_GUARD_STMT =
  "if (targetFileId && conflictPolicy !== 'new_version') { return c.json({ error: 'targetFileId is only allowed when conflictPolicy is new_version', code: 'INVALID_REQUEST' }, 400); }";

const UPLOAD_INIT_BASE_VERSION_CONFLICT_POLICY_GUARD_STMT =
  "if (expectedBaseVersionId !== null && conflictPolicy !== 'new_version') { return c.json({ error: 'expectedBaseVersionId is only allowed when conflictPolicy is new_version', code: 'INVALID_REQUEST' }, 400); }";

const UPLOAD_INIT_LIVE_TOKEN_GUARD_STMT =
  "if (effectiveUser.apiToken) { const initialScope = targetFileId !== null || expectedBaseVersionId !== null || conflictPolicy === 'new_version' ? 'files:version:create' : 'files:create'; const liveToken = await verifyApiTokenLiveInTx(tx, { tenantId: effectiveUser.tenantId, tokenId: effectiveUser.apiToken.id, userId: effectiveUser.id, requiredScope: initialScope, folderId, lockMode: 'share', }); if (!liveToken.ok) { if (!(liveToken.code === 'TOKEN_SCOPE_INSUFFICIENT' && conflictPolicy === 'new_version' && targetFileId === null && expectedBaseVersionId === null)) { if (liveToken.code === 'TOKEN_FOLDER_OUT_OF_SCOPE') { throw new OltpDomainError('FOLDER_NOT_FOUND', 404, 'Target folder not found'); } throw new OltpDomainError(liveToken.code, liveToken.status, liveToken.message); } } }";

const UPLOAD_INIT_PRECHECK_IF_STMT =
  "if (conflictPolicy === 'fail' || conflictPolicy === 'rename') { if (effectiveUser.apiToken && !tokenHasScope(effectiveUser.apiToken.scopes, 'files:create')) { throw new OltpDomainError('TOKEN_SCOPE_INSUFFICIENT', 403, 'API token lacks required scope: files:create'); } if (!can(folderAccess.capabilities, 'item.upload_new')) { throw new OltpDomainError('FORBIDDEN', 403, 'Forbidden: item.upload_new required'); } } else if (targetFileId !== null || expectedBaseVersionId !== null) { if (effectiveUser.apiToken && !tokenHasScope(effectiveUser.apiToken.scopes, 'files:version:create')) { throw new OltpDomainError('TOKEN_SCOPE_INSUFFICIENT', 403, 'API token lacks required scope: files:version:create'); } if (!can(folderAccess.capabilities, 'item.upload_version')) { throw new OltpDomainError('FORBIDDEN', 403, 'Forbidden: item.upload_version required'); } } else { if (effectiveUser.apiToken && !tokenHasScope(effectiveUser.apiToken.scopes, 'files:version:create')) { throw new OltpDomainError('TOKEN_SCOPE_INSUFFICIENT', 403, 'API token lacks required scope: files:version:create'); } if (!can(folderAccess.capabilities, 'item.upload_version')) { throw new OltpDomainError('FORBIDDEN', 403, 'Forbidden: item.upload_version required'); } }";

export const AUDITED_EQUIVALENT_AUTHZ_EXCLUSIONS = [
  {
    id: 'draflow:executeHostBusinessCommitInTx:self_approval',
    category: 'authz',
    relPath: 'repositories/draflow-governance-repository.ts',
    enclosingFn: 'executeHostBusinessCommitInTx',
    fullCondition: 'approval.decided_by === operation.requested_by',
    statementText:
      "if (approval.decided_by === operation.requested_by) { return { status: 'refused', reason: 'SELF_APPROVAL_FORBIDDEN: requester cannot approve own operation', }; }",
    enclosingIfHeader: 'then of if (requireApprovalReceipt)',
    requiredSourceInvariants: [
      {
        scope: 'function',
        relPath: 'repositories/draflow-governance-repository.ts',
        functionName: 'decideGovernanceApproval',
        snippets: [
          'if (admin.id === operation.requested_by)',
          "code: 'SELF_APPROVAL_FORBIDDEN'",
        ],
      },
      {
        scope: 'function',
        relPath: 'repositories/draflow-governance-repository.ts',
        functionName: 'triggerGovernanceEvent',
        snippets: ['requireApprovalReceipt: false'],
      },
    ],
    classification: 'unreachable_defense_in_depth',
    reason:
      'Within the requireApprovalReceipt=true branch (entered only from decideGovernanceApproval; the other caller at L2154 sets requireApprovalReceipt: false), decideGovernanceApproval already rejected self-approval by comparing admin.id === operation.requested_by on the locked operation row.',
  },
  {
    id: 'version-retention:verifyAndAuditMcpDelivery:liveTokenRow_user_status',
    category: 'authz',
    relPath: 'repositories/version-retention-repository.ts',
    enclosingFn: 'verifyAndAuditMcpDelivery',
    fullCondition: "liveTokenRow.user_status !== 'active'",
    statementText:
      "if (liveTokenRow.user_status !== 'active') { return persistDenied( 'ACCOUNT_SUSPENDED', 403, 'FORBIDDEN', 'Access denied by policy' ); }",
    requiredSourceInvariants: [
      {
        scope: 'ancestor_statement',
        relPath: 'repositories/version-retention-repository.ts',
        snippets: [
          'const { user: liveUser, epoch } = await loadLiveUserAndEpochInTx( tx, caller.tenantId, caller.id, { lockUser: true, lockTenant: true, asOf: postLockNow } );',
        ],
      },
      {
        scope: 'function',
        relPath: 'repositories/version-retention-repository.ts',
        functionName: 'loadLiveUserAndEpochInTx',
        snippets: [
          'const row = await (opts?.lockUser ? userQuery.forShare() : userQuery).executeTakeFirst();',
          "if (!row || row.status !== 'active') { throw new OltpDomainError('UNAUTHORIZED', 401, 'Active user required'); }",
        ],
      },
    ],
    classification: 'unreachable_defense_in_depth',
    reason:
      'loadLiveUserAndEpochInTx already acquired users FOR SHARE for the same user_id and threw 401 UNAUTHORIZED for any non-active status earlier in the same transaction; the row lock prevents concurrent suspension before this check.',
  },
  {
    id: 'web-bff:uploadInitReplay:replayPolicyRes_ok',
    category: 'authz',
    relPath: 'web-bff-routes.ts',
    enclosingFn: 'registerWebBffRoutes',
    fullCondition: '!replayPolicyRes.ok',
    statementText:
      "if (!replayPolicyRes.ok) { throw new OltpDomainError('FOLDER_NOT_FOUND', 404, 'Target folder not found'); }",
    enclosingIfHeader: 'then of if (sessionOpen && sessionRow)',
    precedingStatementText:
      'const replayPolicyRes = await resolveEffectiveFolderAiPolicyInTx( tx, effectiveUser.tenantId, existingOp.folder_id );',
    requiredSourceInvariants: [
      {
        scope: 'ancestor_statement',
        relPath: 'web-bff-routes.ts',
        snippets: [
          'await lockTenantFolderHierarchy(tx, effectiveUser.tenantId);',
          "const opFolderAccess = await resolveTargetAccess( tx, effectiveUser, 'folder', existingOp.folder_id, { asOf: now } );",
          "if ( !opFolderAccess || !opFolderAccess.exists || opFolderAccess.deletedAt !== null || opFolderAccess.accessMode !== 'full' || !can(opFolderAccess.capabilities, opRequiredCap) ) { throw new OltpDomainError( 'FORBIDDEN', 403, `Forbidden: ${opRequiredCap} required` ); }",
        ],
      },
    ],
    classification: 'unreachable_defense_in_depth',
    reason:
      'Exclusive lockTenantFolderHierarchy is held before opFolderAccess confirms existingOp.folder_id is active with an intact closure, preventing concurrent folder deletion or move before resolveEffectiveFolderAiPolicyInTx.',
  },
  {
    id: 'web-bff:uploadInit:failRename_filesCreateScope',
    category: 'authz',
    relPath: 'web-bff-routes.ts',
    enclosingFn: 'registerWebBffRoutes',
    fullCondition: "effectiveUser.apiToken && !tokenHasScope(effectiveUser.apiToken.scopes, 'files:create')",
    statementText:
      "if (effectiveUser.apiToken && !tokenHasScope(effectiveUser.apiToken.scopes, 'files:create')) { throw new OltpDomainError( 'TOKEN_SCOPE_INSUFFICIENT', 403, 'API token lacks required scope: files:create' ); }",
    enclosingIfHeader: "then of if (conflictPolicy === 'fail' || conflictPolicy === 'rename')",
    requiredSourceInvariants: [
      {
        scope: 'ancestor_statement',
        relPath: 'web-bff-routes.ts',
        snippets: [
          UPLOAD_INIT_TARGET_FILE_ID_DECL_STMT,
          UPLOAD_INIT_TARGET_FILE_CONFLICT_POLICY_GUARD_STMT,
          UPLOAD_INIT_BASE_VERSION_CONFLICT_POLICY_GUARD_STMT,
          UPLOAD_INIT_LIVE_TOKEN_GUARD_STMT,
        ],
      },
    ],
    classification: 'unreachable_defense_in_depth',
    reason:
      'Input validation earlier in upload-init rejects targetFileId and expectedBaseVersionId whenever conflictPolicy !== new_version, so verifyApiTokenLiveInTx always enforces initialScope = files:create for fail/rename (and effectiveUser.apiToken.scopes is immutable in memory).',
  },
  {
    id: 'web-bff:uploadInit:targetFile_filesVersionCreateScope',
    category: 'authz',
    relPath: 'web-bff-routes.ts',
    enclosingFn: 'registerWebBffRoutes',
    fullCondition: "effectiveUser.apiToken && !tokenHasScope(effectiveUser.apiToken.scopes, 'files:version:create')",
    statementText:
      "if (effectiveUser.apiToken && !tokenHasScope(effectiveUser.apiToken.scopes, 'files:version:create')) { throw new OltpDomainError( 'TOKEN_SCOPE_INSUFFICIENT', 403, 'API token lacks required scope: files:version:create' ); }",
    enclosingIfHeader: 'then of if (targetFileId !== null || expectedBaseVersionId !== null)',
    requiredSourceInvariants: [
      {
        scope: 'ancestor_statement',
        relPath: 'web-bff-routes.ts',
        snippets: [UPLOAD_INIT_LIVE_TOKEN_GUARD_STMT],
      },
    ],
    classification: 'unreachable_defense_in_depth',
    reason:
      'Already enforced earlier in the same handler by verifyApiTokenLiveInTx with initialScope = files:version:create when targetFileId or expectedBaseVersionId is non-null.',
  },
  {
    id: 'web-bff:uploadInit:newFileBranch_itemUploadNew',
    category: 'authz',
    relPath: 'web-bff-routes.ts',
    enclosingFn: 'registerWebBffRoutes',
    fullCondition: "!can(folderAccess.capabilities, 'item.upload_new')",
    statementText:
      "if (!can(folderAccess.capabilities, 'item.upload_new')) { throw new OltpDomainError('FORBIDDEN', 403, 'Forbidden: item.upload_new required'); }",
    enclosingIfHeader: 'else of if (existing)',
    precedingStatementText:
      "if (effectiveUser.apiToken && !tokenHasScope(effectiveUser.apiToken.scopes, 'files:create')) { throw new OltpDomainError( 'TOKEN_SCOPE_INSUFFICIENT', 403, 'API token lacks required scope: files:create' ); }",
    requiredSourceInvariants: [
      {
        scope: 'ancestor_statement',
        relPath: 'web-bff-routes.ts',
        snippets: [UPLOAD_INIT_PRECHECK_IF_STMT],
      },
      UPLOAD_VERSION_CAPABILITY_INVARIANTS,
    ],
    classification: 'unreachable_defense_in_depth',
    reason:
      'Every role in domain/capabilities.ts that grants item.upload_version (already verified on the same in-memory folderAccess above) also grants item.upload_new.',
  },
  {
    id: 'web-bff:uploadInit:folderPolicyRes_ok',
    category: 'authz',
    relPath: 'web-bff-routes.ts',
    enclosingFn: 'registerWebBffRoutes',
    fullCondition: '!folderPolicyRes.ok',
    statementText:
      "if (!folderPolicyRes.ok) { throw new OltpDomainError('FOLDER_NOT_FOUND', 404, 'Target folder not found'); }",
    precedingStatementText:
      'const folderPolicyRes = await resolveEffectiveFolderAiPolicyInTx( tx, effectiveUser.tenantId, folderId );',
    requiredSourceInvariants: [
      {
        scope: 'ancestor_statement',
        relPath: 'web-bff-routes.ts',
        snippets: [
          'await lockTenantFolderHierarchy(tx, effectiveUser.tenantId);',
          "const folderAccess = await resolveTargetAccess(tx, effectiveUser, 'folder', folderId, { asOf: now, });",
          "if (!folderAccess || !folderAccess.exists || folderAccess.deletedAt !== null) { throw new OltpDomainError('FOLDER_NOT_FOUND', 404, 'Target folder not found'); }",
        ],
      },
    ],
    classification: 'unreachable_defense_in_depth',
    reason:
      'Exclusive lockTenantFolderHierarchy is held before folderAccess confirms folderId is active with an intact closure, preventing concurrent folder deletion or move before resolveEffectiveFolderAiPolicyInTx.',
  },
  {
    id: 'web-bff:uploadCompleteCatch:resolvedSessionId_guard',
    category: 'authz',
    relPath: 'repositories/sync-repository.ts',
    enclosingFn: 'completeWebUploadWithStore',
    fullCondition: '!resolvedSessionId',
    statementText: 'if (!resolvedSessionId) return null;',
    requiredSourceInvariants: [
      {
        scope: 'function',
        relPath: 'web-bff-routes.ts',
        functionName: 'registerWebBffRoutes',
        snippets: [
          'const sessionId = crypto.randomUUID();',
          "await tx.insertInto('sync_upload_sessions').values({ id: sessionId, tenant_id: effectiveUser.tenantId, actor_id: effectiveUser.id, folder_id: folderId, file_id: existingFileId, file_name: resolvedName, relative_path: resolvedName, mime_type: mimeType, expected_version: expectedVersion, expected_sha256: expectedSha256 ?? '0'.repeat(64), expected_sha256_required: Boolean(expectedSha256), requested_classification: requestedClassification, operation_id: operationId, total_size_bytes: String(sizeBytes), chunk_size_bytes: chunkSizeBytes, chunk_count: chunkCount, uploaded_chunks_json: {}, status: 'open', authz_epoch: liveEpoch, api_token_id: effectiveUser.apiToken?.id ?? null, expires_at: expiresAt, }).execute();",
        ],
      },
      {
        scope: 'function',
        relPath: 'repositories/sync-repository.ts',
        functionName: 'initSyncUpload',
        snippets: [
          'const sessionId = crypto.randomUUID();',
          "await tx.insertInto('sync_upload_sessions').values({ id: sessionId, tenant_id: user.tenantId, actor_id: user.id, folder_id: targetFolderId, file_id: existingFile?.id ?? null, file_name: parsedPath.fileName, relative_path: parsedPath.normalized, mime_type: mimeType, expected_version: expectedVersion, expected_sha256: expectedSha256, expected_sha256_required: true, requested_classification: requestedClassification, total_size_bytes: String(input.totalSizeBytes), chunk_size_bytes: input.chunkSizeBytes, chunk_count: input.chunkCount, uploaded_chunks_json: {}, status: 'open', authz_epoch: authzEpoch, api_token_id: user.apiToken?.id ?? null, expires_at: expiresAt, }).execute();",
        ],
      },
    ],
    classification: 'mathematically_equivalent',
    reason:
      "Application-generated sync_upload_sessions.id values are always non-empty UUIDs; when resolvedSessionId is '', bypassing the early return executes UPDATE sync_upload_sessions WHERE id = '' which updates 0 rows and returns null identically.",
  },
  {
    id: 'web-bff:computeGrantableRolesForCaller:owner_role_guard',
    category: 'authz',
    relPath: 'repositories/permission-repository.ts',
    enclosingFn: 'computeGrantableRolesForCaller',
    fullCondition: "role === 'owner' && input.callerRole !== 'owner' && !input.isAdmin",
    statementText: "if (role === 'owner' && input.callerRole !== 'owner' && !input.isAdmin) { return false; }",
    requiredSourceInvariants: [
      {
        scope: 'following_statement',
        relPath: 'repositories/permission-repository.ts',
        snippets: ['return capabilitiesForRole(role).every((cap) => callerCapSet.has(cap));'],
      },
      UPLOAD_VERSION_CAPABILITY_INVARIANTS,
    ],
    classification: 'mathematically_equivalent',
    reason:
      'In domain/capabilities.ts only owner holds owner.transfer and folder.delete_root, so the immediately following capabilitiesForRole(role).every(...) check already returns false for all non-owner callers.',
  },
  {
    id: 'sync:handleSyncChunkUploadError:aborted_null_guard',
    category: 'authz',
    relPath: 'repositories/sync-repository.ts',
    enclosingFn: 'handleSyncChunkUploadError',
    fullCondition: '!aborted',
    statementText: 'if (!aborted) return null;',
    requiredSourceInvariants: [
      {
        scope: 'following_statement',
        relPath: 'repositories/sync-repository.ts',
        snippets: [
          'const chunkKeys = await enqueueSessionChunksForDeletionInTx( tx, { tenantId: user.tenantId, chunks: Object.values(aborted.uploaded_chunks_json ?? {}), }, boss );',
        ],
      },
      {
        scope: 'function',
        relPath: 'repositories/sync-repository.ts',
        functionName: 'handleSyncChunkUploadError',
        snippets: [
          'return { sessionKey: `${user.tenantId}/${sessionId}`, chunkKeys }; }).catch(() => null);',
        ],
      },
    ],
    classification: 'mathematically_equivalent',
    reason:
      'The immediately following statement dereferences aborted.uploaded_chunks_json inside withTenantTransaction(...).catch(() => null), so bypassing this guard throws TypeError which is caught and returns null identically with zero DB writes or GC calls.',
  },
  {
    id: 'sync:handleSyncCommitError:aborted_null_guard',
    category: 'authz',
    relPath: 'repositories/sync-repository.ts',
    enclosingFn: 'handleSyncCommitError',
    fullCondition: '!aborted',
    statementText: 'if (!aborted) return null;',
    requiredSourceInvariants: [
      {
        scope: 'following_statement',
        relPath: 'repositories/sync-repository.ts',
        snippets: [
          'const chunkKeys = await enqueueSessionChunksForDeletionInTx( tx, { tenantId: user.tenantId, chunks: Object.values(aborted.uploaded_chunks_json ?? {}), }, boss );',
        ],
      },
      {
        scope: 'function',
        relPath: 'repositories/sync-repository.ts',
        functionName: 'handleSyncCommitError',
        snippets: [
          'return { sessionKey: `${user.tenantId}/${sessionId}`, chunkKeys }; }).catch(() => null);',
        ],
      },
    ],
    classification: 'mathematically_equivalent',
    reason:
      'The immediately following statement dereferences aborted.uploaded_chunks_json inside withTenantTransaction(...).catch(() => null), so bypassing this guard throws TypeError which is caught and returns null identically with zero DB writes or GC calls.',
  },
  {
    id: 'sync:completeWebUploadWithStore:aborted_null_guard',
    category: 'authz',
    relPath: 'repositories/sync-repository.ts',
    enclosingFn: 'completeWebUploadWithStore',
    fullCondition: '!aborted',
    statementText: 'if (!aborted) return null;',
    requiredSourceInvariants: [
      {
        scope: 'following_statement',
        relPath: 'repositories/sync-repository.ts',
        snippets: [
          'const chunkKeys = await enqueueSessionChunksForDeletionInTx( tx, { tenantId: user.tenantId, chunks: Object.values(aborted.uploaded_chunks_json ?? {}), }, boss );',
        ],
      },
      {
        scope: 'function',
        relPath: 'repositories/sync-repository.ts',
        functionName: 'completeWebUploadWithStore',
        snippets: [
          'return { sessionKey: `${user.tenantId}/${resolvedSessionId}`, chunkKeys }; }).catch(() => null)',
        ],
      },
    ],
    classification: 'mathematically_equivalent',
    reason:
      'The immediately following statement dereferences aborted.uploaded_chunks_json inside withTenantTransaction(...).catch(() => null), so bypassing this guard throws TypeError which is caught and returns null identically with zero DB writes or GC calls.',
  },
  {
    id: 'sync:completeWebUploadWithStore:webSnapshot_null_guard',
    category: 'authz',
    relPath: 'repositories/sync-repository.ts',
    enclosingFn: 'completeWebUploadWithStore',
    fullCondition: '!outcome.webSnapshot',
    statementText:
      "if (!outcome.webSnapshot) { throw new Error('commitSyncUpload omitted requested webSnapshot'); }",
    requiredSourceInvariants: [
      {
        scope: 'following_statement',
        relPath: 'repositories/sync-repository.ts',
        snippets: [
          'const { fileRow, fileAccess, operationRow, postCommitEpoch } = outcome.webSnapshot;',
        ],
      },
      {
        scope: 'function',
        relPath: 'repositories/sync-repository.ts',
        functionName: 'completeWebUploadWithStore',
        snippets: ['includeWebSnapshot: true,'],
      },
      {
        scope: 'function',
        relPath: 'repositories/sync-repository.ts',
        functionName: 'commitSyncUpload',
        snippets: [
          'if (input.includeWebSnapshot)',
          'webSnapshot = { fileRow: snapFileRow,',
          "status: 'committed',",
          'aiJobToSchedule, webSnapshot,',
        ],
      },
    ],
    classification: 'mathematically_equivalent',
    reason:
      'The immediately following destructuring throws TypeError if outcome.webSnapshot is undefined (neither Error nor TypeError is OltpDomainError), and commitSyncUpload always populates webSnapshot when includeWebSnapshot is true and status is committed.',
  },
];

const VALID_INVARIANT_SCOPES = new Set([
  'ancestor_statement',
  'following_statement',
  'function',
  'file',
]);

function extractNamedFunctionTokenLists(sf, functionName) {
  const found = [];
  function visit(node) {
    let name = null;
    if (ts.isFunctionDeclaration(node) && node.name) {
      name = node.name.text;
    } else if (
      ts.isVariableDeclaration(node) &&
      ts.isIdentifier(node.name) &&
      node.initializer &&
      (ts.isArrowFunction(node.initializer) || ts.isFunctionExpression(node.initializer))
    ) {
      name = node.name.text;
    }
    if (name === functionName) {
      found.push(normalizeTsTokenList('', node, sf));
    }
    ts.forEachChild(node, visit);
  }
  visit(sf);
  return found;
}

export function applyAuditedEquivalentExclusions(
  targets,
  fileEntries,
  exclusions = AUDITED_EQUIVALENT_AUTHZ_EXCLUSIONS
) {
  if (!exclusions || exclusions.length === 0) {
    return { targets, excludedTargets: [], diagnostics: [] };
  }
  const sourceByRelPath = new Map();
  const sfByRelPath = new Map();
  const normalizedTokenListByRelPath = new Map();
  const functionTokenListsCache = new Map();
  for (const entry of fileEntries) {
    sourceByRelPath.set(entry.relPath, entry.sourceText);
  }
  const getSourceFile = (relPath) => {
    if (!sfByRelPath.has(relPath)) {
      const raw = sourceByRelPath.get(relPath);
      sfByRelPath.set(
        relPath,
        typeof raw === 'string'
          ? ts.createSourceFile(relPath, raw, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
          : null
      );
    }
    return sfByRelPath.get(relPath);
  };
  const getNormalizedTokenList = (relPath) => {
    if (!normalizedTokenListByRelPath.has(relPath)) {
      const sf = getSourceFile(relPath);
      normalizedTokenListByRelPath.set(relPath, sf ? normalizeTsTokenList('', sf, sf) : null);
    }
    return normalizedTokenListByRelPath.get(relPath);
  };
  const getNamedFunctionTokenLists = (relPath, fnName) => {
    const key = `${relPath}::${fnName}`;
    if (!functionTokenListsCache.has(key)) {
      const sf = getSourceFile(relPath);
      functionTokenListsCache.set(key, sf ? extractNamedFunctionTokenLists(sf, fnName) : null);
    }
    return functionTokenListsCache.get(key);
  };

  const diagnostics = [];
  const excludedByTargetId = new Map();
  const seenExclusionIds = new Set();

  for (const ex of exclusions) {
    const hasValidOptionalHeader =
      ex?.enclosingIfHeader === undefined ||
      (typeof ex.enclosingIfHeader === 'string' && ex.enclosingIfHeader.trim().length > 0);
    const hasValidOptionalPreceding =
      ex?.precedingStatementText === undefined ||
      (typeof ex.precedingStatementText === 'string' && ex.precedingStatementText.trim().length > 0);
    const hasValidOptionalInvariants =
      ex?.requiredSourceInvariants === undefined ||
      (Array.isArray(ex.requiredSourceInvariants) &&
        ex.requiredSourceInvariants.every(
          (inv) =>
            inv &&
            VALID_INVARIANT_SCOPES.has(inv.scope) &&
            typeof inv.relPath === 'string' &&
            inv.relPath.trim().length > 0 &&
            (inv.scope !== 'function' ||
              (typeof inv.functionName === 'string' && inv.functionName.trim().length > 0)) &&
            Array.isArray(inv.snippets) &&
            inv.snippets.length > 0 &&
            inv.snippets.every((s) => typeof s === 'string' && s.trim().length > 0)
        ));
    if (
      !ex ||
      typeof ex.id !== 'string' ||
      !ex.id.trim() ||
      !['audit', 'authz', 'worker_cli_guard'].includes(ex.category) ||
      typeof ex.relPath !== 'string' ||
      !ex.relPath.trim() ||
      typeof ex.enclosingFn !== 'string' ||
      !ex.enclosingFn.trim() ||
      typeof ex.fullCondition !== 'string' ||
      !ex.fullCondition.trim() ||
      typeof ex.statementText !== 'string' ||
      !ex.statementText.trim() ||
      !hasValidOptionalHeader ||
      !hasValidOptionalPreceding ||
      !hasValidOptionalInvariants ||
      !VALID_EXCLUSION_CLASSIFICATIONS.has(ex.classification) ||
      typeof ex.reason !== 'string' ||
      !ex.reason.trim()
    ) {
      diagnostics.push({
        kind: 'malformed_audited_exclusion',
        relPath: ex?.relPath ?? '<unknown>',
        line: 0,
        callee: ex?.id ?? '<unnamed>',
        reason:
          'Audited exclusion entry is missing required fields (id, category, relPath, enclosingFn, fullCondition, statementText, classification, reason)',
      });
      continue;
    }
    if (seenExclusionIds.has(ex.id)) {
      diagnostics.push({
        kind: 'duplicate_audited_exclusion',
        relPath: ex.relPath,
        line: 0,
        callee: ex.id,
        reason: `Duplicate audited exclusion id "${ex.id}"`,
      });
      continue;
    }
    seenExclusionIds.add(ex.id);

    const expectedCond = normalizeTsTokens(ex.fullCondition);
    const expectedStmt = normalizeTsTokens(ex.statementText);
    const expectedHeader = ex.enclosingIfHeader ? normalizeEnclosingIfHeader(ex.enclosingIfHeader) : null;
    const expectedPrev = ex.precedingStatementText
      ? normalizeTsTokens(ex.precedingStatementText)
      : null;

    const matches = targets.filter((t) => {
      if (t.category !== ex.category) return false;
      if (t.relPath !== ex.relPath) return false;
      if (t.enclosingFn !== ex.enclosingFn) return false;
      if (!Array.isArray(t.edits) || t.edits.length !== 1 || t.edits[0].relPath !== ex.relPath) {
        return false;
      }
      const src = sourceByRelPath.get(ex.relPath);
      if (typeof src !== 'string') return false;
      const actualCond =
        typeof t.fullCondition === 'string'
          ? t.fullCondition
          : normalizeTsTokens(src.slice(t.edits[0].start, t.edits[0].end));
      if (actualCond !== expectedCond) return false;
      if (typeof t.statementText !== 'string' || t.statementText !== expectedStmt) {
        return false;
      }
      if (expectedHeader && t.enclosingIfHeader !== expectedHeader) {
        return false;
      }
      if (expectedPrev && (typeof t.precedingStatementText !== 'string' || t.precedingStatementText !== expectedPrev)) {
        return false;
      }
      return true;
    });

    if (matches.length === 0) {
      diagnostics.push({
        kind: 'stale_audited_exclusion',
        relPath: ex.relPath,
        line: 0,
        callee: ex.id,
        reason: `Audited exclusion "${ex.id}" matched 0 targets (source changed or guard removed; re-audit required)`,
      });
      continue;
    }
    if (matches.length > 1) {
      diagnostics.push({
        kind: 'ambiguous_audited_exclusion',
        relPath: ex.relPath,
        line: matches[0].line,
        callee: ex.id,
        reason: `Audited exclusion "${ex.id}" matched ${matches.length} targets (lines ${matches.map((m) => m.line).join(', ')}); structural selectors must uniquely pin 1 site`,
      });
      continue;
    }

    if (ex.requiredSourceInvariants) {
      const matchedTarget = matches[0];
      let failedInvariant = null;
      for (const inv of ex.requiredSourceInvariants) {
        if (inv.scope === 'ancestor_statement') {
          const stmts = Array.isArray(matchedTarget.ancestorPrecedingStatements)
            ? matchedTarget.ancestorPrecedingStatements
            : [];
          let searchFrom = 0;
          for (const snippet of inv.snippets) {
            const normSnippet = normalizeTsTokens(snippet);
            const foundIdx = stmts.indexOf(normSnippet, searchFrom);
            if (foundIdx === -1) {
              failedInvariant = `${inv.relPath} (ancestor_statement) missing ordered prerequisite "${snippet.slice(0, 80)}"`;
              break;
            }
            searchFrom = foundIdx + 1;
          }
        } else if (inv.scope === 'following_statement') {
          const actualFollowing =
            typeof matchedTarget.followingStatementText === 'string'
              ? matchedTarget.followingStatementText
              : '';
          for (const snippet of inv.snippets) {
            if (actualFollowing !== normalizeTsTokens(snippet)) {
              failedInvariant = `${inv.relPath} (following_statement) mismatch "${snippet.slice(0, 80)}"`;
              break;
            }
          }
        } else if (inv.scope === 'function') {
          const fnBodies = getNamedFunctionTokenLists(inv.relPath, inv.functionName);
          if (!fnBodies || fnBodies.length === 0) {
            failedInvariant = `${inv.relPath} missing function "${inv.functionName}"`;
          } else {
            const matchedFn = fnBodies.some((bodyTokens) => {
              let searchFrom = 0;
              for (const snippet of inv.snippets) {
                const needleTokens = normalizeTsTokenList(snippet);
                const foundIdx = findTokenSubsequence(bodyTokens, needleTokens, searchFrom);
                if (foundIdx === -1) return false;
                searchFrom = foundIdx + needleTokens.length;
              }
              return true;
            });
            if (!matchedFn) {
              failedInvariant = `${inv.relPath}#${inv.functionName} missing ordered prerequisite(s)`;
            }
          }
        } else {
          const fileTokens = getNormalizedTokenList(inv.relPath);
          if (fileTokens === null) {
            failedInvariant = `${inv.relPath} (source file missing)`;
          } else {
            for (const snippet of inv.snippets) {
              const needleTokens = normalizeTsTokenList(snippet);
              if (findTokenSubsequence(fileTokens, needleTokens, 0) === -1) {
                failedInvariant = `${inv.relPath} missing prerequisite "${snippet.slice(0, 80)}"`;
                break;
              }
            }
          }
        }
        if (failedInvariant) break;
      }
      if (failedInvariant) {
        diagnostics.push({
          kind: 'stale_audited_exclusion',
          relPath: ex.relPath,
          line: matchedTarget.line,
          callee: ex.id,
          reason: `Audited exclusion "${ex.id}" prerequisite invariant drifted: ${failedInvariant} (re-audit required)`,
        });
        continue;
      }
    }

    const matched = matches[0];
    if (excludedByTargetId.has(matched.id)) {
      diagnostics.push({
        kind: 'duplicate_audited_exclusion',
        relPath: ex.relPath,
        line: matched.line,
        callee: ex.id,
        reason: `Target ${matched.id} matched by multiple audited exclusions ("${excludedByTargetId.get(matched.id).exclusionId}" and "${ex.id}")`,
      });
      continue;
    }
    excludedByTargetId.set(matched.id, {
      exclusionId: ex.id,
      targetId: matched.id,
      category: matched.category,
      relPath: matched.relPath,
      line: matched.line,
      enclosingFn: matched.enclosingFn,
      description: matched.description,
      classification: ex.classification,
      reason: ex.reason,
    });
  }

  const activeTargets = targets.filter((t) => !excludedByTargetId.has(t.id));
  const excludedTargets = [...excludedByTargetId.values()];
  return { targets: activeTargets, excludedTargets, diagnostics };
}

export function discoverSecurityMutationTargets(srcRoot, options = {}) {
  const fileEntries = walkTsFiles(srcRoot, srcRoot);
  const { targets: rawTargets, diagnostics } = inspectSecurityMutationTargetsFromFiles(fileEntries);
  const groups = options.groups ?? DOUBLE_DEFENSE_GROUPS;
  const grouped = groupDoubleDefenseTargets(rawTargets, groups);
  const exclusions =
    options.exclusions !== undefined ? options.exclusions : AUDITED_EQUIVALENT_AUTHZ_EXCLUSIONS;
  const {
    targets: activeTargets,
    excludedTargets,
    diagnostics: exclusionDiagnostics,
  } = applyAuditedEquivalentExclusions(grouped, fileEntries, exclusions);
  const allDiagnostics = [...diagnostics, ...exclusionDiagnostics];
  Object.defineProperty(activeTargets, 'diagnostics', {
    value: allDiagnostics,
    enumerable: false,
    configurable: true,
  });
  Object.defineProperty(activeTargets, 'excludedTargets', {
    value: excludedTargets,
    enumerable: false,
    configurable: true,
  });
  return activeTargets;
}

export function applyEditsToSource(sourceText, edits) {
  const sorted = [...edits].sort((a, b) => b.start - a.start);
  for (let i = 1; i < sorted.length; i += 1) {
    if (sorted[i].end > sorted[i - 1].start) {
      throw new Error(
        `Overlapping mutation edits: [${sorted[i].start},${sorted[i].end}] vs [${sorted[i - 1].start},${sorted[i - 1].end}]`
      );
    }
  }
  let out = sourceText;
  for (const edit of sorted) {
    out = out.slice(0, edit.start) + edit.replacement + out.slice(edit.end);
  }
  return out;
}

export function transpileValidCheck(relPath, sourceText) {
  const result = ts.transpileModule(sourceText, {
    fileName: relPath,
    reportDiagnostics: true,
    compilerOptions: {
      target: ts.ScriptTarget.ES2022,
      module: ts.ModuleKind.ES2022,
      moduleResolution: ts.ModuleResolutionKind.Bundler,
      isolatedModules: true,
    },
  });
  const errors = (result.diagnostics ?? []).filter(
    (d) => d.category === ts.DiagnosticCategory.Error
  );
  return { ok: errors.length === 0, errors };
}

export function transpileTsToJs(relPath, sourceText) {
  const result = ts.transpileModule(sourceText, {
    fileName: relPath,
    reportDiagnostics: true,
    compilerOptions: {
      target: ts.ScriptTarget.ES2022,
      module: ts.ModuleKind.ES2022,
      moduleResolution: ts.ModuleResolutionKind.Bundler,
      isolatedModules: true,
      sourceMap: false,
    },
  });
  const errors = (result.diagnostics ?? []).filter(
    (d) => d.category === ts.DiagnosticCategory.Error
  );
  if (errors.length > 0) {
    const msg = errors
      .map((e) => (typeof e.messageText === 'string' ? e.messageText : e.messageText.messageText))
      .join('; ');
    throw new Error(`Transpile failed for ${relPath}: ${msg}`);
  }
  return result.outputText;
}

function matchesRequiredKill(name, requiredKilledBy) {
  if (!requiredKilledBy) return true;
  if (requiredKilledBy instanceof RegExp) return requiredKilledBy.test(name);
  return String(name).includes(String(requiredKilledBy));
}

/**
 * Strictly classifies a Vitest process outcome.
 * - Any non-empty `suite.message` (unknown teardown/file errors) classifies as `'error'` (or `'timeout'`).
 * - Runtime errors are only attributed as `'killed'` when the FIRST non-builtin stack origin frame
 *   lies directly inside `/src/<mutatedRelPath>:` (explicitly marked `mutated_source_runtime_error`).
 * - If `requiredKilledBy` is specified, at least one valid failed test must match it; otherwise returns `'survived'`.
 */
export function classifyMutationFailure({
  stdout = '',
  stderr = '',
  timedOut = false,
  signal = null,
  mutatedRelPaths = [],
  requiredKilledBy = null,
  vitestJson = null,
}) {
  const stripAnsi = (s) => s.replace(/\u001b\[[0-9;]*m/g, '');
  const combined = stripAnsi(`${stdout}\n${stderr}`);

  if (timedOut || TIMEOUT_ERROR_PATTERNS.some((re) => re.test(combined))) {
    return {
      status: 'timeout',
      detail: 'timeout',
      killedBy: 'timeout',
      snippet: combined.slice(-400).trim() || null,
    };
  }

  if (signal) {
    return {
      status: 'error',
      detail: `process_signal:${signal}`,
      killedBy: null,
      snippet: combined.slice(-400).trim() || null,
    };
  }

  const matchedInfra = INFRA_ERROR_PATTERNS.find((re) => re.test(combined));
  if (matchedInfra) {
    return {
      status: 'error',
      detail: `infra_error:${matchedInfra.source}`,
      killedBy: null,
      snippet: combined.slice(-400).trim() || null,
    };
  }

  if (!vitestJson || typeof vitestJson !== 'object' || !Array.isArray(vitestJson.testResults)) {
    return {
      status: 'error',
      detail: 'missing_vitest_json',
      killedBy: null,
      snippet: combined.slice(-400).trim() || null,
    };
  }

  const failedTests = [];
  for (const suite of vitestJson.testResults) {
    if (!suite || typeof suite !== 'object') {
      return {
        status: 'error',
        detail: 'malformed_vitest_json',
        killedBy: null,
        snippet: 'suite entry is not an object',
      };
    }
    const suiteMsg = typeof suite.message === 'string' ? stripAnsi(suite.message).trim() : '';
    if (suiteMsg) {
      if (TIMEOUT_ERROR_PATTERNS.some((re) => re.test(suiteMsg))) {
        return {
          status: 'timeout',
          detail: 'suite_timeout',
          killedBy: suite.name ?? 'timeout',
          snippet: suiteMsg.slice(0, 260),
        };
      }
      return {
        status: 'error',
        detail: 'suite_error',
        killedBy: null,
        snippet: suiteMsg.slice(0, 260),
      };
    }

    if (suite.assertionResults !== undefined && !Array.isArray(suite.assertionResults)) {
      return {
        status: 'error',
        detail: 'malformed_vitest_json',
        killedBy: null,
        snippet: 'suite.assertionResults is not an array',
      };
    }
    const suiteAssertions = suite.assertionResults ?? [];
    if (suite.status === 'failed' && suiteAssertions.length === 0) {
      return {
        status: 'error',
        detail: 'suite_load_error',
        killedBy: null,
        snippet: combined.slice(-400).trim() || null,
      };
    }

    for (const t of suiteAssertions) {
      if (!t || typeof t !== 'object') {
        return {
          status: 'error',
          detail: 'malformed_vitest_json',
          killedBy: null,
          snippet: 'assertionResult entry is not an object',
        };
      }
      if (t.status !== 'failed') continue;
      if (!Array.isArray(t.failureMessages) || t.failureMessages.length === 0) {
        return {
          status: 'error',
          detail: 'empty_failure_message',
          killedBy: null,
          snippet: t.fullName ?? t.title ?? suite.name ?? null,
        };
      }
      let assertionKillDetail = null;
      for (const rawMsg of t.failureMessages) {
        const msg = stripAnsi(String(rawMsg));
        if (TIMEOUT_ERROR_PATTERNS.some((re) => re.test(msg))) {
          return {
            status: 'timeout',
            detail: 'test_timeout',
            killedBy: t.fullName ?? t.title ?? 'timeout',
            snippet: msg.slice(0, 260),
          };
        }
        if (INFRA_ERROR_PATTERNS.some((re) => re.test(msg))) {
          return {
            status: 'error',
            detail: 'infra_error_in_assertion',
            killedBy: null,
            snippet: msg.slice(0, 260),
          };
        }
        if (!isAssertionFailureMessage(msg)) {
          if (t.failureMessages.length === 1 && isMutatedSourceRuntimeError(msg, mutatedRelPaths)) {
            assertionKillDetail = 'mutated_source_runtime_error';
          } else {
            return {
              status: 'error',
              detail: 'non_assertion_failure',
              killedBy: null,
              snippet: msg.slice(0, 260),
            };
          }
        }
      }
      failedTests.push({
        name: t.fullName ?? t.title ?? suite.name,
        msg: stripAnsi(String(t.failureMessages[0])),
        detail: assertionKillDetail,
      });
    }
  }

  if (failedTests.length > 0) {
    if (requiredKilledBy) {
      const matched = failedTests.find((f) => matchesRequiredKill(f.name, requiredKilledBy));
      if (!matched) {
        return {
          status: 'survived',
          detail: 'required_test_passed',
          killedBy: null,
          snippet: `Other test failed (${failedTests[0].name}), but required test ${String(requiredKilledBy)} did not fail`,
        };
      }
      return {
        status: 'killed',
        detail: matched.detail,
        killedBy: matched.name,
        snippet: matched.msg.slice(0, 260) || null,
      };
    }
    const primary = failedTests.find((f) => f.detail === null) ?? failedTests[0];
    return {
      status: 'killed',
      detail: primary.detail,
      killedBy: primary.name,
      snippet: primary.msg.slice(0, 260) || null,
    };
  }

  return {
    status: 'error',
    detail: 'unclassified_failure',
    killedBy: null,
    snippet: combined.slice(-400).trim() || null,
  };
}
