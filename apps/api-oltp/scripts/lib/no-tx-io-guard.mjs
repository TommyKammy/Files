import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const ts = require('../../node_modules/typescript');

export const FORBIDDEN_TX_IO_METHODS = new Set([
  'putChunk',
  'getChunk',
  'deleteSessionChunks',
  'putObject',
  'getObject',
  'deleteObject',
  'getObjectSlice',
  'headObject',
  'listKeysByPrefix',
  'inspect',
  'classify',
  'issueViewerToken',
]);

export const FORBIDDEN_TX_IO_FUNCTIONS = new Set(['fetch', 'fetchFn', 'oidcFetch']);

/**
 * Transitional allowlist strictly pinned to exact call signatures in the delivery paths
 * scheduled for Issue #44 PR 2/2. Zero new entries are permitted. PR 2/2 empties this array.
 */
export const TRANSITIONAL_TX_IO_ALLOWLIST = [
  {
    relPath: 'repositories/sync-repository.ts',
    scope: 'downloadSyncChunk',
    method: 'getObjectSlice',
    signature: 'store.getObjectSlice(objRow.object_key, 0, totalSizeBytes)',
    expectedCount: 1,
    targetIssue: '#44 PR 2/2',
  },
  {
    relPath: 'repositories/sync-repository.ts',
    scope: 'downloadSyncChunk',
    method: 'getObjectSlice',
    signature:
      'store.getObjectSlice(objRow.object_key, input.offset, input.length, delegateByObjectKey ? { ifMatchEtag: verdict.inspectedObjectEtag } : undefined)',
    expectedCount: 1,
    targetIssue: '#44 PR 2/2',
  },
  {
    relPath: 'repositories/sync-repository.ts',
    scope: 'downloadSyncChunk',
    method: 'getObjectSlice',
    signature: 'store.getObjectSlice(objRow.object_key, input.offset, input.length)',
    expectedCount: 1,
    targetIssue: '#44 PR 2/2',
  },
  {
    relPath: 'repositories/sync-repository.ts',
    scope: 'downloadSyncChunk',
    method: 'inspect',
    signature:
      'inspector.inspect({ tenantId: user.tenantId, fileId: fileRow.id, fileVersion: String(fileRow.version), fileName: fileRow.name, mimeType: fileRow.mime_type, classification: fileRow.classification, objectKey: objRow.object_key, expectedSha256: objRow.content_sha256, bytes: fullBytes, dlpRules: activeDlpRows, })',
    expectedCount: 1,
    targetIssue: '#44 PR 2/2',
  },
  {
    relPath: 'web-bff-routes.ts',
    scope: 'handleFileContent',
    method: 'getObjectSlice',
    signature: 'syncObjectStore.getObjectSlice(objRow.object_key, 0, expectedLen)',
    expectedCount: 1,
    targetIssue: '#44 PR 2/2',
  },
  {
    relPath: 'web-bff-routes.ts',
    scope: 'handleFileContent',
    method: 'inspect',
    signature:
      'syncContentInspector.inspect({ tenantId: user.tenantId, fileId: fileRow.id, fileVersion: String(objRow.file_version), fileName: fileRow.name, mimeType: objRow.mime_type || fileRow.mime_type, classification: fileRow.classification, expectedSha256: objRow.content_sha256, bytes, dlpRules: activeDlpRows, })',
    expectedCount: 1,
    targetIssue: '#44 PR 2/2',
  },
];

const MAX_REF_DEPTH = 16;

function collectSourceFiles(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const abs = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      collectSourceFiles(abs, out);
    } else if (entry.isFile() && entry.name.endsWith('.ts') && !entry.name.endsWith('.d.ts')) {
      out.push(abs);
    }
  }
  return out;
}

function unwrapExpression(expr) {
  let cur = expr;
  while (
    cur &&
    (ts.isParenthesizedExpression(cur) ||
      ts.isAsExpression(cur) ||
      ts.isSatisfiesExpression(cur) ||
      ts.isNonNullExpression(cur) ||
      ts.isTypeAssertionExpression(cur))
  ) {
    cur = cur.expression;
  }
  return cur;
}

function normalizeCallSignature(callNode, sourceFile) {
  const printer = ts.createPrinter({ removeComments: true });
  const raw = printer.printNode(ts.EmitHint.Expression, callNode, sourceFile);
  return raw.replace(/\s+/g, ' ').trim();
}

function hasTransactionParameter(fnNode) {
  if (!fnNode.parameters || fnNode.parameters.length === 0) return false;
  return fnNode.parameters.some((param) => {
    const typeNode = param.type;
    if (!typeNode) return false;
    if (ts.isTypeReferenceNode(typeNode) && ts.isIdentifier(typeNode.typeName)) {
      return typeNode.typeName.text === 'Transaction';
    }
    return false;
  });
}

function isWithTenantTransactionTarget(expr, resolveRef) {
  if (!expr) return { match: false, boundArgLists: [] };
  if (ts.isIdentifier(expr) && expr.text === 'withTenantTransaction') {
    return { match: true, boundArgLists: [[]] };
  }
  const access = extractStaticAccessedName(expr);
  if (access && access.name === 'withTenantTransaction') {
    return { match: true, boundArgLists: [[]] };
  }
  const refKey = resolveStaticRefKey(expr);
  if (refKey && resolveRef) {
    const resolved = resolveRef(refKey);
    if (resolved.isTxWrapper) {
      return {
        match: true,
        boundArgLists:
          resolved.txWrapperBoundArgLists.length > 0 ? resolved.txWrapperBoundArgLists : [[]],
      };
    }
  }
  return { match: false, boundArgLists: [] };
}

function extractWithTenantTransactionCall(node, resolveRef) {
  if (!ts.isCallExpression(node)) return null;
  let { target, boundArgs } = unwrapBindChain(node.expression);
  let callArgs = [...node.arguments];
  if (target) {
    const access = extractStaticAccessedName(target);
    if (access && (access.name === 'call' || access.name === 'apply') && access.receiver) {
      const inner = unwrapBindChain(access.receiver);
      target = inner.target;
      boundArgs = [...inner.boundArgs, ...boundArgs];
      if (access.name === 'call') {
        callArgs = node.arguments.slice(1);
      } else if (node.arguments.length >= 2) {
        const argArr = unwrapExpression(node.arguments[1]);
        callArgs = argArr && ts.isArrayLiteralExpression(argArr) ? [...argArr.elements] : [];
      } else {
        callArgs = [];
      }
    }
  }
  const matched = isWithTenantTransactionTarget(target, resolveRef);
  if (!matched.match) return null;
  const callbackArgs = [];
  const seen = new Set();
  for (const prefixArgs of matched.boundArgLists) {
    const effectiveArgs = [...prefixArgs, ...boundArgs, ...callArgs];
    const cb = effectiveArgs[2];
    if (cb && !seen.has(cb)) {
      seen.add(cb);
      callbackArgs.push(cb);
    }
  }
  return { callbackArgs, callArgSet: seen };
}

function isTransactionBuilderExpr(expr, txBuilderVars) {
  const cur0 = unwrapExpression(expr);
  if (!cur0) return false;
  if (ts.isConditionalExpression(cur0)) {
    return (
      isTransactionBuilderExpr(cur0.whenTrue, txBuilderVars) ||
      isTransactionBuilderExpr(cur0.whenFalse, txBuilderVars)
    );
  }
  if (ts.isIdentifier(cur0)) {
    return txBuilderVars.has(cur0.text);
  }
  let cur = cur0;
  while (ts.isCallExpression(cur)) {
    const callee = unwrapExpression(cur.expression);
    if (ts.isPropertyAccessExpression(callee)) {
      if (callee.name.text === 'transaction') {
        return true;
      }
      cur = unwrapExpression(callee.expression);
      continue;
    }
    if (
      ts.isElementAccessExpression(callee) &&
      ts.isStringLiteralLike(callee.argumentExpression)
    ) {
      if (callee.argumentExpression.text === 'transaction') {
        return true;
      }
      cur = unwrapExpression(callee.expression);
      continue;
    }
    break;
  }
  return ts.isIdentifier(cur) && txBuilderVars.has(cur.text);
}

function isTransactionExecuteCall(node, txBuilderVars) {
  if (!ts.isCallExpression(node) || node.arguments.length < 1) {
    return false;
  }
  const callee = unwrapExpression(node.expression);
  let methodName = null;
  let targetExpr = null;
  if (ts.isPropertyAccessExpression(callee)) {
    methodName = callee.name.text;
    targetExpr = callee.expression;
  } else if (
    ts.isElementAccessExpression(callee) &&
    ts.isStringLiteralLike(callee.argumentExpression)
  ) {
    methodName = callee.argumentExpression.text;
    targetExpr = callee.expression;
  }
  if (methodName !== 'execute' || !targetExpr) {
    return false;
  }
  return isTransactionBuilderExpr(targetExpr, txBuilderVars);
}

function resolveHttpRouteScope(callNode) {
  if (
    ts.isCallExpression(callNode) &&
    ts.isPropertyAccessExpression(callNode.expression) &&
    ['get', 'post', 'put', 'patch', 'delete'].includes(callNode.expression.name.text) &&
    callNode.arguments.length >= 2 &&
    ts.isStringLiteralLike(callNode.arguments[0])
  ) {
    return `${callNode.expression.name.text.toUpperCase()} ${callNode.arguments[0].text}`;
  }
  return null;
}

function isFunctionLike(node) {
  return (
    ts.isFunctionDeclaration(node) ||
    ts.isFunctionExpression(node) ||
    ts.isArrowFunction(node) ||
    ts.isMethodDeclaration(node)
  );
}

function extractFunctionName(node, parent) {
  if (ts.isFunctionDeclaration(node) && node.name) return node.name.text;
  if (ts.isMethodDeclaration(node) && ts.isIdentifier(node.name)) return node.name.text;
  if (parent && ts.isVariableDeclaration(parent) && ts.isIdentifier(parent.name)) {
    return parent.name.text;
  }
  return null;
}

function extractStaticAccessedName(expr) {
  const unwrapped = unwrapExpression(expr);
  if (!unwrapped) return null;
  if (ts.isPropertyAccessExpression(unwrapped)) {
    return { receiver: unwrapExpression(unwrapped.expression), name: unwrapped.name.text };
  }
  if (ts.isElementAccessExpression(unwrapped)) {
    const arg = unwrapExpression(unwrapped.argumentExpression);
    if (arg && ts.isStringLiteralLike(arg)) {
      return { receiver: unwrapExpression(unwrapped.expression), name: arg.text };
    }
  }
  return null;
}

function getForbiddenMethodFromMemberAccess(expr) {
  const access = extractStaticAccessedName(expr);
  if (!access) return null;
  if (FORBIDDEN_TX_IO_METHODS.has(access.name)) {
    return access.name;
  }
  if (
    access.receiver &&
    ts.isIdentifier(access.receiver) &&
    access.receiver.text === 'globalThis' &&
    FORBIDDEN_TX_IO_FUNCTIONS.has(access.name)
  ) {
    return access.name;
  }
  return null;
}

function resolveStaticRefKey(expr, depth = 0) {
  if (depth > MAX_REF_DEPTH) return null;
  const unwrapped = unwrapExpression(expr);
  if (!unwrapped) return null;
  if (ts.isIdentifier(unwrapped)) return unwrapped.text;
  const access = extractStaticAccessedName(unwrapped);
  if (access && access.receiver) {
    const base = resolveStaticRefKey(access.receiver, depth + 1);
    if (base) return `${base}.${access.name}`;
  }
  return null;
}

function unwrapBindChain(expr) {
  let cur = unwrapExpression(expr);
  let boundArgs = [];
  for (let depth = 0; depth <= MAX_REF_DEPTH && cur && ts.isCallExpression(cur); depth += 1) {
    const access = extractStaticAccessedName(cur.expression);
    if (access && access.name === 'bind' && access.receiver) {
      boundArgs = [...cur.arguments.slice(1), ...boundArgs];
      cur = unwrapExpression(access.receiver);
      continue;
    }
    break;
  }
  return { target: cur, boundArgs };
}

function unwrapBindTarget(expr) {
  return unwrapBindChain(expr).target;
}

function collectBindingsAndTxBuilders(sourceFile) {
  const namedFns = new Map();
  const aliases = new Map();
  const aliasBoundArgs = new Map();
  const forbiddenRefs = new Map();
  const txBuilderVars = new Set();

  const registerNamedFn = (name, fnNode) => {
    const list = namedFns.get(name) ?? [];
    if (!list.includes(fnNode)) {
      list.push(fnNode);
      namedFns.set(name, list);
    }
  };

  const registerAlias = (fromName, toName, boundArgs = []) => {
    if (!fromName || !toName || fromName === toName) return;
    let targets = aliases.get(fromName);
    if (!targets) {
      targets = new Set();
      aliases.set(fromName, targets);
    }
    targets.add(toName);
    const edgeKey = `${fromName}=>${toName}`;
    let argLists = aliasBoundArgs.get(edgeKey);
    if (!argLists) {
      argLists = [];
      aliasBoundArgs.set(edgeKey, argLists);
    }
    argLists.push(boundArgs);
  };

  const registerObjectLiteral = (prefix, objExpr, depth) => {
    if (!prefix || depth > MAX_REF_DEPTH) return;
    for (const prop of objExpr.properties) {
      if (ts.isMethodDeclaration(prop) && ts.isIdentifier(prop.name)) {
        registerNamedFn(`${prefix}.${prop.name.text}`, prop);
      } else if (ts.isPropertyAssignment(prop) && prop.initializer) {
        const propName = ts.isIdentifier(prop.name)
          ? prop.name.text
          : ts.isStringLiteralLike(prop.name)
            ? prop.name.text
            : null;
        if (propName) {
          recordRefValue(`${prefix}.${propName}`, prop.initializer, depth + 1);
        }
      } else if (ts.isShorthandPropertyAssignment(prop)) {
        registerAlias(`${prefix}.${prop.name.text}`, prop.name.text);
      }
    }
  };

  const recordRefValue = (lhsName, rhsExpr, depth = 0) => {
    if (depth > MAX_REF_DEPTH) return;
    const { target: init, boundArgs } = unwrapBindChain(rhsExpr);
    if (!init) return;
    if (isFunctionLike(init)) {
      registerNamedFn(lhsName, init);
      return;
    }
    if (ts.isObjectLiteralExpression(init)) {
      registerObjectLiteral(lhsName, init, depth + 1);
      return;
    }
    const directForbidden = getForbiddenMethodFromMemberAccess(init);
    if (directForbidden) {
      forbiddenRefs.set(lhsName, directForbidden);
      return;
    }
    if (ts.isIdentifier(init) && FORBIDDEN_TX_IO_FUNCTIONS.has(init.text)) {
      forbiddenRefs.set(lhsName, init.text);
      return;
    }
    const refKey = resolveStaticRefKey(init);
    if (refKey) {
      registerAlias(lhsName, refKey, boundArgs);
    }
  };

  const scan = (node) => {
    if (ts.isFunctionDeclaration(node) && node.name) {
      registerNamedFn(node.name.text, node);
    } else if (ts.isVariableDeclaration(node) && node.initializer) {
      const init = unwrapExpression(node.initializer);
      if (ts.isIdentifier(node.name)) {
        if (init) {
          recordRefValue(node.name.text, init, 0);
        }
        if (init && isTransactionBuilderExpr(init, txBuilderVars)) {
          txBuilderVars.add(node.name.text);
        }
      } else if (ts.isObjectBindingPattern(node.name) && init) {
        const initRef = resolveStaticRefKey(init);
        for (const el of node.name.elements) {
          if (!ts.isIdentifier(el.name)) continue;
          const localName = el.name.text;
          const propName =
            el.propertyName && ts.isIdentifier(el.propertyName)
              ? el.propertyName.text
              : el.propertyName && ts.isStringLiteralLike(el.propertyName)
                ? el.propertyName.text
                : localName;
          if (
            FORBIDDEN_TX_IO_METHODS.has(propName) ||
            (initRef === 'globalThis' && FORBIDDEN_TX_IO_FUNCTIONS.has(propName))
          ) {
            forbiddenRefs.set(localName, propName);
          }
          if (initRef) {
            registerAlias(localName, `${initRef}.${propName}`);
          }
        }
      }
    } else if (
      ts.isImportSpecifier(node) &&
      node.propertyName &&
      ts.isIdentifier(node.propertyName) &&
      node.propertyName.text === 'withTenantTransaction'
    ) {
      registerAlias(node.name.text, 'withTenantTransaction');
    } else if (
      ts.isBinaryExpression(node) &&
      node.operatorToken.kind === ts.SyntaxKind.EqualsToken
    ) {
      const rightInit = unwrapExpression(node.right);
      const lhsKey = resolveStaticRefKey(node.left);
      if (rightInit && lhsKey) {
        recordRefValue(lhsKey, rightInit, 0);
        if (ts.isIdentifier(node.left) && isTransactionBuilderExpr(rightInit, txBuilderVars)) {
          txBuilderVars.add(node.left.text);
        }
      }
    }
    ts.forEachChild(node, scan);
  };

  scan(sourceFile);

  // Second pass so tx builder reassignments across statements resolve cleanly.
  const rescanBuilders = (node) => {
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
      const init = unwrapExpression(node.initializer);
      if (init && isTransactionBuilderExpr(init, txBuilderVars)) {
        txBuilderVars.add(node.name.text);
      }
    } else if (
      ts.isBinaryExpression(node) &&
      node.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
      ts.isIdentifier(node.left) &&
      isTransactionBuilderExpr(node.right, txBuilderVars)
    ) {
      txBuilderVars.add(node.left.text);
    }
    ts.forEachChild(node, rescanBuilders);
  };
  rescanBuilders(sourceFile);

  // Demand-driven, cycle-safe & depth-bounded resolver (R6-P2-04 / R6-P3-01):
  // never eagerly expands prefix aliases, so shadowed cyclic variables like
  // `const ops = { run() {} }; const box = { ops }; function f() { const ops = box; }`
  // always terminate immediately in finite time.
  const resolveRef = (key) => {
    const fns = [];
    const seenFns = new Set();
    let forbiddenMethod = null;
    let isTxWrapper = false;
    const txWrapperBoundArgLists = [];
    const visitedKeys = new Set();

    const walk = (curKey, depth, accBoundArgs) => {
      if (!curKey || depth > MAX_REF_DEPTH || visitedKeys.has(curKey)) return;
      visitedKeys.add(curKey);
      if (curKey === 'withTenantTransaction' || curKey.endsWith('.withTenantTransaction')) {
        isTxWrapper = true;
        txWrapperBoundArgLists.push(accBoundArgs);
      }

      const directFns = namedFns.get(curKey);
      if (directFns) {
        for (const fnNode of directFns) {
          if (!seenFns.has(fnNode)) {
            seenFns.add(fnNode);
            fns.push(fnNode);
          }
        }
      }
      if (!forbiddenMethod && forbiddenRefs.has(curKey)) {
        forbiddenMethod = forbiddenRefs.get(curKey);
      }

      const directAliases = aliases.get(curKey);
      if (directAliases) {
        for (const target of directAliases) {
          const edgeArgs = aliasBoundArgs.get(`${curKey}=>${target}`) ?? [[]];
          for (const extra of edgeArgs) {
            walk(target, depth + 1, [...extra, ...accBoundArgs]);
          }
        }
      }

      // Resolve dotted prefix aliases on demand (`another.run` -> `ops.run` -> `read`).
      let dotIdx = curKey.indexOf('.');
      while (dotIdx > 0) {
        const prefix = curKey.slice(0, dotIdx);
        const suffix = curKey.slice(dotIdx + 1);
        const prefixAliases = aliases.get(prefix);
        if (prefixAliases) {
          for (const target of prefixAliases) {
            walk(`${target}.${suffix}`, depth + 1, accBoundArgs);
          }
        }
        dotIdx = curKey.indexOf('.', dotIdx + 1);
      }
    };

    walk(key, 0, []);
    return { fns, forbiddenMethod, isTxWrapper, txWrapperBoundArgLists };
  };

  return { resolveRef, txBuilderVars };
}

export function scanNoTxIoSource(relPath, sourceText, allowlist = TRANSITIONAL_TX_IO_ALLOWLIST) {
  const sourceFile = ts.createSourceFile(
    relPath,
    sourceText,
    ts.ScriptTarget.Latest,
    true,
    ts.ScriptKind.TS
  );

  const { resolveRef, txBuilderVars } = collectBindingsAndTxBuilders(sourceFile);
  const findings = [];
  const seenFindings = new Set();
  const visitedInTxFns = new Set();

  const resolveCallTarget = (expr) => {
    const unwrapped = unwrapBindTarget(expr);
    if (!unwrapped) return null;
    const direct = getForbiddenMethodFromMemberAccess(unwrapped);
    if (direct) return direct;
    if (ts.isIdentifier(unwrapped) && FORBIDDEN_TX_IO_FUNCTIONS.has(unwrapped.text)) {
      return unwrapped.text;
    }
    const refKey = resolveStaticRefKey(unwrapped);
    if (refKey) {
      return resolveRef(refKey).forbiddenMethod;
    }
    return null;
  };

  const recordFinding = (node, method, scopeStack) => {
    const pos = node.getStart(sourceFile);
    const { line } = sourceFile.getLineAndCharacterOfPosition(pos);
    const scope = scopeStack.length > 0 ? scopeStack[scopeStack.length - 1] : '<module>';
    const signature = normalizeCallSignature(node, sourceFile);
    const dedupeKey = `${node.getStart(sourceFile)}:${node.end}::${scope}::${method}`;
    if (seenFindings.has(dedupeKey)) return;
    seenFindings.add(dedupeKey);
    findings.push({ relPath, line: line + 1, scope, method, signature });
  };

  const recordIfForbidden = (callNode, scopeStack) => {
    const calleeTarget = unwrapBindTarget(callNode.expression);
    let method = resolveCallTarget(calleeTarget);
    if (!method && calleeTarget) {
      const access = extractStaticAccessedName(calleeTarget);
      if (access && (access.name === 'call' || access.name === 'apply') && access.receiver) {
        method = resolveCallTarget(access.receiver);
      }
    }
    if (!method) return;
    recordFinding(callNode, method, scopeStack);
  };

  const visitCallbackInTx = (callbackArg, txNode, scopeStack) => {
    const rawUnwrapped = unwrapExpression(callbackArg);
    if (!rawUnwrapped) return;
    if (ts.isConditionalExpression(rawUnwrapped)) {
      visit(rawUnwrapped.condition, rawUnwrapped, false, scopeStack);
      visitCallbackInTx(rawUnwrapped.whenTrue, txNode, scopeStack);
      visitCallbackInTx(rawUnwrapped.whenFalse, txNode, scopeStack);
      return;
    }
    const directMethod = resolveCallTarget(rawUnwrapped);
    if (directMethod) {
      recordFinding(rawUnwrapped, directMethod, scopeStack);
      return;
    }
    const unwrapped = unwrapBindTarget(rawUnwrapped);
    if (!unwrapped) return;
    if (isFunctionLike(unwrapped)) {
      ts.forEachChild(unwrapped, (child) => visit(child, unwrapped, true, scopeStack));
      return;
    }
    const refKey = resolveStaticRefKey(unwrapped);
    if (refKey) {
      const { fns } = resolveRef(refKey);
      if (fns.length > 0) {
        for (const fnNode of fns) {
          if (visitedInTxFns.has(fnNode)) continue;
          visitedInTxFns.add(fnNode);
          const fnScopes = [...scopeStack, refKey];
          ts.forEachChild(fnNode, (child) => visit(child, fnNode, true, fnScopes));
        }
        return;
      }
      if (ts.isIdentifier(unwrapped)) {
        return;
      }
    }
    visit(unwrapped, txNode, true, scopeStack);
  };

  const visit = (node, parent, inTx, scopeStack) => {
    let nextScopes = scopeStack;
    if (ts.isCallExpression(node)) {
      const routeScope = resolveHttpRouteScope(node);
      if (routeScope) {
        nextScopes = [...scopeStack, routeScope];
      }
    }
    if (isFunctionLike(node)) {
      const fnName = extractFunctionName(node, parent);
      if (fnName) {
        nextScopes = [...nextScopes, fnName];
      }
      const nextInTx = inTx || hasTransactionParameter(node);
      ts.forEachChild(node, (child) => visit(child, node, nextInTx, nextScopes));
      return;
    }

    const txCall = extractWithTenantTransactionCall(node, resolveRef);
    if (txCall) {
      for (const arg of node.arguments) {
        if (!txCall.callArgSet.has(arg)) {
          visit(arg, node, inTx, nextScopes);
        }
      }
      for (const cb of txCall.callbackArgs) {
        visitCallbackInTx(cb, node, nextScopes);
      }
      return;
    }

    if (isTransactionExecuteCall(node, txBuilderVars)) {
      const [callbackArg, ...rest] = node.arguments;
      visit(node.expression, node, inTx, nextScopes);
      if (callbackArg) {
        visitCallbackInTx(callbackArg, node, nextScopes);
      }
      for (const extra of rest) visit(extra, node, inTx, nextScopes);
      return;
    }

    if (ts.isCallExpression(node) && inTx) {
      recordIfForbidden(node, nextScopes);
      const calleeTarget = unwrapBindTarget(node.expression);
      let refKey = calleeTarget ? resolveStaticRefKey(calleeTarget) : null;
      const access = calleeTarget ? extractStaticAccessedName(calleeTarget) : null;
      if (access && (access.name === 'call' || access.name === 'apply') && access.receiver) {
        const boundReceiver = unwrapBindTarget(access.receiver);
        refKey = boundReceiver ? resolveStaticRefKey(boundReceiver) : null;
      }
      if (refKey) {
        const { fns } = resolveRef(refKey);
        for (const fnNode of fns) {
          if (visitedInTxFns.has(fnNode)) continue;
          visitedInTxFns.add(fnNode);
          const helperScopes = [...nextScopes, refKey];
          ts.forEachChild(fnNode, (child) => visit(child, fnNode, true, helperScopes));
        }
      }
    }

    ts.forEachChild(node, (child) => visit(child, node, inTx, nextScopes));
  };

  visit(sourceFile, undefined, false, []);
  return findings;
}

export function scanNoTxIo(srcDir, allowlist = TRANSITIONAL_TX_IO_ALLOWLIST) {
  const absSrc = path.resolve(srcDir);
  const files = collectSourceFiles(absSrc)
    .map((abs) => ({
      abs,
      relPath: path.relative(absSrc, abs).split(path.sep).join('/'),
    }))
    .filter(({ relPath }) => !relPath.startsWith('db/migrations/') && relPath !== 'db/types.ts')
    .sort((a, b) => a.relPath.localeCompare(b.relPath));

  const findings = [];
  for (const file of files) {
    const text = fs.readFileSync(file.abs, 'utf8');
    findings.push(...scanNoTxIoSource(file.relPath, text, allowlist));
  }

  const malformedAllowlist = [];
  const allowCounts = new Map();
  for (const entry of allowlist) {
    if (
      !entry ||
      typeof entry.relPath !== 'string' ||
      typeof entry.scope !== 'string' ||
      typeof entry.method !== 'string' ||
      typeof entry.signature !== 'string' ||
      entry.signature.trim().length === 0 ||
      !Number.isSafeInteger(entry.expectedCount) ||
      entry.expectedCount < 1
    ) {
      malformedAllowlist.push(entry);
      continue;
    }
    const key = `${entry.relPath}::${entry.scope}::${entry.method}::${entry.signature}`;
    allowCounts.set(key, (allowCounts.get(key) ?? 0) + entry.expectedCount);
  }

  const actualByKey = new Map();
  for (const finding of findings) {
    const key = `${finding.relPath}::${finding.scope}::${finding.method}::${finding.signature}`;
    const bucket = actualByKey.get(key) ?? [];
    bucket.push(finding);
    actualByKey.set(key, bucket);
  }

  const violations = [];
  for (const [key, list] of actualByKey.entries()) {
    const expected = allowCounts.get(key) ?? 0;
    if (list.length > expected) {
      violations.push({
        key,
        expectedCount: expected,
        actualCount: list.length,
        findings: list,
      });
    }
  }

  const staleAllowlist = [];
  for (const [key, expected] of allowCounts.entries()) {
    const actual = actualByKey.get(key)?.length ?? 0;
    if (actual < expected) {
      staleAllowlist.push({ key, expectedCount: expected, actualCount: actual });
    }
  }

  const totalAllowlistedExpected = [...allowCounts.values()].reduce((a, b) => a + b, 0);
  return {
    ok:
      violations.length === 0 &&
      staleAllowlist.length === 0 &&
      malformedAllowlist.length === 0,
    scannedFiles: files.length,
    totalFindings: findings.length,
    totalAllowlistedExpected,
    findings,
    violations,
    staleAllowlist,
    malformedAllowlist,
  };
}
