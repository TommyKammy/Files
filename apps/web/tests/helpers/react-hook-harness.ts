import Module from 'node:module';
import path from 'node:path';

type DependencyList = ReadonlyArray<unknown> | undefined;
type EffectCleanup = void | (() => void);
type EffectCallback = () => EffectCleanup;

interface HookSlot {
  value?: unknown;
  deps?: DependencyList;
  cleanup?: EffectCleanup;
  kind: 'state' | 'ref' | 'effect' | 'memo' | 'callback';
}

interface PendingEffect {
  slot: HookSlot;
  callback: EffectCallback;
  deps: DependencyList;
}

export interface HookHarness<TProps, TResult> {
  render: (props: TProps) => TResult;
  readonly current: TResult;
  flush: (ticks?: number) => Promise<void>;
  remountEffects: () => TResult;
  unmount: () => void;
}

function depsChanged(prev: DependencyList, next: DependencyList): boolean {
  if (prev === undefined || next === undefined) return true;
  if (prev.length !== next.length) return true;
  for (let i = 0; i < prev.length; i += 1) {
    if (!Object.is(prev[i], next[i])) return true;
  }
  return false;
}

export function createMockReact() {
  let slots: HookSlot[] = [];
  let cursor = 0;
  let dirty = false;
  let pendingEffects: PendingEffect[] = [];

  function nextSlot<T extends HookSlot['kind']>(kind: T): HookSlot {
    const idx = cursor;
    cursor += 1;
    const existing = slots[idx];
    if (existing) {
      return existing;
    }
    const created: HookSlot = { kind };
    slots[idx] = created;
    return created;
  }

  const react = {
    useState<T>(initialState: T | (() => T)): [T, (next: T | ((prev: T) => T)) => void] {
      const slot = nextSlot('state');
      if (!('initialized' in slot)) {
        slot.value =
          typeof initialState === 'function'
            ? (initialState as () => T)()
            : initialState;
        (slot as HookSlot & { initialized?: boolean }).initialized = true;
      }
      const setState = (next: T | ((prev: T) => T)) => {
        const currentVal = slot.value as T;
        const resolved =
          typeof next === 'function'
            ? (next as (prev: T) => T)(currentVal)
            : next;
        if (!Object.is(currentVal, resolved)) {
          slot.value = resolved;
          dirty = true;
        }
      };
      return [slot.value as T, setState];
    },
    useRef<T>(initialValue: T): { current: T } {
      const slot = nextSlot('ref');
      if (!('initialized' in slot)) {
        slot.value = { current: initialValue };
        (slot as HookSlot & { initialized?: boolean }).initialized = true;
      }
      return slot.value as { current: T };
    },
    useEffect(callback: EffectCallback, deps?: DependencyList): void {
      const slot = nextSlot('effect');
      if (depsChanged(slot.deps, deps)) {
        pendingEffects.push({ slot, callback, deps });
      }
    },
    useMemo<T>(factory: () => T, deps?: DependencyList): T {
      const slot = nextSlot('memo');
      if (slot.deps === undefined || depsChanged(slot.deps, deps)) {
        slot.value = factory();
        slot.deps = deps;
      }
      return slot.value as T;
    },
    useCallback<T extends (...args: never[]) => unknown>(
      callback: T,
      deps?: DependencyList
    ): T {
      const slot = nextSlot('callback');
      if (slot.deps === undefined || depsChanged(slot.deps, deps)) {
        slot.value = callback;
        slot.deps = deps;
      }
      return slot.value as T;
    },
  };

  function runRender<T>(fn: () => T): T {
    cursor = 0;
    dirty = false;
    pendingEffects = [];
    const result = fn();
    return result;
  }

  function runEffects(): void {
    const effects = pendingEffects;
    pendingEffects = [];
    for (const item of effects) {
      if (typeof item.slot.cleanup === 'function') {
        item.slot.cleanup();
      }
      item.slot.deps = item.deps;
      item.slot.cleanup = item.callback();
    }
  }

  function cleanupEffectsOnly(): void {
    for (const slot of slots) {
      if (slot.kind === 'effect') {
        if (typeof slot.cleanup === 'function') {
          slot.cleanup();
          slot.cleanup = undefined;
        }
        slot.deps = undefined;
      }
    }
    pendingEffects = [];
  }

  function cleanupAll(): void {
    cleanupEffectsOnly();
    slots = [];
    dirty = false;
  }

  return {
    react,
    runRender,
    runEffects,
    isDirty: () => dirty,
    cleanupEffectsOnly,
    cleanupAll,
  };
}

export function mountHook<TProps, TResult>(
  hook: (props: TProps) => TResult,
  initialProps: TProps,
  reactRuntime: ReturnType<typeof createMockReact>
): HookHarness<TProps, TResult> {
  let latestProps = initialProps;
  let latestResult: TResult;

  const renderCycle = (props: TProps): TResult => {
    latestProps = props;
    for (let i = 0; i < 16; i += 1) {
      latestResult = reactRuntime.runRender(() => hook(latestProps));
      reactRuntime.runEffects();
      if (!reactRuntime.isDirty()) {
        return latestResult;
      }
    }
    throw new Error('Hook harness exceeded maximum re-render iterations');
  };

  latestResult = renderCycle(initialProps);

  return {
    render: (props: TProps) => renderCycle(props),
    get current() {
      return latestResult;
    },
    flush: async (ticks = 12) => {
      for (let i = 0; i < ticks; i += 1) {
        await new Promise<void>((resolve) => setImmediate(resolve));
        if (reactRuntime.isDirty()) {
          latestResult = renderCycle(latestProps);
        }
      }
    },
    remountEffects: () => {
      reactRuntime.cleanupEffectsOnly();
      return renderCycle(latestProps);
    },
    unmount: () => {
      reactRuntime.cleanupAll();
    },
  };
}

type NodeModuleLoader = (
  request: string,
  parent: NodeJS.Module | null,
  isMain: boolean
) => unknown;

export function withModuleMocks<T>(
  overrides: Record<string, unknown>,
  targetModulePath: string,
  fn: (loadedModule: T) => Promise<void> | void
): Promise<void> {
  const internalModule = Module as unknown as {
    _load: NodeModuleLoader;
    _resolveFilename: (
      request: string,
      parent: NodeJS.Module | null,
      isMain: boolean
    ) => string;
  };
  const originalLoad = internalModule._load;
  const resolvedTarget = internalModule._resolveFilename(
    targetModulePath,
    null,
    false
  );
  const hadPreviousCache = Object.prototype.hasOwnProperty.call(
    require.cache,
    resolvedTarget
  );
  const previousCacheEntry = require.cache[resolvedTarget];

  const overrideKeys = new Map<string, unknown>();
  for (const [key, value] of Object.entries(overrides)) {
    const normalizedValue =
      key === '@/lib/files-api' &&
      value &&
      typeof value === 'object' &&
      !('createIdempotencyKey' in value)
        ? (() => {
            let seq = 0;
            return {
              createIdempotencyKey: () => `mock-idem-${++seq}`,
              ...(value as Record<string, unknown>),
            };
          })()
        : value;
    overrideKeys.set(key, normalizedValue);
    if (key.startsWith('@/')) {
      try {
        const mapped = internalModule._resolveFilename(
          path.resolve(__dirname, '../../src', key.slice(2)),
          null,
          false
        );
        overrideKeys.set(mapped, normalizedValue);
      } catch {
        // Ignore non-resolvable virtual override keys.
      }
    }
  }

  internalModule._load = (request, parent, isMain) => {
    if (overrideKeys.has(request)) {
      return overrideKeys.get(request);
    }
    try {
      const resolvedRequest = internalModule._resolveFilename(request, parent, isMain);
      if (overrideKeys.has(resolvedRequest)) {
        return overrideKeys.get(resolvedRequest);
      }
    } catch {
      // Fall through to default loader.
    }
    return originalLoad(request, parent, isMain);
  };

  delete require.cache[resolvedTarget];

  const restore = () => {
    internalModule._load = originalLoad;
    if (hadPreviousCache && previousCacheEntry) {
      require.cache[resolvedTarget] = previousCacheEntry;
    } else {
      delete require.cache[resolvedTarget];
    }
  };

  return (async () => {
    try {
      const loaded = require(resolvedTarget) as T;
      await fn(loaded);
    } finally {
      restore();
    }
  })();
}
