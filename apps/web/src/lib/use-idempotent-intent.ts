'use client';

import { useCallback, useEffect, useRef } from 'react';
import {
  getOrCreateIntentKey,
  isDeterministicClientError,
  type PendingIdempotencyIntent,
} from './files-api/idempotency-intent';

export interface IdempotentIntentHandle {
  begin: () => string;
  markSuccess: () => void;
  markError: (err: unknown) => void;
  reset: () => void;
}

/**
 * Manages a single logical creation intent's `Idempotency-Key`.
 *
 * - Immediately clears the stored key whenever `signature` changes (including
 *   A -> B -> A edits without submitting B).
 * - Preserves the key across transient failures (5xx, 408, 429, network error).
 * - Clears the key on success, deterministic 4xx errors, explicit `reset()`,
 *   and component unmount.
 */
export function useIdempotentIntent(signature: string): IdempotentIntentHandle {
  const intentRef = useRef<PendingIdempotencyIntent | null>(null);
  const lastSignatureRef = useRef<string>(signature);

  if (lastSignatureRef.current !== signature) {
    intentRef.current = null;
    lastSignatureRef.current = signature;
  }

  useEffect(() => {
    return () => {
      intentRef.current = null;
    };
  }, []);

  const begin = useCallback((): string => {
    const intent = getOrCreateIntentKey(intentRef.current, signature);
    intentRef.current = intent;
    return intent.key;
  }, [signature]);

  const markSuccess = useCallback((): void => {
    intentRef.current = null;
  }, []);

  const markError = useCallback((err: unknown): void => {
    if (isDeterministicClientError(err)) {
      intentRef.current = null;
    }
  }, []);

  const reset = useCallback((): void => {
    intentRef.current = null;
  }, []);

  return { begin, markSuccess, markError, reset };
}
