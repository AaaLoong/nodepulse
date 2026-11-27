import { useCallback, useEffect, useRef } from "react";
import { useAuthSession } from "./useAuthSession";

export interface RequestGuardTicket {
  generation: number;
  sessionEpoch: number;
  scopeKey?: string | number;
}

/**
 * Per-component generation + sessionEpoch + scope validity guard for async reveal/preview flows.
 * Prevents stale late responses from writing back after unmount, logout, dialog close, or newer requests.
 */
export function useRequestGuard(activeScopeKey?: string | number) {
  const { authenticated, sessionEpoch, getSessionEpoch } = useAuthSession();
  const genRef = useRef(0);
  const mountedRef = useRef(true);
  const authRef = useRef(authenticated);
  const scopeRef = useRef(activeScopeKey);

  authRef.current = authenticated;
  scopeRef.current = activeScopeKey;

  const invalidate = useCallback(() => {
    genRef.current += 1;
  }, []);

  useEffect(() => {
    genRef.current += 1;
  }, [authenticated, sessionEpoch, activeScopeKey]);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      genRef.current += 1;
    };
  }, []);

  const begin = useCallback(
    (scopeKey?: string | number): RequestGuardTicket => {
      const generation = ++genRef.current;
      return {
        generation,
        sessionEpoch: getSessionEpoch(),
        scopeKey: scopeKey ?? scopeRef.current,
      };
    },
    [getSessionEpoch]
  );

  const isValid = useCallback(
    (ticket: RequestGuardTicket): boolean => {
      if (!mountedRef.current || !authRef.current) return false;
      if (genRef.current !== ticket.generation) return false;
      if (getSessionEpoch() !== ticket.sessionEpoch) return false;
      if (ticket.scopeKey !== undefined && scopeRef.current !== ticket.scopeKey) return false;
      return true;
    },
    [getSessionEpoch]
  );

  return { begin, invalidate, isValid };
}
