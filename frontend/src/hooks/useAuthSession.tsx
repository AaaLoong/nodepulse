import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { useQueryClient } from "@tanstack/react-query";
import { registerUnauthorizedHandler, setApiSessionGeneration } from "@/services/api-client";
import { authApi } from "@/services/endpoints";
import { notificationText } from "@/lib/notifications";
import type { AuthStatusResponse } from "@/types/api";
import { useMemorySecrets } from "./useMemorySecrets";

interface DeadlinesState {
  serverOffsetSec: number;
  issuedAt: number;
  idleExpiresAt: number;
  absoluteExpiresAt: number;
  effectiveExpiresAt: number;
}

interface RemainingState {
  idleRem: number;
  absRem: number;
  effRem: number;
}

interface AuthSessionContextValue {
  booting: boolean;
  authenticated: boolean;
  sessionEpoch: number;
  getSessionEpoch: () => number;
  username: string | null;
  loginReason: string;
  deadlines: DeadlinesState;
  remaining: RemainingState;
  syncSessionDeadlines: (data: Partial<AuthStatusResponse> | null | undefined) => void;
  login: (username: string, password: string) => Promise<void>;
  logout: (reason?: string) => Promise<void>;
  forceToLogin: (reason?: string) => void;
}

const EMPTY_DEADLINES: DeadlinesState = {
  serverOffsetSec: 0,
  issuedAt: 0,
  idleExpiresAt: 0,
  absoluteExpiresAt: 0,
  effectiveExpiresAt: 0,
};

const AuthSessionContext = createContext<AuthSessionContextValue | null>(null);

export function AuthSessionProvider({
  children,
  onClearSessionExtras,
}: {
  children: ReactNode;
  onClearSessionExtras?: () => void;
}) {
  const queryClient = useQueryClient();
  const { clearAllSecrets } = useMemorySecrets();

  const [booting, setBooting] = useState(true);
  const [authenticated, setAuthenticated] = useState(false);
  const [sessionEpoch, setSessionEpoch] = useState(1);
  const [username, setUsername] = useState<string | null>(null);
  const [loginReason, setLoginReason] = useState("");
  const [deadlines, setDeadlines] = useState<DeadlinesState>(EMPTY_DEADLINES);
  const [remaining, setRemaining] = useState<RemainingState>({
    idleRem: 0,
    absRem: 0,
    effRem: 0,
  });

  const authRef = useRef(false);
  const sessionEpochRef = useRef(1);
  const deadlinesRef = useRef<DeadlinesState>(EMPTY_DEADLINES);
  const lastActivitySentMsRef = useRef(0);
  const pendingInteractionRef = useRef(false);
  const activityInFlightRef = useRef(false);
  const activityReqIdRef = useRef(0);
  const expiryCheckInFlightRef = useRef(false);
  const expiryCheckReqIdRef = useRef(0);

  const bumpSessionEpoch = useCallback(() => {
    sessionEpochRef.current += 1;
    setApiSessionGeneration(sessionEpochRef.current);
    setSessionEpoch(sessionEpochRef.current);
    return sessionEpochRef.current;
  }, []);

  const getSessionEpoch = useCallback(() => sessionEpochRef.current, []);

  const computeRemaining = useCallback((dl: DeadlinesState): RemainingState => {
    if (!dl.effectiveExpiresAt) return { idleRem: 0, absRem: 0, effRem: 0 };
    const estNow = Math.floor(Date.now() / 1000) + dl.serverOffsetSec;
    return {
      idleRem: Math.max(0, dl.idleExpiresAt - estNow),
      absRem: Math.max(0, dl.absoluteExpiresAt - estNow),
      effRem: Math.max(0, dl.effectiveExpiresAt - estNow),
    };
  }, []);

  const syncSessionDeadlines = useCallback(
    (data: Partial<AuthStatusResponse> | null | undefined) => {
      if (!data || !data.server_time) return;
      const localNowSec = Math.floor(Date.now() / 1000);
      const next: DeadlinesState = {
        serverOffsetSec: Number(data.server_time) - localNowSec,
        issuedAt: Number(data.issued_at ?? deadlinesRef.current.issuedAt ?? 0),
        idleExpiresAt: Number(data.idle_expires_at ?? deadlinesRef.current.idleExpiresAt ?? 0),
        absoluteExpiresAt: Number(
          data.absolute_expires_at ?? deadlinesRef.current.absoluteExpiresAt ?? 0
        ),
        effectiveExpiresAt: Number(
          data.effective_expires_at ?? deadlinesRef.current.effectiveExpiresAt ?? 0
        ),
      };
      deadlinesRef.current = next;
      setDeadlines(next);
      setRemaining(computeRemaining(next));
      if (data.username) setUsername(data.username);
    },
    [computeRemaining]
  );

  const forceToLogin = useCallback(
    (reason = "") => {
      authRef.current = false;
      bumpSessionEpoch();
      deadlinesRef.current = EMPTY_DEADLINES;
      pendingInteractionRef.current = false;
      activityInFlightRef.current = false;
      activityReqIdRef.current += 1;
      expiryCheckInFlightRef.current = false;
      expiryCheckReqIdRef.current += 1;
      setAuthenticated(false);
      setUsername(null);
      setDeadlines(EMPTY_DEADLINES);
      setRemaining({ idleRem: 0, absRem: 0, effRem: 0 });
      setLoginReason(reason ? notificationText(reason, "err") : "");
      clearAllSecrets();
      queryClient.clear();
      onClearSessionExtras?.();
    },
    [bumpSessionEpoch, clearAllSecrets, onClearSessionExtras, queryClient]
  );

  useEffect(() => {
    registerUnauthorizedHandler((msg) => forceToLogin(msg));
    return () => registerUnauthorizedHandler(null);
  }, [forceToLogin]);

  const maybeSendUserActivity = useCallback(() => {
    if (!authRef.current || document.hidden || activityInFlightRef.current) return;
    const nowMs = Date.now();
    if (nowMs - lastActivitySentMsRef.current < 25000) {
      pendingInteractionRef.current = true;
      return;
    }
    const startEpoch = sessionEpochRef.current;
    const reqId = ++activityReqIdRef.current;
    pendingInteractionRef.current = false;
    lastActivitySentMsRef.current = nowMs;
    activityInFlightRef.current = true;
    authApi
      .activityRaw()
      .then((r) => {
        if (sessionEpochRef.current !== startEpoch || !authRef.current) return;
        if (r.ok && r.data) {
          if (r.data.authenticated === false) forceToLogin();
          else syncSessionDeadlines(r.data);
        }
      })
      .catch(() => {})
      .finally(() => {
        if (activityReqIdRef.current === reqId) {
          activityInFlightRef.current = false;
        }
      });
  }, [forceToLogin, syncSessionDeadlines]);

  // Boot check on mount
  useEffect(() => {
    let active = true;
    authApi
      .status()
      .then((st) => {
        if (!active) return;
        if (st.authenticated) {
          authRef.current = true;
          bumpSessionEpoch();
          lastActivitySentMsRef.current = Date.now();
          pendingInteractionRef.current = false;
          setAuthenticated(true);
          setUsername(st.username || "admin");
          setLoginReason("");
          syncSessionDeadlines(st);
        } else {
          forceToLogin();
        }
      })
      .catch(() => {
        if (active) forceToLogin();
      })
      .finally(() => {
        if (active) setBooting(false);
      });
    return () => {
      active = false;
    };
  }, [bumpSessionEpoch, forceToLogin, syncSessionDeadlines]);

  // Genuine user interaction listeners (throttled 25s; background polling NEVER touches /auth/activity)
  useEffect(() => {
    const events: Array<keyof WindowEventMap> = [
      "click",
      "keydown",
      "pointerdown",
      "scroll",
      "touchstart",
    ];
    const handler = () => {
      if (authRef.current && !document.hidden) {
        maybeSendUserActivity();
      }
    };
    for (const evt of events) {
      window.addEventListener(evt, handler, { passive: true, capture: true });
    }
    return () => {
      for (const evt of events) {
        window.removeEventListener(evt, handler, { capture: true });
      }
    };
  }, [maybeSendUserActivity]);

  // Foreground restore check without extending idle
  useEffect(() => {
    const onVisibility = () => {
      if (!document.hidden && authRef.current) {
        const startEpoch = sessionEpochRef.current;
        authApi
          .statusRaw()
          .then((r) => {
            if (sessionEpochRef.current !== startEpoch) return;
            if (!r.ok || !r.data || !r.data.authenticated) forceToLogin();
            else syncSessionDeadlines(r.data);
          })
          .catch(() => {
            if (sessionEpochRef.current === startEpoch) forceToLogin();
          });
      }
    };
    document.addEventListener("visibilitychange", onVisibility);
    return () => document.removeEventListener("visibilitychange", onVisibility);
  }, [forceToLogin, syncSessionDeadlines]);

  // 1s session countdown & expiry verification
  useEffect(() => {
    if (!authenticated) return;
    const id = window.setInterval(() => {
      const dl = deadlinesRef.current;
      if (!authRef.current || !dl.effectiveExpiresAt) return;
      const nextRem = computeRemaining(dl);
      setRemaining(nextRem);

      if (nextRem.effRem <= 0 && !expiryCheckInFlightRef.current) {
        const startEpoch = sessionEpochRef.current;
        const reqId = ++expiryCheckReqIdRef.current;
        expiryCheckInFlightRef.current = true;
        authApi
          .statusRaw()
          .then((r) => {
            if (sessionEpochRef.current !== startEpoch) return;
            if (!r.ok || !r.data || !r.data.authenticated) forceToLogin();
            else syncSessionDeadlines(r.data);
          })
          .catch(() => {
            if (sessionEpochRef.current === startEpoch) forceToLogin();
          })
          .finally(() => {
            if (expiryCheckReqIdRef.current === reqId) {
              expiryCheckInFlightRef.current = false;
            }
          });
      }

      if (pendingInteractionRef.current && !document.hidden) {
        maybeSendUserActivity();
      }
    }, 1000);
    return () => window.clearInterval(id);
  }, [authenticated, computeRemaining, forceToLogin, maybeSendUserActivity, syncSessionDeadlines]);

  const login = useCallback(
    async (user: string, pass: string) => {
      const res = await authApi.login(user.trim(), pass);
      clearAllSecrets();
      queryClient.clear();
      bumpSessionEpoch();
      authRef.current = true;
      lastActivitySentMsRef.current = Date.now();
      pendingInteractionRef.current = false;
      activityInFlightRef.current = false;
      activityReqIdRef.current += 1;
      expiryCheckInFlightRef.current = false;
      expiryCheckReqIdRef.current += 1;
      setAuthenticated(true);
      setUsername(res.username || user.trim());
      setLoginReason("");
      syncSessionDeadlines(res);
    },
    [bumpSessionEpoch, clearAllSecrets, queryClient, syncSessionDeadlines]
  );

  const logout = useCallback(
    async (reason = "") => {
      forceToLogin(reason);
      await authApi.logout().catch(() => {});
    },
    [forceToLogin]
  );

  return (
    <AuthSessionContext.Provider
      value={{
        booting,
        authenticated,
        sessionEpoch,
        getSessionEpoch,
        username,
        loginReason,
        deadlines,
        remaining,
        syncSessionDeadlines,
        login,
        logout,
        forceToLogin,
      }}
    >
      {children}
    </AuthSessionContext.Provider>
  );
}

export function useAuthSession(): AuthSessionContextValue {
  const ctx = useContext(AuthSessionContext);
  if (!ctx) throw new Error("useAuthSession must be used inside AuthSessionProvider");
  return ctx;
}
