import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { canonicalJsonHash } from "@/lib/crypto";
import { notificationText } from "@/lib/notifications";
import { authApi } from "@/services/endpoints";
import { ReauthDialog } from "@/features/auth/ReauthDialog";
import { useAuthSession } from "./useAuthSession";

export interface ReauthRequestOptions {
  title: string;
  detail: string;
  action: string;
  objectId?: string;
  requestBody?: unknown;
  idempotencyKey?: string;
}

interface PendingReauth {
  id: number;
  sessionEpoch: number;
  opts: ReauthRequestOptions;
  requestHash: string;
  resolve: (token: string | null) => void;
}

interface ReauthContextValue {
  requestReauthToken: (opts: ReauthRequestOptions) => Promise<string | null>;
}

const ReauthContext = createContext<ReauthContextValue | null>(null);

export function ReauthProvider({ children }: { children: ReactNode }) {
  const { authenticated, sessionEpoch, getSessionEpoch } = useAuthSession();
  const [pending, setPending] = useState<PendingReauth | null>(null);
  const [errorMsg, setErrorMsg] = useState<string>("");
  const [submitting, setSubmitting] = useState(false);
  const pendingRef = useRef<PendingReauth | null>(null);
  const nextIdRef = useRef(0);
  const requestGenRef = useRef(0);
  const authRef = useRef(authenticated);
  authRef.current = authenticated;

  const closeWithResult = useCallback((token: string | null) => {
    const cur = pendingRef.current;
    pendingRef.current = null;
    setPending(null);
    setErrorMsg("");
    setSubmitting(false);
    cur?.resolve(token);
  }, []);

  // Automatically cancel pending reauth dialog whenever session ends or changes
  useEffect(() => {
    if (!authenticated || (pendingRef.current && pendingRef.current.sessionEpoch !== sessionEpoch)) {
      requestGenRef.current += 1;
    }
    if (pendingRef.current && (!authenticated || pendingRef.current.sessionEpoch !== sessionEpoch)) {
      closeWithResult(null);
    }
  }, [authenticated, closeWithResult, sessionEpoch]);

  // Ensure any leftover pending promise resolves cleanly on unmount
  useEffect(() => {
    return () => {
      requestGenRef.current += 1;
      if (pendingRef.current) {
        const cur = pendingRef.current;
        pendingRef.current = null;
        cur.resolve(null);
      }
    };
  }, []);

  const requestReauthToken = useCallback(
    async (opts: ReauthRequestOptions): Promise<string | null> => {
      if (!authRef.current) return null;
      const callGen = ++requestGenRef.current;
      const startEpoch = getSessionEpoch();
      const requestHash = await canonicalJsonHash(opts.requestBody ?? {});
      // Reject stale call if another reauth request or session change happened during hashing
      if (
        callGen !== requestGenRef.current ||
        !authRef.current ||
        getSessionEpoch() !== startEpoch
      ) {
        return null;
      }
      return new Promise<string | null>((resolve) => {
        if (pendingRef.current) {
          const prev = pendingRef.current;
          pendingRef.current = null;
          prev.resolve(null);
        }
        const next: PendingReauth = {
          id: ++nextIdRef.current,
          sessionEpoch: startEpoch,
          opts,
          requestHash,
          resolve,
        };
        pendingRef.current = next;
        setErrorMsg("");
        setSubmitting(false);
        setPending(next);
      });
    },
    [getSessionEpoch]
  );

  const handleSubmit = useCallback(
    async (password: string) => {
      const cur = pendingRef.current;
      if (!cur) return;
      if (!password) {
        setErrorMsg("请输入当前管理员密码");
        return;
      }
      const reqId = cur.id;
      const reqEpoch = cur.sessionEpoch;
      setSubmitting(true);
      setErrorMsg("");
      try {
        const r = await authApi.reauthenticateRaw({
          password,
          action: cur.opts.action,
          object_id: String(cur.opts.objectId || ""),
          request_hash: cur.requestHash,
          idempotency_key: String(cur.opts.idempotencyKey || ""),
        });
        // Reject late responses if dialog was cancelled/replaced or session changed
        if (
          pendingRef.current?.id !== reqId ||
          !authRef.current ||
          getSessionEpoch() !== reqEpoch
        ) {
          return;
        }
        if (!r.ok) {
          setErrorMsg(
            notificationText(
              (r.data && (r.data.message || r.data.error)) || `验证失败 (${r.status})`,
              "err"
            )
          );
          setSubmitting(false);
          return;
        }
        closeWithResult(r.data.reauth_token || null);
      } catch (err) {
        if (
          pendingRef.current?.id !== reqId ||
          !authRef.current ||
          getSessionEpoch() !== reqEpoch
        ) {
          return;
        }
        setErrorMsg(notificationText(err, "err"));
        setSubmitting(false);
      }
    },
    [closeWithResult, getSessionEpoch]
  );

  return (
    <ReauthContext.Provider value={{ requestReauthToken }}>
      {children}
      <ReauthDialog
        open={Boolean(pending)}
        title={pending?.opts.title || "敏感操作密码再认证"}
        description={notificationText(
          pending?.opts.detail || "此操作需要重新验证当前管理员密码（单次有效，不可复用）。",
          "info"
        )}
        errorMsg={errorMsg}
        submitting={submitting}
        onCancel={() => {
          requestGenRef.current += 1;
          closeWithResult(null);
        }}
        onSubmit={handleSubmit}
      />
    </ReauthContext.Provider>
  );
}

export function useReauth(): ReauthContextValue {
  const ctx = useContext(ReauthContext);
  if (!ctx) throw new Error("useReauth must be used inside ReauthProvider");
  return ctx;
}
