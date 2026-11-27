import { createContext, useCallback, useContext, useRef, useState, type ReactNode } from "react";
import type { RevealedClientSecrets, RevealedUserSecrets } from "@/types/api";

export interface SecretRequestTicket {
  secretsEpoch: number;
  generation: number;
}

interface MemorySecretsContextValue {
  userSecrets: Record<number, RevealedUserSecrets>;
  clientSecrets: Record<number, RevealedClientSecrets>;
  backupPreviews: Record<string, string>;
  getSecretsEpoch: () => number;
  beginUserReveal: (userId: number) => SecretRequestTicket;
  isUserRevealValid: (userId: number, ticket: SecretRequestTicket) => boolean;
  setUserSecrets: (
    userId: number,
    data: RevealedUserSecrets,
    expectedEpoch?: number,
    expectedGen?: number
  ) => void;
  clearUserSecrets: (userId: number) => void;
  beginClientReveal: (clientId: number) => SecretRequestTicket;
  isClientRevealValid: (clientId: number, ticket: SecretRequestTicket) => boolean;
  setClientSecrets: (
    clientId: number,
    data: RevealedClientSecrets,
    expectedEpoch?: number,
    expectedGen?: number
  ) => void;
  clearClientSecrets: (clientId: number) => void;
  beginBackupPreview: (backupId: string) => SecretRequestTicket;
  isBackupPreviewValid: (backupId: string, ticket: SecretRequestTicket) => boolean;
  setBackupPreviewId: (
    backupId: string,
    previewId: string,
    expectedEpoch?: number,
    expectedGen?: number
  ) => void;
  clearBackupPreviewId: (backupId: string) => void;
  clearAllSecrets: () => void;
}

const MemorySecretsContext = createContext<MemorySecretsContextValue | null>(null);

export function MemorySecretsProvider({ children }: { children: ReactNode }) {
  const [userSecrets, setUserSecretsState] = useState<Record<number, RevealedUserSecrets>>({});
  const [clientSecrets, setClientSecretsState] = useState<Record<number, RevealedClientSecrets>>({});
  const [backupPreviews, setBackupPreviewsState] = useState<Record<string, string>>({});
  const secretsEpochRef = useRef(1);
  const userGenRef = useRef<Record<number, number>>({});
  const clientGenRef = useRef<Record<number, number>>({});
  const backupGenRef = useRef<Record<string, number>>({});

  const getSecretsEpoch = useCallback(() => secretsEpochRef.current, []);

  const beginUserReveal = useCallback((userId: number): SecretRequestTicket => {
    const nextGen = (userGenRef.current[userId] || 0) + 1;
    userGenRef.current[userId] = nextGen;
    return { secretsEpoch: secretsEpochRef.current, generation: nextGen };
  }, []);

  const isUserRevealValid = useCallback((userId: number, ticket: SecretRequestTicket): boolean => {
    return (
      ticket.secretsEpoch === secretsEpochRef.current &&
      ticket.generation === (userGenRef.current[userId] || 0)
    );
  }, []);

  const setUserSecrets = useCallback(
    (
      userId: number,
      data: RevealedUserSecrets,
      expectedEpoch?: number,
      expectedGen?: number
    ) => {
      if (expectedEpoch !== undefined && expectedEpoch !== secretsEpochRef.current) return;
      if (expectedGen !== undefined && expectedGen !== (userGenRef.current[userId] || 0)) return;
      setUserSecretsState((prev) => ({ ...prev, [userId]: data }));
    },
    []
  );

  const clearUserSecrets = useCallback((userId: number) => {
    userGenRef.current[userId] = (userGenRef.current[userId] || 0) + 1;
    setUserSecretsState((prev) => {
      if (!(userId in prev)) return prev;
      const next = { ...prev };
      delete next[userId];
      return next;
    });
  }, []);

  const beginClientReveal = useCallback((clientId: number): SecretRequestTicket => {
    const nextGen = (clientGenRef.current[clientId] || 0) + 1;
    clientGenRef.current[clientId] = nextGen;
    return { secretsEpoch: secretsEpochRef.current, generation: nextGen };
  }, []);

  const isClientRevealValid = useCallback(
    (clientId: number, ticket: SecretRequestTicket): boolean => {
      return (
        ticket.secretsEpoch === secretsEpochRef.current &&
        ticket.generation === (clientGenRef.current[clientId] || 0)
      );
    },
    []
  );

  const setClientSecrets = useCallback(
    (
      clientId: number,
      data: RevealedClientSecrets,
      expectedEpoch?: number,
      expectedGen?: number
    ) => {
      if (expectedEpoch !== undefined && expectedEpoch !== secretsEpochRef.current) return;
      if (expectedGen !== undefined && expectedGen !== (clientGenRef.current[clientId] || 0)) return;
      setClientSecretsState((prev) => ({ ...prev, [clientId]: data }));
    },
    []
  );

  const clearClientSecrets = useCallback((clientId: number) => {
    clientGenRef.current[clientId] = (clientGenRef.current[clientId] || 0) + 1;
    setClientSecretsState((prev) => {
      if (!(clientId in prev)) return prev;
      const next = { ...prev };
      delete next[clientId];
      return next;
    });
  }, []);

  const beginBackupPreview = useCallback((backupId: string): SecretRequestTicket => {
    const nextGen = (backupGenRef.current[backupId] || 0) + 1;
    backupGenRef.current[backupId] = nextGen;
    return { secretsEpoch: secretsEpochRef.current, generation: nextGen };
  }, []);

  const isBackupPreviewValid = useCallback(
    (backupId: string, ticket: SecretRequestTicket): boolean => {
      return (
        ticket.secretsEpoch === secretsEpochRef.current &&
        ticket.generation === (backupGenRef.current[backupId] || 0)
      );
    },
    []
  );

  const setBackupPreviewId = useCallback(
    (
      backupId: string,
      previewId: string,
      expectedEpoch?: number,
      expectedGen?: number
    ) => {
      if (expectedEpoch !== undefined && expectedEpoch !== secretsEpochRef.current) return;
      if (expectedGen !== undefined && expectedGen !== (backupGenRef.current[backupId] || 0)) return;
      setBackupPreviewsState((prev) => ({ ...prev, [backupId]: previewId }));
    },
    []
  );

  const clearBackupPreviewId = useCallback((backupId: string) => {
    backupGenRef.current[backupId] = (backupGenRef.current[backupId] || 0) + 1;
    setBackupPreviewsState((prev) => {
      if (!(backupId in prev)) return prev;
      const next = { ...prev };
      delete next[backupId];
      return next;
    });
  }, []);

  const clearAllSecrets = useCallback(() => {
    secretsEpochRef.current += 1;
    userGenRef.current = {};
    clientGenRef.current = {};
    backupGenRef.current = {};
    setUserSecretsState({});
    setClientSecretsState({});
    setBackupPreviewsState({});
  }, []);

  return (
    <MemorySecretsContext.Provider
      value={{
        userSecrets,
        clientSecrets,
        backupPreviews,
        getSecretsEpoch,
        beginUserReveal,
        isUserRevealValid,
        setUserSecrets,
        clearUserSecrets,
        beginClientReveal,
        isClientRevealValid,
        setClientSecrets,
        clearClientSecrets,
        beginBackupPreview,
        isBackupPreviewValid,
        setBackupPreviewId,
        clearBackupPreviewId,
        clearAllSecrets,
      }}
    >
      {children}
    </MemorySecretsContext.Provider>
  );
}

export function useMemorySecrets(): MemorySecretsContextValue {
  const ctx = useContext(MemorySecretsContext);
  if (!ctx) throw new Error("useMemorySecrets must be used inside MemorySecretsProvider");
  return ctx;
}
