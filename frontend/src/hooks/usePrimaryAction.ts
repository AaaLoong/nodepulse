import { useEffect, useRef } from "react";
import type { TabId } from "@/types/api";

const PRIMARY_ACTION_EVENT = "nodepulse:primary-action";
const handlerRegistry = new Map<TabId, () => void>();

/**
 * Triggers the active page's primary action from TopHeader without adding non-contract props.
 */
export function dispatchPrimaryAction(tab: TabId): boolean {
  const fn = handlerRegistry.get(tab);
  if (fn) {
    fn();
    return true;
  }
  if (typeof window !== "undefined") {
    window.dispatchEvent(new CustomEvent<{ tab: TabId }>(PRIMARY_ACTION_EVENT, { detail: { tab } }));
  }
  return false;
}

/**
 * Registers a zero-prop page's primary action handler while the page is mounted.
 */
export function usePrimaryActionHandler(tab: TabId, handler: () => void) {
  const handlerRef = useRef(handler);
  handlerRef.current = handler;

  useEffect(() => {
    const wrapped = () => handlerRef.current();
    handlerRegistry.set(tab, wrapped);

    const onEvent = (e: Event) => {
      const ce = e as CustomEvent<{ tab?: TabId }>;
      if (ce.detail?.tab === tab) {
        handlerRef.current();
      }
    };
    window.addEventListener(PRIMARY_ACTION_EVENT, onEvent);
    return () => {
      if (handlerRegistry.get(tab) === wrapped) {
        handlerRegistry.delete(tab);
      }
      window.removeEventListener(PRIMARY_ACTION_EVENT, onEvent);
    };
  }, [tab]);
}
