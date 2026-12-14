"use client";

import { useSyncExternalStore } from "react";

const tokenUpdatedEvent = "vulnex-token-updated";

function getTokenSnapshot() {
  return window.localStorage.getItem("vulnex-token") || "";
}

function subscribeToToken(onStoreChange: () => void) {
  window.addEventListener("storage", onStoreChange);
  window.addEventListener(tokenUpdatedEvent, onStoreChange);
  return () => {
    window.removeEventListener("storage", onStoreChange);
    window.removeEventListener(tokenUpdatedEvent, onStoreChange);
  };
}

export function useAuthToken() {
  return useSyncExternalStore(subscribeToToken, getTokenSnapshot, () => "");
}

export function storeAuthToken(token: string) {
  if (token) window.localStorage.setItem("vulnex-token", token);
  else window.localStorage.removeItem("vulnex-token");
  window.dispatchEvent(new Event(tokenUpdatedEvent));
}
