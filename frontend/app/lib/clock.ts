"use client";

import { useSyncExternalStore } from "react";

const listeners = new Set<() => void>();
let currentTime = 0;
let timer: number | undefined;

function subscribe(onStoreChange: () => void) {
  listeners.add(onStoreChange);
  if (timer === undefined) {
    currentTime = Date.now();
    timer = window.setInterval(() => {
      currentTime = Date.now();
      listeners.forEach((listener) => listener());
    }, 5000);
  }
  return () => {
    listeners.delete(onStoreChange);
    if (listeners.size === 0 && timer !== undefined) {
      window.clearInterval(timer);
      timer = undefined;
    }
  };
}

function getSnapshot() {
  return currentTime;
}

export function useClockNow() {
  return useSyncExternalStore(subscribe, getSnapshot, () => 0);
}
