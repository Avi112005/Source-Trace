import { useSyncExternalStore } from "react";

const noopSubscribe = () => () => {};

/** True once running in the browser (avoids a setState-in-effect "mounted" flag). */
export function useIsClient(): boolean {
  return useSyncExternalStore(noopSubscribe, () => true, () => false);
}
