import { ApiError } from "./auth-errors";

const API = (process.env.NEXT_PUBLIC_API_URL || "http://127.0.0.1:8100").replace(/\/$/, "");

export async function api<T>(path: string, token: string, init: RequestInit = {}): Promise<T> {
  const response = await fetch(`${API}/api/v2${path}`, {
    ...init,
    headers: {
      ...(init.body ? { "Content-Type": "application/json" } : {}),
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...init.headers,
    },
    cache: "no-store",
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) {
    const retryAfterHeader = response.headers.get("Retry-After");
    const retryAfter = retryAfterHeader && /^\d+$/.test(retryAfterHeader) ? Number(retryAfterHeader) : undefined;
    throw new ApiError(typeof payload.detail === "string" ? payload.detail : `Request failed (HTTP ${response.status})`, response.status, retryAfter);
  }
  return payload as T;
}
