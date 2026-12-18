// Small fetch wrapper: JSON in/out, CSRF header on every non-GET, 401 -> login, 403 role.
import type { ApiError } from "./types";
import { getLang, t } from "../i18n";

export class HttpError extends Error {
  readonly status: number;
  readonly body: ApiError;
  constructor(status: number, body: ApiError) {
    super(body.error && body.error !== "login" && body.error !== "role" ? body.error : defaultText(status, body.error));
    this.status = status;
    this.body = body;
  }
  get isLogin(): boolean {
    return this.status === 401;
  }
  get isRole(): boolean {
    return this.status === 403;
  }
}

function defaultText(status: number, code?: string): string {
  if (status === 401 || code === "login") return t("Net ageloggt.");
  if (status === 403 || code === "role") return t("Dofir hues du keng Rechter.");
  if (status === 404) return t("Net fonnt.");
  if (status === 409) return t("Geet elo net.");
  if (status >= 500) return t("Feeler um Server. Probéier et nach eng Kéier.");
  return t("Feeler {status}", { status });
}

type Listener = () => void;
const unauthorized = new Set<Listener>();
/** Called whenever any request answers 401 (session gone). */
export function onUnauthorized(fn: Listener): () => void {
  unauthorized.add(fn);
  return () => unauthorized.delete(fn);
}

export interface RequestOptions {
  signal?: AbortSignal;
  /** Do not trigger the global 401 handler (e.g. the login request itself). */
  quiet401?: boolean;
}

async function request<T>(method: string, path: string, body?: unknown, opt: RequestOptions = {}): Promise<T> {
  // the server translates its own messages (errors, validation) into this language
  const headers: Record<string, string> = { Accept: "application/json", "Accept-Language": getLang() };
  if (method !== "GET") headers["X-Patchwarden"] = "1";
  if (body !== undefined) headers["Content-Type"] = "application/json";
  let res: Response;
  try {
    res = await fetch("/api" + path, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      credentials: "same-origin",
      signal: opt.signal,
    });
  } catch (e) {
    if (e instanceof DOMException && e.name === "AbortError") throw e;
    throw new HttpError(0, { error: t("Keng Verbindung zum Patchwarden.") });
  }
  const text = await res.text();
  let data: unknown = undefined;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = { error: text.slice(0, 200) };
    }
  }
  if (!res.ok) {
    const err = new HttpError(res.status, (data as ApiError | undefined) ?? { error: "" });
    if (res.status === 401 && !opt.quiet401) unauthorized.forEach((fn) => fn());
    throw err;
  }
  return data as T;
}

export const api = {
  get: <T>(path: string, opt?: RequestOptions) => request<T>("GET", path, undefined, opt),
  post: <T>(path: string, body?: unknown, opt?: RequestOptions) => request<T>("POST", path, body ?? {}, opt),
  put: <T>(path: string, body: unknown, opt?: RequestOptions) => request<T>("PUT", path, body, opt),
  patch: <T>(path: string, body: unknown, opt?: RequestOptions) => request<T>("PATCH", path, body, opt),
  del: <T>(path: string, body?: unknown, opt?: RequestOptions) => request<T>("DELETE", path, body, opt),
};

/** Build "?a=1&b=2" from an object, skipping empty values. */
export function qs(params: Record<string, string | number | boolean | null | undefined>): string {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === null || v === "" || v === false) continue;
    p.set(k, v === true ? "1" : String(v));
  }
  const s = p.toString();
  return s ? "?" + s : "";
}

export function errorText(e: unknown): string {
  if (e instanceof Error) return e.message;
  return t("Onbekannte Feeler.");
}
