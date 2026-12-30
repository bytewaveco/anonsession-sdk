import { AnonSessionError } from './types.js'

import type { JsonObject, JsonValue } from './types.js'

/**
 * Default hosted AnonSession API base URL (`https://api.anonsession.com`).
 */
export const DEFAULT_ANONSESSION_BASE_URL = 'https://api.anonsession.com'

/**
 * Configuration options for {@link AnonHttpClient}.
 */
export interface HttpClientOptions {
  /**
   * Base URL of the AnonSession API (default: `'https://api.anonsession.com'`).
   */
  baseUrl?: string
  /**
   * Publishable (`pk_...`) or secret (`sk_...`) API key sent via `Authorization: Bearer`.
   */
  apiKey: string
  /**
   * Optional custom `fetch` implementation for testing or non-standard runtimes.
   */
  fetchImpl?: typeof fetch
}

/**
 * Per-request options for {@link AnonHttpClient.request}.
 */
export interface HttpRequestOptions {
  /**
   * Optional JSON request body to serialize.
   */
  body?: JsonValue
  /**
   * Optional raw `Cookie` header forwarded from a server-side incoming request.
   */
  cookieHeader?: string
  /**
   * Optional Fetch API credentials mode (e.g., `'include'` for browser refresh cookies).
   */
  credentials?: RequestCredentials
  /**
   * Additional HTTP headers merged onto the outgoing request.
   */
  extraHeaders?: Record<string, string>
}

interface ParsedErrorEnvelope {
  error?: {
    code?: string
    message?: string
  }
  code?: string
  message?: string
}

function isRecord(value: JsonValue | undefined): value is JsonObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function parseJsonBody(text: string): JsonValue | null {
  if (text.length === 0) return null

  try {
    return JSON.parse(text) as JsonValue
  } catch {
    return null
  }
}

interface ErrorDetails {
  code: string
  message: string
}

function readErrorDetails(
  parsed: JsonValue | null,
  status: number,
  fallbackText: string,
): ErrorDetails {
  if (parsed !== null && isRecord(parsed)) {
    const env = parsed as ParsedErrorEnvelope
    const code = env.error?.code ?? env.code ?? `http_${status}`
    const message =
      env.error?.message ?? env.message ?? (fallbackText || `Request failed with status ${status}`)

    return { code, message }
  }

  return {
    code: `http_${status}`,
    message: fallbackText || `Request failed with status ${status}`,
  }
}

/**
 * Minimal zero-dependency HTTP client used internally by `AnonSessionClient` and `AnonSessionServer`.
 */
export class AnonHttpClient {
  /**
   * Normalized AnonSession API base URL without a trailing slash.
   */
  readonly baseUrl: string

  private readonly apiKey: string
  private readonly fetchImpl: typeof fetch

  /**
   * Creates an authenticated AnonSession HTTP client.
   *
   * @param opts - Base URL, API key, and optional custom `fetch` implementation.
   */
  constructor(opts: HttpClientOptions) {
    this.baseUrl = (opts.baseUrl ?? DEFAULT_ANONSESSION_BASE_URL).replace(/\/+$/, '')
    this.apiKey = opts.apiKey
    this.fetchImpl = opts.fetchImpl ?? globalThis.fetch.bind(globalThis)
  }

  /**
   * Sends a JSON HTTP request to the AnonSession API and parses the response body.
   *
   * @param method - HTTP method (e.g., `'GET'`, `'POST'`, `'PATCH'`).
   * @param path - Request path relative to `baseUrl` (e.g., `'/v1/sessions'`).
   * @param opts - Optional body, cookie header, credentials mode, and extra headers.
   * @returns Parsed JSON response data paired with response headers.
   * @throws {AnonSessionError} When the server responds with a non-2xx HTTP status.
   */
  async request<T>(
    method: string,
    path: string,
    opts?: HttpRequestOptions,
  ): Promise<{ data: T; headers: Headers }> {
    const headers = new Headers(opts?.extraHeaders)
    headers.set('Authorization', `Bearer ${this.apiKey}`)

    if (opts?.body !== undefined) {
      headers.set('Content-Type', 'application/json')
    }

    if (opts?.cookieHeader) {
      headers.set('Cookie', opts.cookieHeader)
    }

    const res = await this.fetchImpl(`${this.baseUrl}${path}`, {
      method,
      headers,
      body: opts?.body !== undefined ? JSON.stringify(opts.body) : undefined,
      credentials: opts?.credentials,
    })

    const text = await res.text()
    const parsed = parseJsonBody(text)

    if (!res.ok) {
      const { code, message } = readErrorDetails(parsed, res.status, text)

      throw new AnonSessionError(res.status, code, message)
    }

    return { data: parsed as T, headers: res.headers }
  }
}

/**
 * Extracts a named cookie value from an incoming Fetch API `Request`.
 *
 * @param req - Incoming HTTP request whose `Cookie` header will be parsed.
 * @param name - Cookie name to look up (defaults to `'as_refresh'`).
 * @returns The cookie value if found, or `null` when absent.
 */
export function extractCookieFromRequest(req: Request, name = 'as_refresh'): string | null {
  const cookieHeader = req.headers.get('cookie')

  if (!cookieHeader) return null

  const prefix = `${name}=`

  for (const part of cookieHeader.split(';')) {
    const trimmed = part.trim()

    if (trimmed.startsWith(prefix)) {
      return trimmed.slice(prefix.length)
    }
  }

  return null
}

/**
 * Extracts a Bearer token from the `Authorization` header of an incoming Fetch API `Request`.
 *
 * @param req - Incoming HTTP request whose `Authorization` header will be inspected.
 * @returns The trimmed Bearer token string, or `null` when missing or not a Bearer scheme.
 */
export function extractBearerFromRequest(req: Request): string | null {
  const auth = req.headers.get('authorization')

  if (!auth) return null

  const match = /^Bearer\s+(.+)$/i.exec(auth.trim())

  return match?.[1]?.trim() ?? null
}
