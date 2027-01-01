import { DEFAULT_ANONSESSION_BASE_URL, extractCookieFromRequest } from '../http.js'

/** Configuration for the same-origin browser session proxy. */
export interface AnonSessionProxyOptions {
  /** Public project key (pk_...). Never supply a server secret. */
  publishableKey: string
  /** Exact browser origins, including scheme and port, also allowed by the project. */
  allowedOrigins: string | string[]
  /** Local route prefix before /v1 (default /api/guest). */
  basePath?: string
  /** Fixed upstream API URL (default https://api.anonsession.com). */
  baseUrl?: string
  /** Forward this header as X-Real-IP only if your edge overwrites it on every request. */
  trustedIpHeader?: string
  /** Custom Web Fetch implementation for the upstream request. */
  fetchImpl?: typeof fetch
}

const routes = ['/v1/sessions', '/v1/sessions/refresh', '/v1/sessions/revoke', '/v1/challenges/pow']

/**
 * Creates a Fetch handler for same-origin cookie sessions. Mount it on POST requests
 * under basePath and use the same path as the browser client's baseUrl.
 *
 * @param options - Project key, browser origins and optional proxy configuration.
 * @returns A handler that forwards only session and proof-of-work requests.
 * @throws TypeError if the configured key is not a publishable key.
 */
export function createAnonSessionProxy(
  options: AnonSessionProxyOptions,
): (request: Request) => Promise<Response> {
  const { publishableKey, allowedOrigins, trustedIpHeader } = options
  if (!/^pk_[\w-]+$/.test(publishableKey)) throw new TypeError('Expected a pk_ publishable key')
  const origins = new Set(typeof allowedOrigins === 'string' ? [allowedOrigins] : allowedOrigins)
  const prefix = (options.basePath ?? '/api/guest').replace(/\/+$/, '')
  const upstream = (options.baseUrl ?? DEFAULT_ANONSESSION_BASE_URL).replace(/\/+$/, '')
  const send = options.fetchImpl ?? globalThis.fetch.bind(globalThis)
  const authorization = 'Bearer ' + publishableKey

  return async (request) => {
    const responseHeaders = new Headers({ 'Cache-Control': 'no-store' })
    const reject = (status: number, code: string) =>
      Response.json({ error: { code } }, { status, headers: responseHeaders })
    const { pathname } = new URL(request.url)
    const route = routes.find((path) => pathname === prefix + path)
    if (!route) return reject(404, 'not_found')
    if (request.method !== 'POST') {
      responseHeaders.set('Allow', 'POST')
      return reject(405, 'method_not_allowed')
    }
    const origin = request.headers.get('Origin')
    if (!origin || origin === 'null' || !origins.has(origin))
      return reject(403, 'origin_not_allowed')
    if (request.headers.get('Authorization') !== authorization)
      return reject(401, 'invalid_api_key')

    const headers = new Headers({
      Origin: origin,
      Authorization: authorization,
      'Content-Type': 'application/json',
    })
    const refresh = extractCookieFromRequest(request)
    if (refresh) headers.set('Cookie', 'as_refresh=' + refresh)
    const ip = trustedIpHeader && request.headers.get(trustedIpHeader)
    if (ip) headers.set('X-Real-IP', ip)

    // Node requires duplex for streaming request bodies.
    const init: RequestInit & { duplex: 'half' } = {
      method: 'POST',
      headers,
      body: request.body,
      duplex: 'half',
      redirect: 'error',
      cache: 'no-store',
      signal: request.signal,
    }
    const response = await send(upstream + route, init)
    for (const name of ['Content-Type', 'Set-Cookie', 'Retry-After']) {
      const value = response.headers.get(name)
      if (value !== null) responseHeaders.set(name, value)
    }
    return new Response(response.body, { status: response.status, headers: responseHeaders })
  }
}
