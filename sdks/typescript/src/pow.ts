import { leadingZeroBitsByte } from './policy.js'

/**
 * Counts the leading zero bits of an arbitrary-length SHA-256 digest byte array.
 *
 * @param digest - Raw digest bytes (typically a 32-byte SHA-256 output).
 * @returns Number of consecutive leading zero bits from the most-significant bit.
 */
export function countLeadingZeroBits(digest: Uint8Array): number {
  let bits = 0

  for (let i = 0; i < digest.length; i++) {
    const b = digest[i]!

    if (b === 0) {
      bits += 8
    } else {
      return bits + leadingZeroBitsByte(b)
    }
  }

  return bits
}

/**
 * Optional controls for {@link solvePowChallenge}.
 */
export interface SolvePowOptions {
  /**
   * Optional `AbortSignal` to cancel a long-running Proof-of-Work solve.
   */
  signal?: AbortSignal
  /**
   * Safety cap on hash iterations before aborting (default: `20_000_000`).
   */
  maxIterations?: number
}

/**
 * Solves an AnonSession stateless SHA-256 Proof-of-Work challenge using WebCrypto.
 *
 * Finds a decimal nonce string such that `SHA-256("<challenge>:<nonce>")` has at least `difficulty` leading zero bits.
 *
 * ### Server PoW limits & bypass rules
 * - Server default difficulty is `18` leading zero bits (~262,144 hashes on average, typically 15–60 ms on a single
 *   client/agent) and challenges expire after `120` seconds (`expires_at`).
 * - Challenges are HMAC-signed, bound to the project ID, and single-use: replaying a solved challenge returns
 *   `403 pow_replayed`, and expired challenges return `403 pow_expired`.
 * - `POST /v1/challenges/pow` and `POST /v1/sessions` enforce per-IP GCRA rate limiting for public `pk_...` callers
 *   (default 30/min, burst 10); trusted server calls using `sk_...` bypass PoW and Turnstile checks.
 *
 * ### Headless agent handoff & polling lifecycle
 * 1. Mint a guest session with `POST /v1/sessions` (passing `pow_challenge` + `pow_nonce`, handled automatically by
 *    {@link AnonSessionClient.ensureSession} when `autoPow` is enabled).
 * 2. Start a PKCE handoff with {@link AnonSessionClient.startHandoff} (`POST /v1/claims/handoff`), keeping the
 *    32-byte `handoffSecret` local and presenting the `XXXX-YYYY` `claimCode` to the human.
 * 3. On the host backend, call `server.previewHandoff({ claimCode })` (`POST /v1/claims/handoff/preview`, `sk_...`)
 *    so the signed-in person confirms what they are claiming before `server.claim()` redeems it.
 * 4. Poll via {@link AnonSessionClient.pollHandoff} or {@link AnonSessionClient.waitForHandoff}
 *    (`POST /v1/claims/handoff/poll`, default `1500` ms interval) until `status === 'redeemed'` or `'expired'`.
 *
 * @param challenge - Stateless challenge string returned by `POST /v1/challenges/pow`.
 * @param difficulty - Required leading zero bits (`1..32`, server default `18`).
 * @param opts - Optional cancellation signal and iteration cap (default `20_000_000`).
 * @returns Decimal nonce string satisfying the challenge difficulty.
 * @throws {RangeError} When `difficulty` is not an integer in `1..32`.
 * @throws {DOMException} When aborted via `opts.signal`.
 * @throws {Error} When no solution is found within `maxIterations`.
 */
export async function solvePowChallenge(
  challenge: string,
  difficulty: number,
  opts?: SolvePowOptions,
): Promise<string> {
  if (!Number.isInteger(difficulty) || difficulty < 1 || difficulty > 32) {
    throw new RangeError(`Invalid PoW difficulty: ${difficulty}`)
  }

  const maxIterations = opts?.maxIterations ?? 20_000_000
  const prefixBytes = new TextEncoder().encode(`${challenge}:`)
  const buf = new Uint8Array(prefixBytes.length + 24)
  buf.set(prefixBytes, 0)

  for (let n = 0; n < maxIterations; n++) {
    if ((n & 0xfff) === 0 && opts?.signal?.aborted) {
      throw new DOMException('Proof-of-Work solve aborted', 'AbortError')
    }

    const nonce = String(n)

    for (let i = 0; i < nonce.length; i++) {
      buf[prefixBytes.length + i] = nonce.charCodeAt(i)
    }

    const hashBuf = await crypto.subtle.digest(
      'SHA-256',
      buf.subarray(0, prefixBytes.length + nonce.length),
    )

    if (countLeadingZeroBits(new Uint8Array(hashBuf)) >= difficulty) {
      return nonce
    }
  }

  throw new Error(`Failed to solve Proof-of-Work within ${maxIterations} iterations`)
}
