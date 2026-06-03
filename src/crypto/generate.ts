import {getCurve} from './curves.js'

/**
 * Secure random bytes via the Web Crypto API.
 *
 * `globalThis.crypto.getRandomValues` is available in browsers and Node >= 19.
 * We seed key generation from it explicitly because bundled builds stub out
 * Node's `crypto` module, which leaves elliptic/brorand's default random
 * source unavailable (`genKeyPair()` then throws "Cannot read properties of
 * null (reading 'getBytes')").
 * @internal
 */
function secureRandomBytes(length: number): Uint8Array {
    const g = globalThis as any
    if (g.crypto && typeof g.crypto.getRandomValues === 'function') {
        return g.crypto.getRandomValues(new Uint8Array(length))
    }
    throw new Error(
        'No secure random source available (globalThis.crypto.getRandomValues). ' +
        'Use Node >= 19 or a browser environment.',
    )
}

/**
 * Generate a new private key for given type.
 * @internal
 */
export function generate(type: string) {
    const curve = getCurve(type)
    // Seed with explicit entropy from Web Crypto so we don't depend on
    // elliptic's internal random source (stubbed out by bundlers).
    const entropy = Array.from(secureRandomBytes(32))
    const privkey = curve.genKeyPair({entropy} as any).getPrivate()
    return privkey.toArrayLike(Uint8Array as any, 'be', 32) as Uint8Array
}