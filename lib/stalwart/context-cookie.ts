import type { cookies } from 'next/headers';
import type { getSignInCookieOptions } from '@/lib/oauth/cookie-config';

type CookieStore = Awaited<ReturnType<typeof cookies>>;

// Keep each value plus its name and attributes comfortably below browser
// per-cookie limits. The limit is on the encoded ciphertext, not the JWT.
const CHUNK_SIZE = 3000;
const MAX_CHUNKS = 8;
const URL_SAFE = /^[A-Za-z0-9_-]+$/;
const LEGACY = /^[A-Za-z0-9+/_-]+={0,2}$/;

// Double underscores keep chunk names outside the account-slot namespace
// (e.g. slot 0's chunk 1 must not be slot 1's base cookie).
const chunkName = (base: string, index: number) => `${base}__chunk_${index}`;

/** Reassemble only the explicitly declared number of bounded chunks. */
export function readContextCookie(store: Pick<CookieStore, 'get'>, base: string): string | null {
  const first = store.get(base)?.value;
  if (!first) return null;
  // Old single-cookie Base64 and new single-cookie Base64URL read identically
  // in decryptPayload. A malformed chunk marker is never treated as legacy.
  if (!first.includes('.')) return LEGACY.test(first) && first.length <= 4096 ? first : null;

  const marker = /^c1\.([1-9][0-9]?)\.([A-Za-z0-9_-]+)$/.exec(first);
  if (!marker || marker[2].length !== CHUNK_SIZE) return null;
  const count = Number(marker[1]);
  if (count < 2 || count > MAX_CHUNKS) return null;
  const parts = [marker[2]];
  for (let index = 1; index < count; index++) {
    const part = store.get(chunkName(base, index))?.value;
    if (!part || part.length > CHUNK_SIZE || !URL_SAFE.test(part)) return null;
    if (index < count - 1 && part.length !== CHUNK_SIZE) return null;
    parts.push(part);
  }
  // Never accept an unexpected tail from a previous larger cookie.
  for (let index = count; index < MAX_CHUNKS; index++) {
    if (store.get(chunkName(base, index))) return null;
  }
  // This is only a transport format; authentication still requires the
  // original purpose-bound AES-GCM tag to verify over the entire envelope.
  return parts.join('');
}

/** Write one sealed envelope, encoded once and then split if necessary. */
export function writeContextCookie(
  store: CookieStore,
  base: string,
  encrypted: string,
  options: ReturnType<typeof getSignInCookieOptions>,
): void {
  // Convert the existing envelope bytes, without changing encryption or
  // altering other consumers of encryptPayload. Base64URL avoids percent
  // escaping of +, / and = by the cookie serializer.
  const value = Buffer.from(encrypted, 'base64').toString('base64url');
  const count = Math.ceil(value.length / CHUNK_SIZE);
  if (count < 1 || count > MAX_CHUNKS) {
    throw new Error('Stalwart authentication context exceeds cookie chunk limit');
  }
  // Delete only stale chunks present in the request, to avoid bloating the
  // response with expiry headers for nonexistent cookies.
  for (let index = count; index < MAX_CHUNKS; index++) {
    const name = chunkName(base, index);
    if (store.get(name)) store.delete(name);
  }
  for (let index = 1; index < count; index++) {
    store.set(chunkName(base, index), value.slice(index * CHUNK_SIZE, (index + 1) * CHUNK_SIZE), options);
  }
  store.set(base, count === 1 ? value : `c1.${count}.${value.slice(0, CHUNK_SIZE)}`, options);
}

/** Clear the base and every existing chunk, including orphaned chunks. */
export function clearContextCookie(store: CookieStore, base: string, onlyIfPresent = false): void {
  if (!onlyIfPresent || store.get(base)) store.delete(base);
  for (let index = 1; index < MAX_CHUNKS; index++) {
    const name = chunkName(base, index);
    if (store.get(name)) store.delete(name);
  }
}
