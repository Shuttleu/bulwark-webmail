// @vitest-environment node
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { NextRequest, NextResponse } from 'next/server';
import { encryptPayload } from '@/lib/auth/crypto';
import { clearSlotSignIn } from '@/lib/oauth/provider-sign-in-cookies';
import {
  clearStalwartAuthContextInStore, readStalwartAuthContextFromStore,
  setStalwartAuthContextInStore, type StalwartAuthContext,
} from '@/lib/stalwart/auth-context';

vi.mock('@/lib/auth/session-secret', () => ({
  getSessionSecret: () => 's'.repeat(64), hasSessionSecret: () => true,
}));
vi.mock('@/lib/admin/config-manager', () => ({
  configManager: { get: (_key: string, fallback: unknown) => fallback },
}));

const BASE = 'jmap_stalwart_ctx';
const CHUNK = BASE + '__chunk_1';
const jar = new Map<string, string>();
// Exercise actual Next.js Set-Cookie serialization, including escaping and
// expiry headers, while modelling what the browser returns on the next call.
let response: NextResponse;
let store: Parameters<typeof setStalwartAuthContextInStore>[0];
const context = (length = 30, username = 'alice@example.org'): StalwartAuthContext => ({
  username, serverUrl: 'https://mail.example.org', authHeader: 'Bearer ' + 'a'.repeat(length),
  accountName: username, address: username, sessionName: username,
});
const write = (length: number, slot = 0, username?: string) =>
  setStalwartAuthContextInStore(store, slot, context(length, username));
const read = (slot = 0) => readStalwartAuthContextFromStore(store, slot);

beforeEach(() => {
  jar.clear();
  response = new NextResponse();
  store = {
    get: (name: string) => jar.has(name) ? { name, value: jar.get(name)! } : undefined,
    set: (name: string, value: string, options: object) => {
      jar.set(name, value);
      response.cookies.set(name, value, options);
    },
    delete: (name: string) => {
      jar.delete(name);
      response.cookies.delete(name);
    },
  } as unknown as typeof store;
});

describe('Stalwart context cookie transport', () => {
  it('writes a compact single cookie and reads a legacy Base64 envelope', () => {
    write(30);
    expect(jar.size).toBe(1);
    expect(jar.get(BASE)).toMatch(/^[A-Za-z0-9_-]+$/);
    expect(read()).toMatchObject(context(30));
    jar.set(BASE, encryptPayload({ ...context(30), signedInAt: 123 }, 'session-context'));
    expect(read()).toEqual({ ...context(30), signedInAt: 123 });
  });

  it('round trips a large bearer token with realistic serialized cookie sizes and flags', () => {
    vi.stubEnv('COOKIE_SECURE', 'true');
    try {
      write(6500);
      expect(jar.size).toBeGreaterThan(2);
      expect(jar.get(BASE)).toMatch(/^c1\./);
      expect(read()).toEqual({ ...context(6500), signedInAt: expect.any(Number) });
      const headers = response.headers.getSetCookie();
      expect(headers).toHaveLength(jar.size);
      const request = new NextRequest('https://webmail.example/api/account/stalwart/jmap', {
        headers: { cookie: headers.map(header => header.split(';')[0]).join('; ') },
      });
      expect(readStalwartAuthContextFromStore(request.cookies as unknown as typeof store, 0))
        .toEqual({ ...context(6500), signedInAt: expect.any(Number) });
      for (const header of headers) {
        expect(Buffer.byteLength(header)).toBeLessThan(4096);
        expect(header).toContain('Path=/');
        expect(header).toContain('HttpOnly');
        expect(header).toContain('Secure');
        expect(header.toLowerCase()).toContain('samesite=lax');
        expect(header).not.toMatch(/%2B|%2F|%3D|Max-Age|Expires/i);
      }
    } finally {
      vi.unstubAllEnvs();
    }
  });

  it('rejects a missing chunk, an invalid manifest and orphaned chunks', () => {
    write(4500);
    const base = jar.get(BASE)!;
    const chunk = jar.get(CHUNK)!;
    jar.delete(CHUNK);
    expect(read()).toBeNull();
    jar.set(CHUNK, chunk);
    jar.set(BASE, 'c1.99.' + base);
    expect(read()).toBeNull();
    jar.delete(BASE);
    expect(read()).toBeNull();
  });

  it('rejects unexpected trailing chunks and overlong parts', () => {
    write(3500);
    jar.set(BASE + '__chunk_2', 'stale');
    expect(read()).toBeNull();
    jar.delete(BASE + '__chunk_2');
    jar.set(CHUNK, 'A'.repeat(3001));
    expect(read()).toBeNull();
  });

  it('rejects altered, mixed-generation, and wrong-purpose ciphertext', () => {
    write(4500);
    const old = jar.get(CHUNK)!;
    jar.set(CHUNK, (old[0] === 'A' ? 'B' : 'A') + old.slice(1));
    expect(read()).toBeNull();
    write(4500);
    jar.set(CHUNK, old);
    expect(read()).toBeNull();
    jar.clear();
    // Same envelope size and transport, but minted for the wrong purpose.
    const fake = Buffer.from(encryptPayload({ ...context(4500) }, 'wopi-token'), 'base64').toString('base64url');
    const count = Math.ceil(fake.length / 3000);
    jar.set(BASE, 'c1.' + count + '.' + fake.slice(0, 3000));
    for (let i = 1; i < count; i++) jar.set(BASE + '__chunk_' + i, fake.slice(i * 3000, (i + 1) * 3000));
    expect(read()).toBeNull();
  });

  it('replaces large contexts with fewer chunks and eventually a single cookie', () => {
    write(8500);
    const original = jar.size;
    write(3500);
    expect(jar.size).toBeLessThan(original);
    expect(read()).toMatchObject(context(3500));
    write(30);
    expect([...jar.keys()]).toEqual([BASE]);
    expect(read()).toMatchObject(context(30));
  });

  it('does not collide with another account slot and clears only the selected slot', () => {
    write(4500);
    write(4500, 1, 'bob@example.org');
    expect(read(0)).toMatchObject(context(4500));
    expect(read(1)).toMatchObject(context(4500, 'bob@example.org'));
    expect(jar.has(BASE + '_1')).toBe(true);
    expect(jar.has(BASE + '_1__chunk_1')).toBe(true);
    clearStalwartAuthContextInStore(store, 0);
    expect(read()).toBeNull();
    expect(jar.has(CHUNK)).toBe(false);
    expect(read(1)).toMatchObject(context(4500, 'bob@example.org'));
    clearStalwartAuthContextInStore(store, 1);
    expect(jar.size).toBe(0);
  });

  it('cleans orphaned chunks during provider sign-in', () => {
    write(4500);
    jar.delete(BASE);
    clearSlotSignIn(store, 0);
    expect(jar.size).toBe(0);
  });

  it('fails before modifying the context when the bounded chunk capacity is exceeded', () => {
    write(30);
    const old = new Map(jar);
    expect(() => write(25000)).toThrow('exceeds cookie chunk limit');
    expect(jar).toEqual(old);
  });
});
