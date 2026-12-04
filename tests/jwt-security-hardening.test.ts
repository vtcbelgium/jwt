import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  analyzeTimestamp,
  base64UrlDecode,
  formatClaimValue,
  getAlgorithmInfo,
  parseJWT,
  processInput,
} from '../src/tool.ts';

const FIXED_NOW_MS = 1_700_000_000_000;
const FIXED_NOW_SEC = 1_700_000_000;

const RECOMMENDED_ALGS = [
  'HS256', 'HS384', 'HS512',
  'RS256', 'RS384', 'RS512',
  'ES256', 'ES384', 'ES512',
  'PS256', 'PS384', 'PS512',
  'EdDSA',
] as const;

function encodeRaw(value: string): string {
  const bytes = new TextEncoder().encode(value);
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function createTestJWT(
  header: Record<string, unknown>,
  payload: Record<string, unknown>,
  signature = 'signature',
): string {
  return `${encodeRaw(JSON.stringify(header))}.${encodeRaw(JSON.stringify(payload))}.${signature}`;
}

function tokenFrom(headerJson: string, payloadJson: string, signature = 'sig'): string {
  return `${encodeRaw(headerJson)}.${encodeRaw(payloadJson)}.${signature}`;
}

function atFixedNow(run: () => void): void {
  vi.useFakeTimers();
  vi.setSystemTime(FIXED_NOW_MS);
  try {
    run();
  } finally {
    vi.useRealTimers();
  }
}

afterEach(() => {
  vi.useRealTimers();
});

describe('JWT security and boundary hardening', () => {
  describe('base64url padding and alphabet', () => {
    it('decodes missing, canonical, and short padding for a one-byte payload', () => {
      expect(base64UrlDecode('Pg')).toBe('>');
      expect(base64UrlDecode('Pg=')).toBe('>');
      expect(base64UrlDecode('Pg==')).toBe('>');
    });

    it('decodes a segment that needs no padding', () => {
      expect(base64UrlDecode('YWJj')).toBe('abc');
    });

    it('accepts standard base64 + and / as well as the url-safe alphabet', () => {
      const plusToken = btoa('>>>').replace(/=+$/g, '');
      const slashToken = btoa('???').replace(/=+$/g, '');
      expect(plusToken).toContain('+');
      expect(slashToken).toContain('/');
      expect(base64UrlDecode(plusToken)).toBe('>>>');
      expect(base64UrlDecode(slashToken)).toBe('???');
      expect(base64UrlDecode(plusToken.replace(/\+/g, '-'))).toBe('>>>');
      expect(base64UrlDecode(slashToken.replace(/\//g, '_'))).toBe('???');
    });

    it('rejects length mod 4 === 1, excess padding, embedded padding, and whitespace', () => {
      expect(() => base64UrlDecode('P')).toThrow(/base64url/i);
      expect(() => base64UrlDecode('Pg===')).toThrow(/base64url/i);
      expect(() => base64UrlDecode('YWJj====')).toThrow(/base64url/i);
      expect(() => base64UrlDecode('P=g=')).toThrow(/base64url/i);
      expect(() => base64UrlDecode('Pg==\n')).toThrow(/base64url/i);
      expect(() => base64UrlDecode('P g==')).toThrow(/base64url/i);
      expect(() => base64UrlDecode('Pg==\t')).toThrow(/base64url/i);
      expect(() => base64UrlDecode('!!!!')).toThrow(/base64url/i);
    });

    it('replaces invalid utf-8 with the replacement character instead of throwing', () => {
      const encoded = btoa(String.fromCharCode(0xff)).replace(/=+$/g, '');
      expect(base64UrlDecode(encoded)).toBe('\uFFFD');
    });

    it('round-trips utf-8 claims through the same alphabet the decoder accepts', () => {
      const text = 'héllo 😀';
      expect(base64UrlDecode(encodeRaw(text))).toBe(text);
    });
  });

  describe('malformed token structure', () => {
    it('returns an error result for empty, short, and over-segmented tokens', () => {
      for (const input of ['', '   ', '.', '..', '...', 'a', 'a.b', 'a.b.c.d', '\0']) {
        expect(() => processInput(input), input).not.toThrow();
        const res = processInput(input);
        expect(res.success, input).toBe(false);
        expect(res.error, input).toBeTruthy();
      }
    });

    it('rejects json values that are not objects without throwing', () => {
      const samples = [
        tokenFrom('null', '{}'),
        tokenFrom('{}', 'null'),
        tokenFrom('[]', '{}'),
        tokenFrom('{}', '[]'),
        tokenFrom('"HS256"', '{}'),
        tokenFrom('{}', '"payload"'),
        tokenFrom('1', '2'),
        tokenFrom('true', 'false'),
        tokenFrom('{"alg":"HS256"}', ''),
        '***.e30.sig',
        `eyJhbGciOiJIUzI1NiJ9.@@@.sig`,
      ];
      for (const token of samples) {
        expect(() => parseJWT(token), token).not.toThrow();
        expect(parseJWT(token), token).toBeNull();
        expect(() => processInput(token), token).not.toThrow();
        expect(processInput(token).success, token).toBe(false);
      }
    });

    it('accepts an empty signature segment and a padded header segment', () => {
      const header = encodeRaw('{"alg":"HS256"}');
      const payload = encodeRaw('{"sub":"abc"}');
      const pad = '='.repeat((4 - (header.length % 4)) % 4);
      const parsed = parseJWT(`${header}${pad}.${payload}.`);
      expect(parsed).not.toBeNull();
      expect(parsed?.header).toEqual({ alg: 'HS256' });
      expect(parsed?.signature).toBe('');
    });

    it('trims a leading bom and surrounding whitespace, and rejects an internal space or a unicode dot', () => {
      const token = createTestJWT({ alg: 'HS256' }, { sub: 'user' });
      expect(processInput(`\uFEFF\n  ${token}\n`).success).toBe(true);
      expect(processInput(`${token.slice(0, 5)} ${token.slice(5)}`).success).toBe(false);
      expect(processInput(token.replaceAll('.', '\uFF0E')).success).toBe(false);
      expect(() => processInput(token.replace('.', '.\0'))).not.toThrow();
      expect(processInput(token.replace('.', '.\0')).success).toBe(false);
    });

    it('keeps the last duplicate json key', () => {
      const token = tokenFrom('{"alg":"HS256"}', '{"sub":"first","sub":"second"}');
      expect(parseJWT(token)?.payload.sub).toBe('second');
    });
  });

  describe('alg none and the algorithm registry', () => {
    it('recognizes every jose spelling of none and none of the lookalikes', () => {
      for (const variant of ['none', 'NONE', 'None', 'nOnE']) {
        const info = getAlgorithmInfo(variant);
        expect(info.name, variant).toBe('none');
        expect(info.category, variant).toBe('none');
        expect(info.recommended, variant).toBe(false);
        expect(info.description, variant).toContain('INSECURE');
      }

      for (const lookalike of ['none ', ' none', 'none\n', 'none\u0000', 'n\u043ene', 'non']) {
        const info = getAlgorithmInfo(lookalike);
        expect(info.category, JSON.stringify(lookalike)).not.toBe('none');
        expect(info.recommended, JSON.stringify(lookalike)).toBe(false);
      }
    });

    it('keeps every recommended algorithm recommended in any case, including EdDSA', () => {
      for (const alg of RECOMMENDED_ALGS) {
        for (const variant of [alg, alg.toLowerCase(), alg.toUpperCase()]) {
          const info = getAlgorithmInfo(variant);
          expect(info.recommended, variant).toBe(true);
          expect(info.category, variant).not.toBe('none');
          expect(info.category, variant).not.toBe('unknown');
        }
      }
      expect(getAlgorithmInfo('EDDSA').name).toBe('EdDSA');
      expect(getAlgorithmInfo('hs256').name).toBe('HS256');
    });

    it('emits the critical none warning for every case and still does for a non-empty dummy signature', () => {
      atFixedNow(() => {
        for (const alg of ['none', 'NONE', 'None', 'nOnE']) {
          const token = createTestJWT({ alg, typ: 'JWT' }, { sub: 'user' }, 'deadbeef');
          const res = processInput(token);
          expect(res.success, alg).toBe(true);
          expect(res.data, alg).toContain('Algorithm: none (none)');
          expect(res.data, alg).toContain('Recommended: No');
          expect(res.warnings, alg).toEqual([
            `Algorithm '${alg}' is not recommended for production use`,
            'CRITICAL: Token uses "none" algorithm - no signature verification!',
          ]);
          expect(parseJWT(token)?.signature).toBe('deadbeef');
        }
      });
    });

    it('warns on an empty-signature none token and does not call it verified', () => {
      const token = createTestJWT({ alg: 'none', typ: 'JWT' }, { sub: 'user' }, '');
      const res = processInput(token);
      expect(res.success).toBe(true);
      expect(res.data).toContain('Length: 0 chars (base64url)');
      expect(res.data).not.toMatch(/signature (valid|verified)/i);
      expect(res.warnings).toContain('CRITICAL: Token uses "none" algorithm - no signature verification!');
      expect(parseJWT(token)?.signature).toBe('');
    });

    it('does not treat a spaced or cyrillic lookalike as the none algorithm', () => {
      for (const alg of ['none ', 'n\u043ene']) {
        const res = processInput(createTestJWT({ alg }, { sub: 'user' }));
        expect(res.success, alg).toBe(true);
        expect(res.warnings?.some(w => w.startsWith('CRITICAL')), alg).toBe(false);
        expect(res.warnings?.some(w => w.includes('not recommended')), alg).toBe(true);
        expect(res.data, alg).toContain('(unknown)');
      }
    });

    it('reports a missing alg and an invalid alg type without throwing', () => {
      const missing = processInput(createTestJWT({ typ: 'JWT' }, { sub: 'user' }));
      expect(missing.success).toBe(true);
      expect(missing.warnings).toContain('Missing "alg" claim in header');

      for (const headerJson of ['{"alg":1}', '{"alg":true}', '{"alg":{"k":"none"}}', '{"alg":["none","HS256"]}']) {
        const token = tokenFrom(headerJson, '{"sub":"user"}');
        expect(() => processInput(token), headerJson).not.toThrow();
        const res = processInput(token);
        expect(res.success, headerJson).toBe(true);
        expect(res.warnings, headerJson).toContain('Invalid "alg" claim in header');
        expect(res.warnings?.some(w => w.startsWith('CRITICAL')), headerJson).toBe(false);
      }

      expect(() => getAlgorithmInfo(1 as unknown as string)).not.toThrow();
      expect(getAlgorithmInfo(1 as unknown as string).category).toBe('unknown');
    });

    it('returns the raw alg text in warnings so the renderer, not the decoder, escapes it', () => {
      const alg = '</div><img src=x onerror=alert(1)>';
      const res = processInput(createTestJWT({ alg }, { sub: 'x' }));
      expect(res.success).toBe(true);
      expect(res.warnings?.some(w => w.includes(alg))).toBe(true);
    });
  });

  describe('unicode claims and round-trip', () => {
    it('preserves unicode, rtl, newlines, nul, and does not normalize lookalikes', () => {
      const composed = 'é';
      const decomposed = 'e\u0301';
      const payload = {
        sub: 'José 🔐',
        '名前': '太郎',
        bio: 'مرحبا\nשלום',
        rtl: '\u202Eright-to-left',
        nul: 'a\u0000b',
        name: composed,
      };
      const decoded = parseJWT(createTestJWT({ alg: 'HS256', typ: 'JWT' }, payload));
      expect(decoded?.payload).toEqual(payload);
      expect(parseJWT(createTestJWT({ alg: 'HS256' }, { name: decomposed }))?.payload.name).toBe(decomposed);
      expect(composed).not.toBe(decomposed);

      const res = processInput(createTestJWT({ alg: 'HS256' }, payload));
      expect(res.success).toBe(true);
      expect(res.data).toContain('José 🔐');
      expect(res.data).toContain('名前');
      expect(res.data).toContain('a\u0000b');
    });

    it('round-trips nested claims, booleans, null, and key order', () => {
      const payload = {
        z: 1,
        a: 2,
        m: 3,
        aud: ['api', 'admin'],
        flag: false,
        empty: null,
        meta: { roles: [{ name: 'admin', ok: true }], n: 1.5 },
      };
      const decoded = parseJWT(createTestJWT({ alg: 'RS256', kid: 'key-1' }, payload));
      expect(Object.keys(decoded?.payload ?? {})).toEqual(['z', 'a', 'm', 'aud', 'flag', 'empty', 'meta']);
      expect(decoded?.payload).toEqual(payload);
      expect(decoded?.header.kid).toBe('key-1');
    });

    it('decodes the well-known hs256 sample and keeps its signature verbatim', () => {
      const token = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
      const decoded = parseJWT(token);
      expect(decoded?.header).toEqual({ alg: 'HS256', typ: 'JWT' });
      expect(decoded?.payload).toEqual({ sub: '1234567890', name: 'John Doe', iat: 1516239022 });
      expect(decoded?.signature).toBe('SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c');
      const res = processInput(token);
      expect(res.success).toBe(true);
      expect(res.data).toContain('John Doe');
      expect(res.data).not.toMatch(/signature (valid|verified)/i);
    });

    it('lists registered claims in registry order and does not confuse that with alg none', () => {
      atFixedNow(() => {
        const payload = {
          iss: 'https://issuer.example',
          sub: 'user',
          aud: 'api',
          exp: FIXED_NOW_SEC + 3600,
          nbf: FIXED_NOW_SEC - 3600,
          iat: FIXED_NOW_SEC - 60,
          jti: 'id-1',
        };
        const res = processInput(createTestJWT({ alg: 'HS256' }, payload));
        expect(res.success).toBe(true);
        expect(res.warnings).toBeUndefined();
        expect(res.data).toContain('Registered claims present: iss, sub, aud, exp, nbf, iat, jti');
        expect(res.data).toContain('Algorithm: HS256 (symmetric)');
      });
    });
  });

  describe('nested and large payloads', () => {
    it('round-trips a 64-deep object', () => {
      let json = '{"leaf":"end"}';
      let value: Record<string, unknown> = { leaf: 'end' };
      for (let i = 0; i < 64; i++) {
        json = `{"n":${json}}`;
        value = { n: value };
      }
      const token = tokenFrom('{"alg":"HS256"}', json);
      expect(parseJWT(token)?.payload).toEqual(value);
      expect(processInput(token).success).toBe(true);
    });

    it('round-trips a wide object, a long array, and an 80kb claim', () => {
      const wide: Record<string, unknown> = {};
      for (let i = 0; i < 1000; i++) wide[`k${i}`] = i;
      expect(parseJWT(createTestJWT({ alg: 'HS256' }, wide))?.payload).toEqual(wide);

      const roles = Array.from({ length: 500 }, (_, i) => ({ id: i, ok: i % 2 === 0 }));
      expect(parseJWT(createTestJWT({ alg: 'HS256' }, { roles }))?.payload).toEqual({ roles });

      const big = `${'🔐'.repeat(2000)}${'A'.repeat(80_000)}`;
      const decoded = parseJWT(createTestJWT({ alg: 'HS256' }, { data: big }));
      expect(decoded?.payload.data).toBe(big);
      expect(processInput(createTestJWT({ alg: 'HS256' }, { data: big })).success).toBe(true);
    });

    it('stringifies a circular claim value instead of throwing', () => {
      const box: Record<string, unknown> = { ok: true };
      box.self = box;
      expect(() => formatClaimValue('custom', box)).not.toThrow();
      expect(formatClaimValue('custom', box)).toBe('[object Object]');
    });
  });

  describe('exp, nbf, and iat edge timestamps', () => {
    const ref = FIXED_NOW_SEC;

    it('classifies second, minute, hour, and day boundaries', () => {
      expect(analyzeTimestamp(ref, ref)).toMatchObject({ status: 'valid', relative: 'right now' });
      expect(analyzeTimestamp(ref - 0.4, ref)).toMatchObject({ status: 'expired', relative: '0 seconds ago' });
      expect(analyzeTimestamp(ref + 0.4, ref)).toMatchObject({ status: 'future', relative: 'in 0 seconds' });
      expect(analyzeTimestamp(ref - 59, ref).relative).toBe('59 seconds ago');
      expect(analyzeTimestamp(ref - 60, ref).relative).toBe('1 minutes ago');
      expect(analyzeTimestamp(ref - 3600, ref).relative).toBe('1 hours ago');
      expect(analyzeTimestamp(ref - 86400, ref).relative).toBe('1 days ago');
      expect(analyzeTimestamp(ref + 59, ref).relative).toBe('in 59 seconds');
      expect(analyzeTimestamp(ref + 60, ref).relative).toBe('in 1 minutes');
      expect(analyzeTimestamp(ref + 3600, ref).relative).toBe('in 1 hours');
      expect(analyzeTimestamp(ref + 86400, ref).relative).toBe('in 1 days');
    });

    it('formats a negative epoch and refuses non-finite or unrepresentable instants', () => {
      expect(analyzeTimestamp(-1, 0)).toMatchObject({
        status: 'expired',
        iso: '1969-12-31T23:59:59.000Z',
        relative: '1 seconds ago',
      });
      for (const epoch of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, 1e20, -1e20, Number.MAX_SAFE_INTEGER]) {
        expect(() => analyzeTimestamp(epoch, ref), String(epoch)).not.toThrow();
        expect(analyzeTimestamp(epoch, ref).status, String(epoch)).toBe('unknown');
        expect(analyzeTimestamp(epoch, ref).relative, String(epoch)).toBe('invalid timestamp');
      }
      expect(analyzeTimestamp(ref, Number.NaN).status).toBe('unknown');
      expect(formatClaimValue('exp', 1e20)).toContain('UNKNOWN');
      expect(formatClaimValue('exp', Number.NaN)).toContain('invalid timestamp');
      expect(() => formatClaimValue('iat', Number.POSITIVE_INFINITY)).not.toThrow();
    });

    it('warns when exp is in the past and stays quiet when exp is now or in the future', () => {
      atFixedNow(() => {
        const past = processInput(createTestJWT({ alg: 'HS256' }, { exp: ref - 1 }));
        expect(past.warnings).toEqual(['Token expired (exp: 1 seconds ago)']);
        expect(past.data).toContain(new Date((ref - 1) * 1000).toISOString());

        const now = processInput(createTestJWT({ alg: 'HS256' }, { exp: ref }));
        expect(now.warnings).toBeUndefined();
        expect(now.data).toContain('[VALID: right now]');

        const soon = processInput(createTestJWT({ alg: 'HS256' }, { exp: ref + 0.5 }));
        expect(soon.warnings).toBeUndefined();
        expect(soon.data).toContain('FUTURE');

        const later = processInput(createTestJWT({ alg: 'HS256' }, { exp: ref + 86400 * 10 }));
        expect(later.warnings).toBeUndefined();
        expect(later.data).toContain('in 10 days');
      });
    });

    it('warns for a future nbf and does not warn for a past or current nbf', () => {
      atFixedNow(() => {
        const future = processInput(createTestJWT({ alg: 'HS256' }, { nbf: ref + 120 }));
        expect(future.warnings).toEqual(['Token not yet valid (nbf: in 2 minutes)']);

        const almost = processInput(createTestJWT({ alg: 'HS256' }, { nbf: ref + 0.4 }));
        expect(almost.warnings).toEqual(['Token not yet valid (nbf: in 0 seconds)']);

        const past = processInput(createTestJWT({ alg: 'HS256' }, { nbf: ref - 86400 }));
        expect(past.success).toBe(true);
        expect(past.warnings).toBeUndefined();
        expect(past.data).toContain(new Date((ref - 86400) * 1000).toISOString());

        const now = processInput(createTestJWT({ alg: 'HS256' }, { nbf: ref }));
        expect(now.warnings).toBeUndefined();
        expect(now.data).toContain('[VALID: right now]');
      });
    });

    it('does not treat iat as an expiry and still shows it', () => {
      atFixedNow(() => {
        const issued = processInput(createTestJWT({ alg: 'HS256' }, { iat: ref - 3600 }));
        expect(issued.warnings).toBeUndefined();
        expect(issued.data).toContain('iat:');
        expect(issued.data).toContain(new Date((ref - 3600) * 1000).toISOString());

        const future = processInput(createTestJWT({ alg: 'HS256' }, { iat: ref + 3600 }));
        expect(future.warnings).toBeUndefined();
        expect(future.data).toContain('FUTURE');
        expect(future.data).not.toMatch(/not yet valid/i);
      });
    });

    it('combines an expired exp with a future nbf and a critical none header', () => {
      atFixedNow(() => {
        const token = createTestJWT(
          { alg: 'none' },
          { exp: ref - 3600, nbf: ref + 7200 },
          '',
        );
        const res = processInput(token);
        expect(res.warnings).toEqual([
          "Algorithm 'none' is not recommended for production use",
          'CRITICAL: Token uses "none" algorithm - no signature verification!',
          'Token expired (exp: 1 hours ago)',
          'Token not yet valid (nbf: in 2 hours)',
        ]);
      });
    });

    it('does not coerce string, boolean, null, or nested exp values into a clock check', () => {
      atFixedNow(() => {
        const asString = processInput(tokenFrom('{"alg":"HS256"}', '{"exp":"1700000000"}'));
        expect(asString.success).toBe(true);
        expect(asString.data).not.toContain('EXPIRED');
        expect(asString.warnings ?? []).not.toEqual(expect.arrayContaining([expect.stringMatching(/expired/i)]));

        for (const payloadJson of ['{"exp":true}', '{"exp":null}', '{"nested":{"exp":1}}']) {
          const res = processInput(tokenFrom('{"alg":"HS256"}', payloadJson));
          expect(res.success, payloadJson).toBe(true);
          expect(res.warnings, payloadJson).toBeUndefined();
        }
      });
    });

    it('reports unrepresentable numeric dates instead of throwing or calling them not-yet-valid', () => {
      atFixedNow(() => {
        for (const [key, json] of [
          ['exp', '{"exp":1e20}'],
          ['nbf', '{"nbf":-1e20}'],
          ['iat', '{"iat":9007199254740991}'],
        ] as const) {
          const token = tokenFrom('{"alg":"HS256"}', json);
          expect(() => processInput(token), key).not.toThrow();
          const res = processInput(token);
          expect(res.success, key).toBe(true);
          expect(res.warnings, key).toEqual([`Invalid numeric date for ${key}`]);
          expect(res.data, key).toContain('UNKNOWN');
          expect(res.data, key).toContain('invalid timestamp');
        }
      });
    });

    it('still decodes a pre-epoch exp as expired', () => {
      atFixedNow(() => {
        const res = processInput(createTestJWT({ alg: 'HS256' }, { exp: -1 }));
        expect(res.success).toBe(true);
        expect(res.warnings?.[0]).toMatch(/^Token expired \(exp: /);
        expect(res.data).toContain('1969-12-31T23:59:59.000Z');
      });
    });
  });

  describe('invalid signatures', () => {
    it('preserves a non-base64 and unicode signature without parsing it as a claim', () => {
      const evilSig = encodeRaw('{"admin":true}');
      const token = createTestJWT({ alg: 'HS256' }, { sub: 'u' }, `${evilSig}签名 @@@`);
      const decoded = parseJWT(token);
      expect(decoded?.payload).toEqual({ sub: 'u' });
      expect(decoded?.signature).toBe(`${evilSig}签名 @@@`);
      const res = processInput(token);
      expect(res.success).toBe(true);
      expect(res.data).toContain(`Raw: ${evilSig}签名 @@@`);
      expect(res.data).not.toMatch(/signature (valid|verified)/i);
      expect(res.data).not.toContain('"admin":true');
    });

    it('rejects a signature segment that introduces a fourth dot', () => {
      const token = createTestJWT({ alg: 'HS256' }, { sub: 'u' });
      expect(parseJWT(`${token}.extra`)).toBeNull();
    });

    it('shows an empty hs256 signature as length 0 and does not call it verified', () => {
      const res = processInput(createTestJWT({ alg: 'HS256', typ: 'JWT' }, { sub: 'a' }, ''));
      expect(res.success).toBe(true);
      expect(res.data).toContain('Length: 0 chars (base64url)');
      expect(res.data).not.toMatch(/verified/i);
      expect(res.warnings).toBeUndefined();
    });

    it('accepts a long signature segment without throwing', () => {
      const signature = 'A'.repeat(10_000);
      const res = processInput(createTestJWT({ alg: 'HS256' }, { sub: 'a' }, signature));
      expect(res.success).toBe(true);
      expect(res.data).toContain('Length: 10000 chars (base64url)');
      expect(parseJWT(createTestJWT({ alg: 'HS256' }, { sub: 'a' }, signature))?.signature).toBe(signature);
    });

    it('decodes a tampered hmac without labeling either token verified', async () => {
      const secret = 'test-secret';
      const header = { alg: 'HS256', typ: 'JWT' };
      const payload = { sub: 'user-1', iat: 1_516_239_022 };
      const token = await signHs256(header, payload, secret);
      const tampered = flipSignatureByte(token);

      expect(await hs256Valid(token, secret)).toBe(true);
      expect(await hs256Valid(tampered, secret)).toBe(false);
      expect(tampered).not.toBe(token);

      const good = processInput(token);
      const bad = processInput(tampered);
      expect(good.success).toBe(true);
      expect(bad.success).toBe(true);
      expect(good.data).not.toMatch(/signature (valid|verified)/i);
      expect(bad.data).not.toMatch(/signature (valid|verified)/i);
      expect(parseJWT(token)?.payload).toEqual(payload);
      expect(parseJWT(tampered)?.payload).toEqual(payload);
      expect(parseJWT(tampered)?.signature).not.toBe(parseJWT(token)?.signature);
      expect(bad.data).toContain(`Raw: ${tampered.split('.')[2]}`);
    });
  });

  describe('prototype and remote-reference boundaries', () => {
    it('does not pollute object.prototype from header or payload keys', () => {
      const token = tokenFrom(
        '{"alg":"HS256","__proto__":{"admin":true},"constructor":{"prototype":{"pwned":true}}}',
        '{"__proto__":{"role":"admin"},"constructor":{"prototype":{"pwned":true}},"sub":"user"}',
      );
      const decoded = parseJWT(token);
      expect(decoded?.payload.sub).toBe('user');
      expect(({} as { admin?: boolean }).admin).toBeUndefined();
      expect(({} as { pwned?: boolean }).pwned).toBeUndefined();
      expect(({} as { role?: string }).role).toBeUndefined();
      expect(processInput(token).success).toBe(true);
    });

    it('displays jku and x5u without fetching them', () => {
      const fetchMock = vi.fn();
      vi.stubGlobal('fetch', fetchMock);
      try {
        const token = createTestJWT(
          {
            alg: 'RS256',
            jku: 'https://evil.example/jwks.json',
            x5u: 'https://evil.example/cert.pem',
            jwk: { kty: 'RSA', n: 'x', e: 'AQAB' },
          },
          { sub: 'user', iss: 'javascript:alert(1)' },
        );
        const res = processInput(token);
        expect(res.success).toBe(true);
        expect(res.data).toContain('https://evil.example/jwks.json');
        expect(res.data).toContain('https://evil.example/cert.pem');
        expect(res.data).toContain('javascript:alert(1)');
        expect(fetchMock).not.toHaveBeenCalled();
      } finally {
        vi.unstubAllGlobals();
      }
    });
  });

  describe('rendered warnings and claims stay text', () => {
    it('escapes header and payload markup before inserting it into the page', async () => {
      stubMatchMedia();
      localStorage.clear();
      document.body.innerHTML = `
        <textarea id="app-input"></textarea>
        <div id="actions">
          <button id="action-process" type="button">Decode</button>
          <button id="action-clear" type="button">Clear</button>
          <button id="action-copy" type="button">Copy</button>
        </div>
        <div id="output-region"></div>
      `;

      await import('../src/main.ts');
      document.dispatchEvent(new Event('DOMContentLoaded'));

      const alg = '</div><img src=x onerror=alert(1)>';
      const sub = '</code></pre><img src=x onerror=alert(2)>';
      const input = document.getElementById('app-input') as HTMLTextAreaElement;
      const button = document.getElementById('action-process') as HTMLButtonElement;
      const output = document.getElementById('output-region') as HTMLElement;
      input.value = createTestJWT({ alg, typ: 'JWT' }, { sub, iss: 'a&b<c>' });
      button.click();

      expect(output.textContent).toContain('not recommended');
      expect(output.textContent).toContain(alg);
      expect(output.textContent).toContain(sub);
      expect(output.textContent).toContain('a&b<c>');
      expect(output.querySelector('img')).toBeNull();
      expect(output.querySelector('script')).toBeNull();
      expect(output.querySelector('[onerror]')).toBeNull();
      expect(output.innerHTML.includes('<img')).toBe(false);
      expect(output.innerHTML).toContain('&lt;img');
      expect(output.innerHTML).toContain('&amp;');
    });
  });
});

function stubMatchMedia(): void {
  Object.defineProperty(window, 'matchMedia', {
    configurable: true,
    writable: true,
    value: (query: string) => ({
      matches: false,
      media: query,
      onchange: null,
      addListener: () => undefined,
      removeListener: () => undefined,
      addEventListener: () => undefined,
      removeEventListener: () => undefined,
      dispatchEvent: () => false,
    }),
  });
}

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function base64UrlToBytes(input: string): Uint8Array {
  const padded = input.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (input.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

async function signHs256(
  header: Record<string, unknown>,
  payload: Record<string, unknown>,
  secret: string,
): Promise<string> {
  const unsigned = `${encodeRaw(JSON.stringify(header))}.${encodeRaw(JSON.stringify(payload))}`;
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(unsigned)));
  return `${unsigned}.${bytesToBase64Url(sig)}`;
}

async function hs256Valid(token: string, secret: string): Promise<boolean> {
  const [header, payload, signature] = token.split('.');
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['verify'],
  );
  return crypto.subtle.verify(
    'HMAC',
    key,
    base64UrlToBytes(signature),
    new TextEncoder().encode(`${header}.${payload}`),
  );
}

function flipSignatureByte(token: string): string {
  // Flip the first character. The final base64url character of a SHA-256 tag
  // can sit in unused padding bits, so changing it may leave the MAC intact.
  const parts = token.split('.');
  const signature = parts[2];
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  const index = alphabet.indexOf(signature[0]);
  const replacement = alphabet[(index + 1) % alphabet.length];
  parts[2] = `${replacement}${signature.slice(1)}`;
  return parts.join('.');
}
