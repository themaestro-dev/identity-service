import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { generateKeyPairSync, createPublicKey, createPrivateKey } from 'crypto';
import type { AddressInfo } from 'net';
import type { Server } from 'http';
import express from 'express';
import { SignJWT } from 'jose';

// Tokens are verified against the service's own JWKS: mock the key store with a known test key.
const { privateKey: testPrivateKeyPem, publicKey: testPublicKeyPem } = generateKeyPairSync('rsa', {
  modulusLength: 2048,
  publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
});
const testJwk = createPublicKey(testPublicKeyPem).export({ format: 'jwk' }) as Record<string, string>;

vi.mock('../src/utils/key-store.js', () => ({
  listPublicKeys: vi.fn(async () => [{ kid: 'test-kid', kty: 'RSA', alg: 'RS256', use: 'sig', n: testJwk.n, e: testJwk.e }])
}));

import { CONFIG } from '../src/config.js';
import { verifyOwnToken } from '../src/core/own-token.js';
import { verifyAdminToken } from '../src/core/admin-auth.js';
import { createMeRouter } from '../src/routes/me-routes.js';
import type { RecordConfig } from '../src/record/index.js';
import { fixtures } from './helpers/fixtures.js';
import { testStore, type TestStore } from './helpers/store.js';

/**
 * US-0294 AC-7: a person's access token now carries a signed `azp` claim (the client it was issued to).
 * Every place in this repository that verifies a token of this service reads the claims it needs and
 * none refuses a token for one it does not know: the shared verifier (`verifyOwnToken`, behind `/v1/me`,
 * `/v1/approvals` and the admin plane), the admin plane's operator reading, and `/v1/me`. The SDK and the
 * React package never verify a token (they carry it), so there is nothing to check there.
 */
describe('a token carrying azp is accepted wherever this service verifies one', () => {
  const record: RecordConfig = { workspaceId: 'ws-identity-test', consequenceClass: 'c1' };
  let db: TestStore;
  let server: Server;
  let base: string;

  const sign = (claims: Record<string, unknown>) =>
    new SignJWT(claims)
      .setProtectedHeader({ alg: 'RS256', kid: 'test-kid', typ: 'JWT' })
      .setIssuer(CONFIG.auth.jwtIssuer)
      .setAudience('maestro')
      .setIssuedAt()
      .setExpirationTime('5m')
      .sign(createPrivateKey(testPrivateKeyPem));

  beforeEach(async () => {
    db = await testStore(record.workspaceId);
    await fixtures.user(db.store, { _id: 'user-local', email: 'a@x.test' });
    const app = express();
    app.use(express.json());
    app.use('/v1/me', createMeRouter({ store: db.store, verifyToken: verifyOwnToken, record }));
    await new Promise<void>((resolve) => { server = app.listen(0, () => resolve()); });
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });

  afterEach(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await db.drop();
  });

  const door = { method: 'GET', path: '/admin/v1/stats' };

  it('the shared verifier returns the claims, azp among them', async () => {
    const claims = await verifyOwnToken(await sign({ sub: 'user-local', azp: 'some-client' }));
    expect(claims.azp).toBe('some-client');
    expect(claims.sub).toBe('user-local');
  });

  it('the admin plane still reads an operator from a user token that carries azp, and a machine token that carries it too', async () => {
    const operator = await verifyAdminToken(await sign({ sub: 'user-local', azp: 'some-client', roles: [...CONFIG.admin.operatorRoles] }), door);
    expect(operator.kind).toBe('operator');
    const machine = await verifyAdminToken(await sign({ cid: 'ci-1', sub: 'ci-1', scope: CONFIG.admin.requiredScope, azp: 'some-client' }), door);
    expect(machine.kind).toBe('machine');
  });

  it('/v1/me answers a person whatever client their token was issued to', async () => {
    for (const azp of ['some-client', 'another-client']) {
      const res = await fetch(`${base}/v1/me`, { headers: { authorization: `Bearer ${await sign({ sub: 'user-local', azp })}` } });
      expect(res.status, azp).toBe(200);
    }
  });
});
