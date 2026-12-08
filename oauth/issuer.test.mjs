import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash, generateKeyPairSync, randomBytes, verify } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { request } from 'node:http';
import { createServer } from 'node:net';
import { once } from 'node:events';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';

const issuer = 'https://vault.example.test';
const reader = issuer + '/mcp/oauth';
const vaultScope = 'staging/issuer-test';
const writer = issuer + '/mcp/oauth-write/' + createHash('sha256').update(vaultScope).digest('hex');
const client = {
  client_id: 'https://claude.ai/oauth/mcp-oauth-client-metadata',
  client_name: 'Claude test fixture',
  redirect_uris: ['https://claude.ai/api/mcp/auth_callback'],
  token_endpoint_auth_method: 'none',
  grant_types: ['authorization_code', 'refresh_token'],
  response_types: ['code'],
};

function localRequest(port, jar, path, form) {
  const body = form ? new URLSearchParams(form).toString() : null;
  const headers = {
    host: new URL(issuer).host, 'x-forwarded-proto': 'https',
    cookie: [...jar].map(([key, value]) => key + '=' + value).join('; '),
  };
  if (body !== null) {
    Object.assign(headers, {
      'content-type': 'application/x-www-form-urlencoded',
      'content-length': Buffer.byteLength(body),
    });
    if (path.startsWith('/oauth/interaction/')) headers.origin = issuer;
  }
  return new Promise((resolve, reject) => {
    const req = request({
      host: '127.0.0.1', port, path, method: body === null ? 'GET' : 'POST', headers,
    }, response => {
      for (const cookie of response.headers['set-cookie'] || []) {
        const [pair] = cookie.split(';');
        const equals = pair.indexOf('=');
        jar.set(pair.slice(0, equals), pair.slice(equals + 1));
      }
      const chunks = [];
      response.on('data', chunk => chunks.push(chunk));
      response.on('end', () => resolve({
        status: response.statusCode, location: response.headers.location,
        body: Buffer.concat(chunks).toString('utf8'),
      }));
      response.on('error', reject);
    });
    req.on('error', reject);
    req.setTimeout(3000, () => req.destroy(new Error('Issuer request timed out')));
    req.end(body);
  });
}

async function verifyIssuer(t, scopedWriterEnabled) {
  const dir = await mkdtemp(join(tmpdir(), 'vault-zeta-issuer-'));
  const password = randomBytes(24).toString('hex');
  const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = { ...privateKey.export({ format: 'jwk' }), use: 'sig', alg: 'RS256', kid: 'test-key' };
  const fetchHook = join(dir, 'client-metadata.mjs');
  await Promise.all([
    writeFile(join(dir, 'owner-password'), password, { mode: 0o600 }),
    writeFile(join(dir, 'cookie-key'), randomBytes(32).toString('hex'), { mode: 0o600 }),
    writeFile(join(dir, 'signing-key'), JSON.stringify(jwk), { mode: 0o600 }),
    // Stub only the remote metadata document. All issuer, browser-form, and token
    // exchanges below use the actual Node HTTP server and oidc-provider.
    writeFile(fetchHook, `globalThis.fetch = async (url) => {
      if (String(url) !== ${JSON.stringify(client.client_id)}) throw Error('Unexpected outbound URL');
      return new Response(${JSON.stringify(JSON.stringify(client))}, {
        headers: {'Content-Type': 'application/json'}
      });
    };`),
  ]);
  const portProbe = createServer();
  portProbe.listen(0, '127.0.0.1');
  await once(portProbe, 'listening');
  const { port } = portProbe.address();
  portProbe.close();
  await once(portProbe, 'close');
  const serverPath = new URL('./server.mjs', import.meta.url);
  const env = { ...process.env, PORT: String(port), STATE_DIRECTORY: dir, CREDENTIALS_DIRECTORY: dir,
    VAULT_ZETA_OAUTH_ISSUER: issuer };
  delete env.VAULT_ZETA_OAUTH_WRITE_MEMORY_SCOPE;
  if (scopedWriterEnabled) env.VAULT_ZETA_OAUTH_WRITE_MEMORY_SCOPE = vaultScope;
  const child = spawn(process.execPath, ['--import', fetchHook, fileURLToPath(serverPath)], {
    env,
    stdio: ['ignore', 'ignore', 'pipe'],
  });
  let stderr = '';
  child.stderr.on('data', value => { stderr += value; });
  t.after(async () => {
    if (child.exitCode === null && child.signalCode === null) {
      const exited = once(child, 'exit');
      child.kill();
      await exited;
    }
    await rm(dir, { recursive: true, force: true });
  });

  const jar = new Map();
  let metadata;
  for (let attempt = 0; attempt < 60 && child.exitCode === null; attempt++) {
    try {
      metadata = await localRequest(port, jar, '/.well-known/oauth-authorization-server');
      break;
    } catch {
      await delay(80);
    }
  }
  assert.equal(metadata?.status, 200, stderr);

  async function authorize(resource, scope, approve) {
    const verifier = randomBytes(32).toString('base64url');
    const state = randomBytes(16).toString('hex');
    const query = new URLSearchParams({
      client_id: client.client_id, redirect_uri: client.redirect_uris[0], response_type: 'code',
      resource, scope, state, code_challenge_method: 'S256',
      code_challenge: createHash('sha256').update(verifier).digest('base64url'),
    });
    let result = await localRequest(port, jar, '/oauth/authorize?' + query);
    if (resource === writer && !scopedWriterEnabled) {
      const target = result.location ? new URL(result.location, issuer) : null;
      assert.equal(target?.searchParams.get('error') || (result.body.includes('(invalid_target).') && 'invalid_target'),
        'invalid_target', result.body);
      assert.ok(!target?.searchParams.has('code'));
      return;
    }
    let sawConsent = false;
    let callback;
    for (let step = 0; step < 12; step++) {
      assert.ok(result.location, result.body + stderr);
      const target = new URL(result.location, issuer);
      if (target.origin !== issuer) {
        callback = target;
        break;
      }
      result = await localRequest(port, jar, target.pathname + target.search);
      if (target.pathname.startsWith('/oauth/interaction/')) {
        assert.equal(result.status, 200, result.body + stderr);
        if (result.body.includes('Sign in to Vault Zeta')) {
          result = await localRequest(port, jar, target.pathname, { password });
        } else {
          sawConsent = true;
          const expected = resource === writer ? 'Allow scoped read and write access' : 'Allow read access';
          assert.ok(result.body.includes(expected), result.body);
          if (resource === writer) assert.ok(result.body.includes(vaultScope));
          else assert.ok(result.body.includes('from this Vault Zeta server.'));
          result = await localRequest(port, jar, target.pathname, { action: approve ? 'allow' : 'deny' });
        }
      }
    }
    assert.ok(sawConsent && callback, stderr);
    assert.equal(callback.origin + callback.pathname, client.redirect_uris[0]);
    assert.equal(callback.searchParams.get('state'), state);
    if (!approve) {
      assert.equal(callback.searchParams.get('error'), 'access_denied');
      return;
    }
    assert.ok(callback.searchParams.has('code'), callback.searchParams.get('error'));
    const exchange = await localRequest(port, jar, '/oauth/token', {
      grant_type: 'authorization_code', client_id: client.client_id, redirect_uri: client.redirect_uris[0],
      code: callback.searchParams.get('code'), code_verifier: verifier, resource,
    });
    assert.equal(exchange.status, 200, exchange.body);
    const token = JSON.parse(exchange.body).access_token;
    const [header, payload, signature] = token.split('.');
    assert.ok(verify('RSA-SHA256', Buffer.from(header + '.' + payload), privateKey, Buffer.from(signature, 'base64url')));
    const claims = JSON.parse(Buffer.from(payload, 'base64url'));
    assert.equal(claims.aud, resource);
    return new Set(claims.scope.split(' '));
  }

  assert.deepEqual(await authorize(reader, 'vault:read vault:write', true), new Set(['vault:read']));
  if (scopedWriterEnabled) {
    await authorize(writer, 'vault:read', false);
    assert.deepEqual(await authorize(writer, 'vault:read', true), new Set(['vault:read', 'vault:write']));
  } else {
    await authorize(writer, 'vault:read vault:write', true);
  }
}

test('OAuth issuer separates read and scoped write consent, audiences and token grants', { timeout: 20000 },
  t => verifyIssuer(t, true));
test('OAuth issuer rejects writer authorization when the writer is disabled', { timeout: 20000 },
  t => verifyIssuer(t, false));
