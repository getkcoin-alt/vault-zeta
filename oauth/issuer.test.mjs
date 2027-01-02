import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash, createPublicKey, generateKeyPairSync, randomBytes, sign, verify } from 'node:crypto';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { request } from 'node:http';
import { createServer } from 'node:net';
import { once } from 'node:events';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { exerciseConnect } from './connect-check.mjs';

const issuer = 'https://vault.example.test';
const reader = issuer + '/mcp/oauth';
const vaultScope = 'staging/issuer-test';
const writer = issuer + '/mcp/oauth-write/' + createHash('sha256').update(vaultScope).digest('hex');
const claude = {
  client_id: 'https://claude.ai/oauth/mcp-oauth-client-metadata',
  client_name: 'Claude test fixture',
  redirect_uris: ['https://claude.ai/api/mcp/auth_callback'],
  token_endpoint_auth_method: 'none',
  grant_types: ['authorization_code', 'refresh_token'],
  response_types: ['code'],
};

function localRequest(port, jar, path, form) {
  const registration = path === '/oauth/register';
  const body = form ? (registration ? JSON.stringify(form) : new URLSearchParams(form).toString()) : null;
  const headers = {
    host: new URL(issuer).host, 'x-forwarded-proto': 'https',
    cookie: [...jar].map(([key, value]) => key + '=' + value).join('; '),
  };
  if (body !== null) {
    Object.assign(headers, {
      'content-type': registration ? 'application/json' : 'application/x-www-form-urlencoded',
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

async function verifyIssuer(t, scopedWriterEnabled, useSignedClient = false, dashboard = false, connect = false) {
  const clientKeys = useSignedClient && generateKeyPairSync('rsa', { modulusLength: 2048 });
  const client = useSignedClient ? {
    ...claude, client_id: 'https://chatgpt.com/oauth/client.json', client_name: 'ChatGPT test fixture',
    redirect_uris: ['https://chatgpt.com/connector_platform_oauth_redirect'],
    token_endpoint_auth_method: 'private_key_jwt', token_endpoint_auth_signing_alg: 'RS256',
    jwks_uri: 'https://chatgpt.com/oauth/jwks.json',
  } : claude;
  const documents = { [client.client_id]: client };
  if (useSignedClient) {
    documents[client.jwks_uri] = { keys: [
      { ...clientKeys.publicKey.export({ format: 'jwk' }), kid: 'client', alg: 'RS256', use: 'sig' },
    ] };
  }

  function clientAuth() {
    const client_id = client.client_id;
    if (!useSignedClient) return { client_id };
    const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url');
    const claims = { iss: client_id, sub: client_id, aud: issuer,
      jti: randomBytes(16).toString('hex'), exp: Math.floor(Date.now() / 1000) + 60 };
    const data = encode({ alg: 'RS256', kid: 'client' }) + '.' + encode(claims);
    const sig = sign('RSA-SHA256', Buffer.from(data), clientKeys.privateKey);
    return { client_id, client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
      client_assertion: data + '.' + sig.toString('base64url') };
  }

  const dir = await mkdtemp(join(tmpdir(), 'vault-zeta-issuer-'));
  const password = randomBytes(24).toString('hex');
  const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = { ...privateKey.export({ format: 'jwk' }), use: 'sig', alg: 'RS256', kid: 'test-key' };
  const fetchHook = join(dir, 'client-metadata.mjs');
  await Promise.all([
    writeFile(join(dir, 'owner-password'), password, { mode: 0o600 }),
    writeFile(join(dir, 'cookie-key'), randomBytes(32).toString('hex'), { mode: 0o600 }),
    writeFile(join(dir, 'signing-key'), JSON.stringify(jwk), { mode: 0o600 }),
    // Stub only remote client metadata and public keys. All issuer, browser-form, and token
    // exchanges below use the actual Node HTTP server and oidc-provider.
    writeFile(fetchHook, `import https from 'node:https';
    import { syncBuiltinESMExports } from 'node:module';
    import { Readable } from 'node:stream';
    import { EventEmitter } from 'node:events';
    // Stub only the outbound TLS transport for the third-party metadata fixture.
    https.request = (url, options, callback) => {
      if (url !== 'https://new.example/client.json' || !options.lookup || options.agent !== false) {
        throw Error('Unexpected metadata request');
      }
      const request = new EventEmitter();
      request.end = () => {
        const response = Readable.from([Buffer.from(JSON.stringify({
          client_id: url, token_endpoint_auth_method: 'none',
          redirect_uris: ['https://new.example/callback'], grant_types: ['authorization_code','refresh_token'],
          response_types: ['code'], client_name: 'Ignore this name',
        }))]);
        response.statusCode = 200;
        response.headers = {'content-type':'application/json'};
        callback(response);
      };
      return request;
    };
    syncBuiltinESMExports();
    globalThis.fetch = async (url) => {
      const documents = ${JSON.stringify(documents)};
      if (!Object.hasOwn(documents, String(url))) throw Error('Unexpected outbound URL');
      return new Response(JSON.stringify(documents[String(url)]), {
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
  delete env.VAULT_ZETA_ACCESS_DIR;
  delete env.VAULT_ZETA_REQUIRE_APPROVAL;
  delete env.VAULT_ZETA_CONNECT_PROJECT;
  if (dashboard) {
    env.VAULT_ZETA_ACCESS_DIR = dir;
    await mkdir(join(dir, 'agents'));
    await mkdir(join(dir, 'activity'));
    await mkdir(join(dir, 'oauth'));
    await mkdir(join(dir, 'revoked'));
    if (connect || process.env.VAULT_ZETA_TEST_DASHBOARD === '1') {
      await mkdir(join(dir, 'policies'), { mode: 0o750 });
      env.VAULT_ZETA_REQUIRE_APPROVAL = '1';
    }
  }
  delete env.VAULT_ZETA_OAUTH_WRITE_MEMORY_SCOPE;
  if (scopedWriterEnabled) env.VAULT_ZETA_OAUTH_WRITE_MEMORY_SCOPE = vaultScope;
  // Also run both existing approved clients with public onboarding enabled.
  if (env.VAULT_ZETA_REQUIRE_APPROVAL) env.VAULT_ZETA_CONNECT_PROJECT = vaultScope;
  const child = spawn(process.execPath, ['--import', fetchHook, fileURLToPath(serverPath)], {
    env,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let stdout = '';
  child.stdout.on('data', value => { stdout += value; });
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
  if (connect) {
    const publicKey = createPublicKey(privateKey).export({ format: 'jwk' });
    await exerciseConnect({ issuer, dir, env, password, publicKey, vaultScope, metadata, port,
      request: (jar, path, form) => localRequest(port, jar, path, form) });
    assert.ok(!stdout.includes(password) && !stderr.includes(password));
    return;
  }
  if (!env.VAULT_ZETA_CONNECT_PROJECT) assert.ok(!JSON.parse(metadata.body).registration_endpoint);

  function exerciseAgent(token, resource, stage) {
    const result = spawnSync('python', ['tests/issuer_dashboard_check.py'], {
      cwd: fileURLToPath(new URL('../', import.meta.url)), env: { ...env, PYTHONPATH: 'src' },
      input: JSON.stringify({
        token, resource, vaultScope, stage, name: useSignedClient ? 'ChatGPT' : 'Claude',
        publicKey: createPublicKey(privateKey).export({ format: 'jwk' }),
      }),
    });
    assert.equal(result.status, 0, 'Owner/MCP check failed at ' + stage);
  }

  async function authorize(resource, scope, approve) {
    const verifier = randomBytes(32).toString('base64url');
    const state = randomBytes(16).toString('hex');
    const query = new URLSearchParams({
      client_id: client.client_id, redirect_uri: client.redirect_uris[0], response_type: 'code',
      resource, scope, state, code_challenge_method: 'S256',
      code_challenge: createHash('sha256').update(verifier).digest('base64url'),
    });
    if (resource === reader) {
      const silent = await localRequest(port, new Map(), '/oauth/authorize?' + query + '&prompt=none');
      const target = new URL(silent.location, issuer);
      assert.equal(target.origin + target.pathname, client.redirect_uris[0]);
      assert.equal(target.searchParams.get('error'), 'login_required');
      assert.ok(!target.searchParams.has('code'));
    }
    if (!useSignedClient) {
      query.set('prompt', 'consent');
      query.set('scope', scope + ' offline_access');
    }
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
          assert.ok(result.body.includes('automatically renew the same access for up to 30 days'));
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
      grant_type: 'authorization_code', ...clientAuth(), redirect_uri: client.redirect_uris[0],
      code: callback.searchParams.get('code'), code_verifier: verifier, resource,
    });
    const first = JSON.parse(exchange.body);
    assert.equal(exchange.status, 200, first.error);
    const initial = checkAccess(first, resource);
    assert.ok(first.refresh_token);
    if (env.VAULT_ZETA_REQUIRE_APPROVAL) exerciseAgent(first.access_token, resource, 'approve');
    const refresh = (value, extra = {}) => localRequest(port, new Map(), '/oauth/token', {
      grant_type: 'refresh_token', ...clientAuth(), refresh_token: value, ...extra,
    });
    if (resource === reader && scopedWriterEnabled) {
      const wrong = await refresh(first.refresh_token, { resource: writer });
      assert.equal(JSON.parse(wrong.body).error, 'invalid_target');
      const wider = await refresh(first.refresh_token, { scope: 'vault:read vault:write' });
      assert.equal(JSON.parse(wider.body).error, 'invalid_scope');
    }
    // No browser cookies or new authorization. Clients may omit the resource on renewal.
    const renewed = await refresh(first.refresh_token, useSignedClient ? {} : { resource });
    const second = JSON.parse(renewed.body);
    assert.equal(renewed.status, 200, second.error);
    assert.deepEqual(checkAccess(second, resource), initial);
    assert.ok(second.refresh_token && second.refresh_token !== first.refresh_token);
    const third = JSON.parse((await refresh(second.refresh_token)).body);
    assert.deepEqual(checkAccess(third, resource), initial);
    assert.ok(third.refresh_token && third.refresh_token !== second.refresh_token);
    if (dashboard) {
      const claims = token => JSON.parse(Buffer.from(token.split('.')[1], 'base64url'));
      const key = claims(first.access_token).vz_grant;
      assert.match(key, /^oauth-[a-f0-9]{64}$/);
      assert.equal(key, claims(third.access_token).vz_grant);
      const json = await readFile(join(dir, 'oauth', 'connections.json'), 'utf8');
      const row = JSON.parse(json).find(entry => entry.key === key);
      assert.ok(row.renewed && row.renew > row.renewed && row.renew <= row.expires);
      assert.equal(row.name, useSignedClient ? 'ChatGPT' : 'Claude');
      assert.equal(row.scope, resource === reader ? 'Entire vault' : vaultScope);
      assert.equal(row.read_vault, resource === reader);
      assert.equal(row.write_scope, resource === reader ? null : vaultScope);
      assert.ok(!json.includes(third.refresh_token) && !json.includes(third.access_token));
      if (process.env.VAULT_ZETA_TEST_DASHBOARD === '1') {
        exerciseAgent(third.access_token, resource, 'recall-and-revoke');
      } else {
        await writeFile(join(dir, 'revoked', key), '');
      }
    } else if (resource === reader) {
      const revoked = await localRequest(port, new Map(), '/oauth/revoke', {
        ...clientAuth(), token: third.refresh_token, token_type_hint: 'refresh_token',
      });
      assert.equal(revoked.status, 200);
    } else {
      const used = await refresh(first.refresh_token);
      assert.equal(JSON.parse(used.body).error, 'invalid_grant');
    }
    assert.equal(JSON.parse((await refresh(third.refresh_token)).body).error, 'invalid_grant');
    const events = stdout.trim().split('\n')
      .filter(line => line.startsWith('{"event":"oauth_exchange"')).map(line => JSON.parse(line));
    assert.ok(events.some(event => event.event === 'oauth_exchange' && event.flow === 'refresh'
      && event.renewable && event.access_seconds === 600 && event.client === new URL(client.client_id).hostname
      && event.access === (resource === reader ? 'reader' : 'scoped_writer')));
    assert.ok(!stdout.includes(first.refresh_token) && !stdout.includes(first.access_token));
    return initial;
  }

  function checkAccess(response, resource) {
    assert.ok(response.access_token, response.error);
    const token = response.access_token;
    const [header, payload, signature] = token.split('.');
    assert.ok(verify('RSA-SHA256', Buffer.from(header + '.' + payload), privateKey, Buffer.from(signature, 'base64url')));
    const claims = JSON.parse(Buffer.from(payload, 'base64url'));
    assert.equal(claims.aud, resource);
    assert.equal(claims.exp - claims.iat, 600);
    assert.equal(response.expires_in, 600);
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

test('Fresh clients connect with only owner consent, scoped access, renewal and revocation',
  { timeout: 90000 }, t => verifyIssuer(t, true, false, true, true));

test('OAuth issuer separates read and scoped write consent, audiences and token grants', { timeout: 20000 },
  t => verifyIssuer(t, true));
test('OAuth issuer rejects writer authorization when the writer is disabled', { timeout: 20000 },
  t => verifyIssuer(t, false));

test('ChatGPT signed client can renew with explicit owner consent when offline_access was omitted',
  { timeout: 20000 }, t => verifyIssuer(t, true, true));

test('Owner revocation blocks renewal of signed ChatGPT grants', { timeout: 60000 },
  t => verifyIssuer(t, true, true, true));
test('Owner revocation blocks renewal of Claude grants', { timeout: 60000 },
  t => verifyIssuer(t, true, false, true));
