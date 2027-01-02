// HTTP authorization code exchanges against a real issuer, with disposable clients.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { createHash, randomBytes } from 'node:crypto';
import { readFile, readdir, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { acceptsClient, metadataId, publicAddress } from './connect.mjs';

export async function exerciseConnect({ issuer, dir, env, password, publicKey, vaultScope, metadata, request, port }) {
  for (const ip of ['127.0.0.1', '0.0.0.0', '10.1.2.3', '169.254.169.254', '192.168.1.1', '::1']) {
    assert.equal(publicAddress(ip), false);
  }
  assert.ok(publicAddress('1.1.1.1'));
  for (const id of [issuer + '/app', 'https://127.0.0.1/x', 'http://app.example/x',
    'https://example.test:444/x', 'https://a@b.example/x', 'https://example.test/x#fragment']) {
    assert.equal(metadataId(id, issuer), false);
  }
  const client = { clientId: 'https://new.example/client.json', tokenEndpointAuthMethod: 'none',
    redirectUris: ['https://new.example/callback'] };
  assert.ok(acceptsClient(client));
  assert.ok(!acceptsClient({ ...client, redirectUris: ['https://other.example/callback'] }));

  const resource = issuer + '/mcp/connect';
  const info = JSON.parse(metadata.body);
  assert.equal(info.registration_endpoint, issuer + '/oauth/register');
  assert.ok(info.client_id_metadata_document_supported);
  const app = {
    client_name: 'Untrusted test app', redirect_uris: ['http://127.0.0.1:51817/callback'],
    grant_types: ['authorization_code', 'refresh_token'], response_types: ['code'],
    token_endpoint_auth_method: 'none',
  };
  const post = (path, form) => request(new Map(), path, form);
  for (const extra of [
    { redirect_uris: ['http://not-local.example/callback'] },
    { token_endpoint_auth_method: 'client_secret_basic' },
    { jwks_uri: 'https://unknown.example/jwks' },
  ]) {
    const result = await post('/oauth/register', { ...app, ...extra });
    assert.equal(result.status, 400);
  }
  const jar = new Map();
  async function authorize(mode, requested = 'vault:read vault:write', hosted = false) {
    let client_id = client.clientId;
    if (!hosted) {
      const reg = await post('/oauth/register', { ...app, scope: requested });
      assert.equal(reg.status, 201, JSON.parse(reg.body).error);
      const registration = JSON.parse(reg.body);
      assert.ok(!registration.client_secret && !registration.registration_access_token);
      client_id = registration.client_id;
    }
    const redirect_uri = hosted ? client.redirectUris[0] : app.redirect_uris[0];
    const verifier = randomBytes(32).toString('base64url');
    const state = randomBytes(16).toString('hex');
    const params = { client_id, redirect_uri, resource, scope: requested, state,
      response_type: 'code', code_challenge_method: 'S256',
      code_challenge: createHash('sha256').update(verifier).digest('base64url') };
    const start = options => request(jar, '/oauth/authorize?' + new URLSearchParams({ ...params, ...options }));
    const wrong = await start({ resource: issuer + '/mcp/oauth' });
    assert.ok(wrong.status === 400 || new URL(wrong.location, issuer).searchParams.get('error') === 'invalid_target');
    const mismatch = await start({ redirect_uri: 'http://127.0.0.1:51817/wrong' });
    assert.equal(mismatch.status, 400);
    const noPkce = await start({ code_challenge: '', code_challenge_method: '' });
    assert.ok(noPkce.status === 400 || new URL(noPkce.location, issuer).searchParams.has('error'));
    let result = await start({});
    let consent = 0;
    for (let step = 0; step < 12; step++) {
      assert.ok(result.location, 'OAuth transition failed: ' + result.status + ' ' + result.body.slice(0, 130));
      const target = new URL(result.location, issuer);
      if (target.origin !== issuer) {
        assert.equal(target.origin + target.pathname, redirect_uri);
        assert.equal(target.searchParams.get('state'), state);
        if (mode === 'deny') {
          assert.equal(target.searchParams.get('error'), 'access_denied');
          assert.equal(target.searchParams.has('code'), false);
          return;
        }
        const code = target.searchParams.get('code');
        assert.ok(code, target.searchParams.get('error'));
        assert.equal(consent, 1);
        const exchange = await post('/oauth/token', {
          grant_type: 'authorization_code', client_id, redirect_uri, code, code_verifier: verifier, resource,
        });
        const data = JSON.parse(exchange.body);
        assert.equal(exchange.status, 200, data.error);
        assert.ok(data.refresh_token);
        return { ...data, client_id };
      }
      result = await request(jar, target.pathname + target.search);
      if (!target.pathname.startsWith('/oauth/interaction/')) continue;
      assert.equal(result.status, 200);
      assert.ok(result.body.includes(hosted ? 'new.example' : 'Unverified local app'));
      assert.ok(result.body.includes(redirect_uri) && !result.body.includes('Ignore this name'));
      if (result.body.includes('Sign in to Vault Zeta')) {
        result = await request(jar, target.pathname, { password });
      } else {
        assert.ok(result.body.includes('Allow and connect') && result.body.includes(vaultScope));
        assert.ok(!result.body.includes('/dashboard'));
        assert.equal(result.body.includes('value="update"'), requested.includes('vault:write'));
        consent++;
        if (mode === 'invalid') {
          const rejected = await request(jar, target.pathname, { action: 'allow', access: 'create', days: '1' });
          assert.equal(rejected.status, 400);
          return;
        }
        result = await request(jar, target.pathname, {
          action: mode === 'deny' ? 'deny' : 'allow', access: mode, days: '1',
        });
      }
    }
    assert.fail('No callback');
  }

  await authorize('deny');
  await authorize('invalid', 'vault:read');
  const author = await authorize('create', 'vault:read vault:write', true);
  const reader = await authorize('read');
  const editor = await authorize('update');
  const refresh = ({ client_id, refresh_token }, extra = {}) =>
    post('/oauth/token', { grant_type: 'refresh_token', client_id, refresh_token, ...extra });
  const renew = await refresh(reader);
  assert.equal(renew.status, 200, JSON.parse(renew.body).error);
  const renewed = { ...JSON.parse(renew.body), client_id: reader.client_id };
  const decode = result => JSON.parse(Buffer.from(result.access_token.split('.')[1], 'base64url'));
  assert.deepEqual(decode(reader).vz_connect, decode(renewed).vz_connect);
  assert.equal(decode(renewed).vz_grant, decode(reader).vz_grant);
  assert.notEqual(decode(reader).vz_grant, decode(author).vz_grant);
  assert.equal(decode(reader).scope, 'vault:read');
  assert.ok(decode(author).scope.includes('vault:write'));
  assert.equal(decode(reader).vz_connect.project, vaultScope);
  assert.deepEqual(decode(reader).vz_connect.actions, ['memory.read']);
  assert.deepEqual(decode(author).vz_connect.actions, ['memory.read', 'memory.write']);
  assert.deepEqual(decode(editor).vz_connect.actions, ['memory.read', 'memory.write', 'memory.update']);
  const inventory = JSON.parse(await readFile(join(dir, 'oauth', 'connections.json'), 'utf8'));
  assert.equal(inventory.length, 3);
  assert.ok(inventory.every(row => row.scope === vaultScope && row.connect.until === row.expires));
  assert.deepEqual(await readdir(join(dir, 'policies')), []);
  if (process.env.VAULT_ZETA_TEST_DASHBOARD === '1') {
    const run = spawn('python', ['tests/issuer_connect_check.py'], {
      cwd: fileURLToPath(new URL('../', import.meta.url)), env: { ...env, PYTHONPATH: 'src' },
      timeout: 60000,
    });
    const exit = once(run, 'close');
    let stderr = '';
    run.stderr.on('data', part => { stderr += part; });
    run.stdin.end(JSON.stringify({ author: author.access_token, reader: renewed.access_token, editor: editor.access_token,
      publicKey, vaultScope, issuer, resource, password, port }));
    assert.equal((await exit)[0], 0, stderr.split('\n').filter(s => /File ".*\.py", line/.test(s)).slice(-6).join('\n'));
  } else {
    await writeFile(join(dir, 'revoked', decode(reader).vz_grant), '');
  }
  assert.equal(JSON.parse((await refresh(renewed)).body).error, 'invalid_grant');
}
