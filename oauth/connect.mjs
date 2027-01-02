// A new client is never an identity or a permission. Show the actual destination
// to the owner, then bind a fresh grant to that decision and one project.
import { randomUUID } from 'node:crypto';
import { lookup } from 'node:dns';
import { request } from 'node:https';
import { BlockList, isIP } from 'node:net';
import { errors } from 'oidc-provider';

const blocked = new BlockList();
for (const [base, bits] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8],
  ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24],
  ['192.31.196.0', 24], ['192.52.193.0', 24], ['192.88.99.0', 24],
  ['192.168.0.0', 16], ['192.175.48.0', 24], ['198.18.0.0', 15], ['198.51.100.0', 24],
  ['203.0.113.0', 24], ['224.0.0.0', 3],
]) blocked.addSubnet(base, bits);

export function publicAddress(address) {
  return isIP(address) === 4 && !blocked.check(address);
}

function plainUrl(value) {
  if (typeof value !== 'string' || value.length > 512 || !/^[a-zA-Z0-9.:/_~[\]-]+$/.test(value)) return null;
  const url = URL.parse(value);
  return url?.href === value ? url : null;
}

function web(url) {
  return url?.protocol === 'https:' && !url.port && !isIP(url.hostname)
    && /^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/.test(url.hostname);
}

export function metadataId(id, issuer) {
  const url = plainUrl(id);
  return web(url) && url.origin !== issuer && url.pathname !== '/';
}

function loopback(url) {
  return url?.protocol === 'http:' && Boolean(url.port)
    && ['127.0.0.1', '[::1]', 'localhost'].includes(url.hostname);
}

export function acceptsClient(client) {
  const id = new URL(client.clientId);
  return client.tokenEndpointAuthMethod === 'none'
    && client.redirectUris.length > 0 && client.redirectUris.length <= 8
    && client.redirectUris.every(value => {
      const url = plainUrl(value);
      return loopback(url) || (web(url) && url.origin === id.origin);
    });
}

// RFC 7591 fallback for public clients without a hosted metadata document.
// Only accept public authorization-code clients. Do not store arbitrary URLs,
// keys, branding, software assertions or registration management credentials.
export function registrationId(ctx) {
  const body = ctx.oidc.body;
  const callbacks = body.redirect_uris;
  const grants = body.grant_types ?? ['authorization_code'];
  const responses = body.response_types ?? ['code'];
  if (body.token_endpoint_auth_method !== 'none'
      || !Array.isArray(callbacks) || !callbacks.length || callbacks.length > 8
      || !callbacks.every(value => loopback(plainUrl(value)))
      || !Array.isArray(grants) || !grants.includes('authorization_code')
      || !grants.every(g => ['authorization_code', 'refresh_token'].includes(g))
      || !Array.isArray(responses) || responses.length !== 1 || responses[0] !== 'code'
      || Object.keys(body).some(k => !['client_name', 'redirect_uris', 'application_type',
        'token_endpoint_auth_method', 'response_types', 'grant_types', 'scope'].includes(k))) {
    throw new errors.InvalidClientMetadata('Register a public loopback client with PKCE');
  }
  // MCP SDKs include resource scopes during registration. They are not OIDC
  // client defaults or consent. The actual request is checked at authorization.
  delete body.scope;
  return 'vz-' + randomUUID();
}

// Resolve inside the actual TLS connection. Never follow redirects or hand a
// pre-checked hostname to a second resolver. No cookies, proxies or client headers.
export async function fetchDocument(id, signal) {
  return new Promise((resolve, reject) => {
    const req = request(id, {
      signal, agent: false, family: 4, autoSelectFamily: false,
      headers: { accept: 'application/json' },
      lookup(host, _, done) {
        lookup(host, { family: 4 }, (err, address) => {
          if (err || !publicAddress(address)) return done(new Error('Metadata address denied'));
          done(null, address, 4);
        });
      },
    }, async response => {
      try {
        if (response.statusCode !== 200 || !/^application\/json(?:;|$)/i.test(response.headers['content-type'] || '')) {
          throw new Error('Expected client JSON');
        }
        let size = 0;
        const chunks = [];
        for await (const chunk of response) {
          size += chunk.length;
          if (size > 5120) throw new Error('Client metadata too large');
          chunks.push(chunk);
        }
        const data = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        if (data?.client_id !== id || data.token_endpoint_auth_method !== 'none'
            || ['client_secret', 'client_secret_expires_at', 'jwks', 'jwks_uri', 'sector_identifier_uri']
              .some(key => key in data)) throw new Error('Unsupported public client');
        // Only pass authorization metadata to the provider. No secondary fetches.
        const fields = ['client_id', 'client_name', 'application_type', 'redirect_uris',
          'response_types', 'grant_types', 'token_endpoint_auth_method'];
        resolve(Response.json(Object.fromEntries(fields.filter(k => k in data).map(k => [k, data[k]]))));
      } catch (error) {
        response.destroy();
        reject(error);
      }
    });
    req.on('error', reject);
    req.end();
  });
}

export function displayClient(id, callback) {
  const url = plainUrl(callback);
  if (!web(url) && !loopback(url)) throw new Error('Invalid destination');
  const source = id.startsWith('vz-') ? 'Unverified local app · ' + url.host : new URL(id).hostname;
  return { name: source, destination: url.href, origin: url.origin };
}

const modes = {
  read: ['memory.read'],
  create: ['memory.read', 'memory.write'],
  update: ['memory.read', 'memory.write', 'memory.update'],
};

export function ownerDecision(fields, project, writable, now) {
  const mode = fields.get('access');
  const days = fields.get('days');
  if (fields.size !== 3 || !Object.hasOwn(modes, mode) || (!writable && mode !== 'read')
      || !['1', '7', '30'].includes(days)) return null;
  return {
    project, actions: modes[mode], until: now + Number(days) * 86400,
    revision: randomUUID().replaceAll('-', ''),
  };
}

export function choices(project, writable) {
  return `<p>Project <strong>${project}</strong>. Access stays within this project.</p>
<fieldset><legend>What can this app do?</legend>
<label><input type="radio" name="access" value="read" checked> Read memories</label>
${writable ? `<label><input type="radio" name="access" value="create"> Read and create memories</label>
<label><input type="radio" name="access" value="update"> Read, create and update memories</label>` : ''}
</fieldset>
<label>Access expires after <select name="days">
<option value="1">1 day</option><option value="7">7 days</option><option value="30">30 days</option>
</select></label>
<p>The app may renew access automatically until this deadline. Revoke it at any time in Agents.</p>`;
}
