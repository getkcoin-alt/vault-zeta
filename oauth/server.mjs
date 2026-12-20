import { accessDirectory } from './access.mjs';
import { createHash, timingSafeEqual } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { Provider, errors } from 'oidc-provider';

const issuer = process.env.VAULT_ZETA_OAUTH_ISSUER;
if (!issuer || new URL(issuer).origin !== issuer || !issuer.startsWith('https://')) {
  throw new Error('VAULT_ZETA_OAUTH_ISSUER must be an HTTPS origin');
}
const resource = issuer + '/mcp/oauth';
const readScope = 'vault:read';
const writeScope = 'vault:write';
const writeMemoryScope = process.env.VAULT_ZETA_OAUTH_WRITE_MEMORY_SCOPE;
if (writeMemoryScope !== undefined && (
  writeMemoryScope !== writeMemoryScope.trim() || !/^[A-Za-z0-9][A-Za-z0-9._:/-]{0,199}$/.test(writeMemoryScope)
)) {
  throw new Error('Invalid OAuth write memory scope');
}
const writeResource = writeMemoryScope
  ? issuer + '/mcp/oauth-write/' + createHash('sha256').update(writeMemoryScope).digest('hex')
  : null;
const resources = new Map([[resource, [readScope]]]);
if (writeResource) resources.set(writeResource, [readScope, writeScope]);
const account = 'vault-owner';
const credential = (name) => readFileSync(join(process.env.CREDENTIALS_DIRECTORY, name), 'utf8').trim();
const digest = (value) => createHash('sha256').update(value).digest();
const password = credential('owner-password');
const cookieKey = credential('cookie-key');
if (password.length < 24 || cookieKey.length < 48) throw new Error('Invalid OAuth credentials');
const passwordHash = digest(password);
const clientRedirects = new Map([
  ['https://claude.ai/oauth/mcp-oauth-client-metadata', 'https://claude.ai/api/mcp/auth_callback'],
  ['https://chatgpt.com/oauth/client.json', 'https://chatgpt.com/connector_platform_oauth_redirect'],
]);
const fetchUrls = new Set([...clientRedirects.keys(), 'https://chatgpt.com/oauth/jwks.json']);
const jwk = JSON.parse(credential('signing-key'));

const db = new DatabaseSync(join(process.env.STATE_DIRECTORY, 'oauth.db'));
db.exec(`
  PRAGMA journal_mode = WAL;
  CREATE TABLE IF NOT EXISTS artifacts (
    model TEXT NOT NULL, id TEXT NOT NULL, payload TEXT NOT NULL, expires_at INTEGER NOT NULL,
    PRIMARY KEY (model, id)
  );
  CREATE INDEX IF NOT EXISTS oauth_expiry ON artifacts(expires_at);
  CREATE INDEX IF NOT EXISTS oauth_grant ON artifacts(model, json_extract(payload, '$.grantId'));
`);
const now = () => Math.floor(Date.now() / 1000);
const get = (row) => row && JSON.parse(row.payload);

const access = accessDirectory(process.env.VAULT_ZETA_ACCESS_DIR, db, resource, writeResource, writeMemoryScope);

class SqliteAdapter {
  constructor(model) {
    this.model = model;
  }

  async upsert(id, payload, expiresIn) {
    db.prepare('DELETE FROM artifacts WHERE expires_at <= ?').run(now());
    db.prepare(`
      INSERT INTO artifacts (model, id, payload, expires_at) VALUES (?, ?, ?, ?)
      ON CONFLICT (model, id) DO UPDATE SET payload = excluded.payload, expires_at = excluded.expires_at
    `).run(this.model, id, JSON.stringify(payload), now() + expiresIn);
  }

  async find(id) {
    if (this.model === 'Grant' && access?.revoked(id)) return undefined;
    return get(db.prepare(
      'SELECT payload FROM artifacts WHERE model = ? AND id = ? AND expires_at > ?',
    ).get(this.model, id, now()));
  }

  async findByUid(uid) {
    return get(db.prepare(
      "SELECT payload FROM artifacts WHERE model = ? AND json_extract(payload, '$.uid') = ? AND expires_at > ?",
    ).get(this.model, uid, now()));
  }

  async findByUserCode(userCode) {
    return get(db.prepare(
      "SELECT payload FROM artifacts WHERE model = ? AND json_extract(payload, '$.userCode') = ? AND expires_at > ?",
    ).get(this.model, userCode, now()));
  }

  async consume(id) {
    const result = db.prepare(`
      UPDATE artifacts SET payload = json_set(payload, '$.consumed', ?)
      WHERE model = ? AND id = ? AND json_type(payload, '$.consumed') IS NULL AND expires_at > ?
    `).run(now(), this.model, id, now());
    if (result.changes !== 1) throw new errors.InvalidGrant('Credential already used or expired');
  }

  async destroy(id) {
    db.prepare('DELETE FROM artifacts WHERE model = ? AND id = ?').run(this.model, id);
    if (this.model === 'Grant' || this.model === 'RefreshToken') access?.publish();
  }

  async revokeByGrantId(grantId) {
    db.prepare("DELETE FROM artifacts WHERE model = ? AND json_extract(payload, '$.grantId') = ?")
      .run(this.model, grantId);
    access?.publish();
  }
}

const provider = new Provider(issuer, {
  adapter: SqliteAdapter,
  extraTokenClaims(_ctx, token) {
    if (!access) return {};
    if (access.revoked(token.grantId)) throw new errors.InvalidGrant('Access revoked');
    return { vz_grant: access.key(token.grantId) };
  },
  jwks: { keys: [jwk] },
  clients: [],
  cookies: {
    keys: [cookieKey],
    short: { httpOnly: true, sameSite: 'lax', secure: true },
    long: { httpOnly: true, sameSite: 'lax', secure: true },
  },
  pkce: { required: () => true },
  rotateRefreshToken: true,
  ttl: { AccessToken: 600, AuthorizationCode: 120, Interaction: 300, Session: 1800,
    Grant: 30 * 86400, RefreshToken: 30 * 86400 },
  clientAuthMethods: ['none', 'private_key_jwt'],
  clientBasedCORS: () => false,
  allowOmittingSingleRegisteredRedirectUri: false,
  features: {
    devInteractions: { enabled: false },
    clientIdMetadataDocument: {
      enabled: true, ack: 'draft-03',
      allowFetch: (_ctx, id) => clientRedirects.has(id),
      allowClient: (_ctx, client) => client.redirectUris.length === 1
        && client.redirectUris[0] === clientRedirects.get(client.clientId),
    },
    resourceIndicators: {
      defaultResource: () => resource,
      useGrantedResource: () => true,
      getResourceServerInfo(_ctx, requestedResource) {
        const scopes = resources.get(requestedResource);
        if (!scopes) throw new errors.InvalidTarget('Unknown resource');
        return { scope: scopes.join(' '), audience: requestedResource, accessTokenTTL: 600, accessTokenFormat: 'jwt',
          jwt: { sign: { alg: 'RS256' } } };
      },
    },
    registration: { enabled: false },
    revocation: { enabled: true },
    userinfo: { enabled: false },
  },
  routes: {
    authorization: '/oauth/authorize', token: '/oauth/token', jwks: '/oauth/jwks',
    revocation: '/oauth/revoke', end_session: '/oauth/logout',
  },
  interactions: { url: (_ctx, interaction) => '/oauth/interaction/' + interaction.uid },
  async findAccount(_ctx, id) {
    if (id === account) return { accountId: id, claims: async () => ({ sub: id }) };
  },
  async fetch(input, init) {
    const url = typeof input === 'string' || input instanceof URL ? String(input) : input.url;
    if (!fetchUrls.has(url)) throw new Error('Unapproved OAuth metadata URL');
    return fetch(input, { ...init, redirect: 'error' });
  },
  renderError(ctx, out) {
    ctx.type = 'text/plain';
    ctx.set('Cache-Control', 'no-store');
    ctx.body = 'Vault Zeta could not authorize this connection (' + out.error + ').';
  },
});
provider.proxy = true;

// Record successful exchanges without logging tokens, assertions or request URLs.
provider.on('grant.success', ctx => {
  const id = ctx.oidc.client.clientId;
  if (!clientRedirects.has(id)) return;
  access?.publish();
  console.info(JSON.stringify({
    event: 'oauth_exchange',
    client: new URL(id).hostname,
    flow: ctx.oidc.params.grant_type === 'refresh_token' ? 'refresh' : 'code',
    renewable: Boolean(ctx.body?.refresh_token),
    access_seconds: ctx.body?.expires_in,
    access: ctx.body?.scope?.split(' ').includes(writeScope) ? 'scoped_writer' : 'reader',
  }));
});

// Use the dedicated resource to determine the maximum scope. A read request cannot
// request or receive the writer's scope. A writer request gets its own consent.
provider.use(async (ctx, next) => {
  if (ctx.path === '/oauth/authorize' && ctx.method === 'GET') {
    const target = ctx.query.resource || resource;
    const requested = ctx.query.scope;
    if (typeof target === 'string' && resources.has(target)
        && (requested === undefined || typeof requested === 'string')) {
      const requestedScopes = (requested || '').split(' ').filter(value => value && value !== writeScope);
      const scopes = new Set([...requestedScopes, ...resources.get(target)]);
      const query = { ...ctx.query };
      // Some MCP clients omit offline_access. Obtain explicit owner consent
      // for a renewable connection, preserving silent requests and other prompts.
      if (clientRedirects.has(query.client_id) && query.response_type === 'code'
          && (query.prompt === undefined || typeof query.prompt === 'string')) {
        const prompts = new Set((query.prompt || '').split(' ').filter(Boolean));
        if (!prompts.has('none')) {
          prompts.add('consent');
          scopes.add('offline_access');
          query.prompt = [...prompts].join(' ');
        }
      }
      ctx.query = { ...query, scope: [...scopes].join(' ') };
    }
  }
  await next();
});

function page(res, title, content, status = 200, callback) {
  const formAction = callback ? "'self' " + callback : "'self'";
  res.writeHead(status, {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store',
    'Content-Security-Policy': `default-src 'none'; form-action ${formAction}; frame-ancestors 'none'; base-uri 'none'`,
    // A same-origin form POST needs its Origin header for the CSRF check.
    'Referrer-Policy': 'same-origin',
    'X-Content-Type-Options': 'nosniff',
  });
  res.end(`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>${title} · Vault Zeta</title><main><h1>${title}</h1>${content}</main></html>`);
}

async function form(req) {
  if (req.headers.origin !== issuer || req.headers['content-type']?.split(';')[0]
      !== 'application/x-www-form-urlencoded' || Number(req.headers['content-length']) > 4096) {
    return null;
  }
  let body = '';
  for await (const chunk of req) {
    body += chunk;
    if (Buffer.byteLength(body) > 4096) return null;
  }
  return new URLSearchParams(body);
}

async function ownerInteraction(req, res) {
  const interaction = await provider.interactionDetails(req, res);
  if (req.url !== '/oauth/interaction/' + interaction.uid) {
    return page(res, 'Sign-in expired', 'Return to your AI app and start again.', 400);
  }
  const { prompt, params, session, grantId } = interaction;
  const selected = params.resource ?? resource;
  const selectedResource = Array.isArray(selected) && selected.length === 1 ? selected[0] : selected;
  if (!resources.has(selectedResource)) {
    return page(res, 'Invalid resource', 'Connect to exactly one Vault Zeta endpoint.', 400);
  }
  const writer = selectedResource === writeResource;
  const callback = clientRedirects.get(params.client_id);
  const clientName = params.client_id.startsWith('https://claude.ai/') ? 'Claude' : 'ChatGPT';
  if (req.method === 'GET') {
    if (prompt.name === 'login') {
      return page(res, 'Sign in to Vault Zeta', `<p>Continue to connect ${clientName}.</p><form method="post">
<label>Vault Zeta owner password <input name="password" type="password" autocomplete="current-password"
required autofocus></label> <button>Sign in</button></form>`, 200, callback);
    }
    if (prompt.name === 'consent' && session?.accountId === account) {
      const description = writer
        ? `Allow this app to read, create, and version live memories in the ${writeMemoryScope} scope.`
        : 'Allow this app to read memories and mission context from this Vault Zeta server.';
      const actionLabel = writer ? 'Allow scoped read and write access' : 'Allow read access';
      const renewal = params.scope?.split(' ').includes('offline_access')
        ? '<p>This app can automatically renew the same access for up to 30 days, even when you are signed out. You can disconnect it in the app.</p>'
        : '';
      return page(res, `Connect ${clientName}`, `<p>${description}</p>${renewal}
        <form method="post"><button name="action" value="allow">${actionLabel}</button>
        <button name="action" value="deny">Cancel</button></form>`, 200, callback);
    }
  }
  if (req.method === 'POST') {
    const fields = await form(req);
    if (!fields) return page(res, 'Invalid request', 'Restart the connection from your AI app.', 403);
    if (prompt.name === 'login') {
      if (!timingSafeEqual(digest(fields.get('password') || ''), passwordHash)) {
        return page(res, 'Sign-in failed', 'Use your Vault Zeta owner password and try again.', 401);
      }
      return provider.interactionFinished(req, res, { login: { accountId: account } }, { mergeWithLastSubmission: false });
    }
    if (prompt.name === 'consent' && session?.accountId === account) {
      if (fields.get('action') === 'deny') {
        return provider.interactionFinished(req, res, { error: 'access_denied' }, { mergeWithLastSubmission: false });
      }
      if (fields.get('action') === 'allow') {
        const grant = grantId ? await provider.Grant.find(grantId)
          : new provider.Grant({ accountId: account, clientId: params.client_id });
        if (prompt.details.missingOIDCScope) grant.addOIDCScope(prompt.details.missingOIDCScope.join(' '));
        const missing = prompt.details.missingResourceScopes?.[selectedResource] || [];
        const approved = resources.get(selectedResource).filter(scope => missing.includes(scope));
        if (approved.length) grant.addResourceScope(selectedResource, approved.join(' '));
        return provider.interactionFinished(req, res, { consent: { grantId: await grant.save() } },
          { mergeWithLastSubmission: true });
      }
    }
  }
  return page(res, 'Invalid request', 'Restart the connection from your AI app.', 400);
}

const oauth = provider.callback();
createServer((req, res) => {
  if (req.url?.startsWith('/oauth/interaction/')) {
    ownerInteraction(req, res).catch(() => {
      if (!res.headersSent) page(res, 'Connection expired', 'Return to your AI app and start again.', 400);
      else res.end();
    });
  } else {
    oauth(req, res);
  }
}).listen(Number(process.env.PORT || 14874), '127.0.0.1');
