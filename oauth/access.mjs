// Only the issuer can read OAuth artifacts. Export the minimum display metadata.
import { createHash, randomUUID } from 'node:crypto';
import { chmodSync, lstatSync, renameSync, statSync, writeFileSync } from 'node:fs';
import { isAbsolute, join } from 'node:path';

function key(id) {
  if (typeof id !== 'string' || !id) throw new Error('Missing grant reference');
  return 'oauth-' + createHash('sha256').update('vault-zeta:grant:' + id).digest('hex');
}

export function accessDirectory(root, db, reader, writer, memoryScope, connect) {
  if (root === undefined) return null;
  const denied = join(root, 'revoked');
  if (!isAbsolute(root) || !statSync(denied).isDirectory()) throw new Error('Invalid access directory');

  function revoked(id) {
    try {
      lstatSync(join(denied, key(id)));
      return true;
    } catch (error) {
      if (error.code !== 'ENOENT' || !statSync(denied).isDirectory()) throw error;
      return false;
    }
  }

  // Aggregate rotations without exporting token IDs, client assertions or grant IDs.
  const inventory = db.prepare(`
    SELECT g.id, g.expires_at, json_extract(g.payload, '$.clientId') AS client,
      json_extract(g.payload, '$.resources') AS resources, json_extract(g.payload, '$.iat') AS issued,
      max(CASE WHEN json_extract(r.payload, '$.consumed') IS NULL THEN r.expires_at END) AS renew,
      max(CASE WHEN json_extract(r.payload, '$.rotations') > 0 THEN json_extract(r.payload, '$.iat') END) AS renewed
    FROM artifacts g LEFT JOIN artifacts r
      ON r.model = 'RefreshToken' AND json_extract(r.payload, '$.grantId') = g.id
    WHERE g.model = 'Grant' AND g.expires_at > unixepoch()
    GROUP BY g.id`);

  function publish() {
    const rows = [];
    for (const grant of inventory.all()) {
      const scopes = JSON.parse(grant.resources || '{}');
      const read = scopes[reader]?.split(' ').includes('vault:read');
      const write = writer && scopes[writer]?.split(' ').includes('vault:write');
      let decision;
      if (connect && scopes[connect]?.split(' ').includes('vault:read')) {
        const saved = db.prepare(
          "SELECT payload FROM artifacts WHERE model='ConnectConsent' AND id=?",
        ).get(grant.id);
        if (!saved || read || write) continue;
        decision = JSON.parse(saved.payload);
      } else if (!read && !write) continue;
      const name = decision?.name || ({ 'chatgpt.com': 'ChatGPT', 'claude.ai': 'Claude' })[new URL(grant.client).hostname];
      if (!name) continue;
      rows.push({
        key: key(grant.id), name, method: 'OAuth', issued: grant.issued,
        read_vault: Boolean(read), write_scope: write ? memoryScope : null,
        permissions: decision?.actions.join(', ') ??
          [read && 'Read memories and missions', write && 'Read, create, update'].filter(Boolean).join(' + '),
        scope: decision?.project ?? [read && 'Entire vault', write && memoryScope].filter(Boolean).join(' + '),
        ...(decision && { connect: decision }),
        expires: decision?.until ?? grant.expires_at, renewed: grant.renewed,
        renew: grant.renew ? Math.min(grant.renew, decision?.until ?? grant.expires_at) : null,
      });
    }
    const target = join(root, 'oauth', 'connections.json');
    const temp = target + '.' + randomUUID();
    writeFileSync(temp, JSON.stringify(rows), { mode: 0o600, flag: 'wx' });
    chmodSync(temp, 0o640);
    renameSync(temp, target);
  }
  publish();
  return { revoked, publish, key };
}
