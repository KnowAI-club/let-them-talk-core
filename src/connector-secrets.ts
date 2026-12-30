import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';

export interface ConnectorSecretMeta {
  secret_key: string;
  configured: true;
  updated_at_ms: number;
  updated_by: string;
}

const SECRET_KEY_RE = /^[A-Z0-9_]{2,64}$/i;

/**
 * Write-only AES-256-GCM SQLite secret vault for Platform Connectors.
 * Raw secret values are never returned by settings endpoints or listSecrets();
 * they are decrypted only on demand when resolving a `secret:<KEY>` ref for
 * an explicitly assigned agent connector or DLP scrubber.
 */
export class ConnectorSecretVault {
  db: DatabaseSync;
  key: Buffer;

  constructor(db: DatabaseSync, sharedSecret: string) {
    this.db = db;
    this.key = crypto
      .createHash('sha256')
      .update(`ltt:connector-vault:${sharedSecret || 'ltt-dev-secret'}`)
      .digest();
    this.initSchema();
  }

  private initSchema(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS connector_secrets (
        secret_key TEXT PRIMARY KEY,
        cipher_b64 TEXT NOT NULL,
        iv_b64 TEXT NOT NULL,
        tag_b64 TEXT NOT NULL,
        updated_at_ms INTEGER NOT NULL,
        updated_by TEXT NOT NULL
      );
    `);
  }

  setSecret(secretKey: string, plaintext: string, actor = 'admin'): ConnectorSecretMeta {
    const cleanKey = String(secretKey || '').trim();
    if (!SECRET_KEY_RE.test(cleanKey)) {
      throw new Error(`Invalid secret key '${cleanKey}'. Must match /^[A-Z0-9_]{2,64}$/i`);
    }
    const cleanVal = String(plaintext ?? '');
    if (!cleanVal) {
      throw new Error(`Secret value for '${cleanKey}' must be non-empty`);
    }
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', this.key, iv);
    const encrypted = Buffer.concat([cipher.update(cleanVal, 'utf8'), cipher.final()]);
    const tag = cipher.getAuthTag();
    const now = Date.now();
    const updatedBy = actor || 'admin';

    this.db
      .prepare(
        `INSERT OR REPLACE INTO connector_secrets(secret_key, cipher_b64, iv_b64, tag_b64, updated_at_ms, updated_by)
         VALUES(?, ?, ?, ?, ?, ?)`,
      )
      .run(
        cleanKey,
        encrypted.toString('base64'),
        iv.toString('base64'),
        tag.toString('base64'),
        now,
        updatedBy,
      );

    return {
      secret_key: cleanKey,
      configured: true,
      updated_at_ms: now,
      updated_by: updatedBy,
    };
  }

  getSecretMeta(secretKey: string): ConnectorSecretMeta | undefined {
    const cleanKey = String(secretKey || '').trim();
    if (!cleanKey) return undefined;
    const row = this.db
      .prepare('SELECT secret_key, updated_at_ms, updated_by FROM connector_secrets WHERE secret_key = ?')
      .get(cleanKey) as { secret_key: string; updated_at_ms: number; updated_by: string } | undefined;
    if (!row) return undefined;
    return {
      secret_key: row.secret_key,
      configured: true,
      updated_at_ms: Number(row.updated_at_ms),
      updated_by: row.updated_by,
    };
  }

  getSecret(secretKey: string): string | undefined {
    const cleanKey = String(secretKey || '').trim();
    if (!cleanKey) return undefined;
    const row = this.db
      .prepare('SELECT cipher_b64, iv_b64, tag_b64 FROM connector_secrets WHERE secret_key = ?')
      .get(cleanKey) as { cipher_b64: string; iv_b64: string; tag_b64: string } | undefined;
    if (!row) return undefined;
    try {
      const decipher = crypto.createDecipheriv(
        'aes-256-gcm',
        this.key,
        Buffer.from(row.iv_b64, 'base64'),
      );
      decipher.setAuthTag(Buffer.from(row.tag_b64, 'base64'));
      const plain = Buffer.concat([
        decipher.update(Buffer.from(row.cipher_b64, 'base64')),
        decipher.final(),
      ]);
      return plain.toString('utf8');
    } catch {
      return undefined;
    }
  }

  deleteSecret(secretKey: string): boolean {
    const cleanKey = String(secretKey || '').trim();
    if (!cleanKey) return false;
    const res = this.db.prepare('DELETE FROM connector_secrets WHERE secret_key = ?').run(cleanKey);
    return Number(res.changes ?? 0) > 0;
  }

  listSecrets(): ConnectorSecretMeta[] {
    const rows = this.db
      .prepare('SELECT secret_key, updated_at_ms, updated_by FROM connector_secrets ORDER BY secret_key ASC')
      .all() as Array<{ secret_key: string; updated_at_ms: number; updated_by: string }>;
    return rows.map((r) => ({
      secret_key: r.secret_key,
      configured: true,
      updated_at_ms: Number(r.updated_at_ms),
      updated_by: r.updated_by,
    }));
  }

  resolveSecretRef(
    ref: string,
    env: Record<string, string | undefined> = process.env,
  ): string | undefined {
    const clean = String(ref || '').trim();
    if (!clean) return undefined;
    if (clean.startsWith('secret:')) {
      const k = clean.slice('secret:'.length).trim();
      if (!k) return undefined;
      return this.getSecret(k) ?? env[k];
    }
    if (clean.startsWith('env:')) {
      const k = clean.slice('env:'.length).trim();
      if (!k) return undefined;
      return env[k];
    }
    return undefined;
  }

  getAllPlaintextSecretsForDlp(): string[] {
    const metas = this.listSecrets();
    const out: string[] = [];
    for (const m of metas) {
      const val = this.getSecret(m.secret_key);
      if (val && val.length >= 8) out.push(val);
    }
    return out;
  }
}
