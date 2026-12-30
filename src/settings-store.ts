import fs from 'node:fs';
import type { DatabaseSync } from 'node:sqlite';
import {
  ConnectorDriver,
  ConnectorMode,
  RoutingProtocol,
  createDefaultRuntimeSettings,
} from '@let-them-talk/proto';
import type { MeshRuntimeSettings } from '@let-them-talk/proto';

export interface StoredSettingsSnapshot {
  revision: number;
  updated_at_ms: number;
  updated_by: string;
  settings: MeshRuntimeSettings;
}

function isPlainObject(v: unknown): v is Record<string, any> {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
}

function deepMerge<T extends Record<string, any>>(base: T, patch: Record<string, any>): T {
  const out: Record<string, any> = Array.isArray(base) ? [...base] : { ...base };
  for (const [key, val] of Object.entries(patch || {})) {
    if (val === undefined) continue;
    if (val === null) {
      delete out[key];
      continue;
    }
    if (isPlainObject(val) && isPlainObject(out[key])) {
      // Replace full maps for slot_aliases, preferred_plugins_by_pillar, plugin_overrides only when nested keys merge cleanly
      out[key] = deepMerge(out[key], val);
    } else {
      out[key] = Array.isArray(val) ? [...val] : val;
    }
  }
  return out as T;
}

export function validateRuntimeSettings(settings: MeshRuntimeSettings): MeshRuntimeSettings {
  const validProtocols = Object.values(RoutingProtocol) as string[];
  if (!validProtocols.includes(settings.routing.protocol)) {
    throw new Error(
      `Invalid routing.protocol '${settings.routing.protocol}'. Expected one of: ${validProtocols.join(', ')}`,
    );
  }
  if (settings.routing.forgetting_gamma <= 0 || settings.routing.forgetting_gamma > 1) {
    throw new Error('routing.forgetting_gamma must be in (0, 1]');
  }
  if (settings.routing.circuit_breaker_failure_threshold < 1) {
    throw new Error('routing.circuit_breaker_failure_threshold must be >= 1');
  }
  if (settings.dag.max_dag_nodes < 1 || settings.dag.max_dag_nodes > 64) {
    throw new Error('dag.max_dag_nodes must be between 1 and 64');
  }
  if (settings.memory.simhash_hamming_threshold < 0 || settings.memory.simhash_hamming_threshold > 64) {
    throw new Error('memory.simhash_hamming_threshold must be between 0 and 64');
  }
  if (settings.transport.heartbeat_interval_sec < 5) {
    throw new Error('transport.heartbeat_interval_sec must be >= 5');
  }
  if (!settings.branding || !String(settings.branding.app_name || '').trim()) {
    throw new Error('branding.app_name must be a non-empty string');
  }
  if (!/^[a-z0-9][a-z0-9-]{1,48}$/.test(String(settings.branding.app_slug || ''))) {
    throw new Error('branding.app_slug must match /^[a-z0-9][a-z0-9-]{1,48}$/');
  }
  if (!/^[a-z0-9][a-z0-9-]{0,16}$/.test(String(settings.branding.cli_name || ''))) {
    throw new Error('branding.cli_name must match /^[a-z0-9][a-z0-9-]{0,16}$/');
  }
  if (!/^[a-z0-9]{2,12}$/.test(String(settings.branding.token_prefix || ''))) {
    throw new Error('branding.token_prefix must match /^[a-z0-9]{2,12}$/');
  }
  const validDrivers = Object.values(ConnectorDriver) as string[];
  const validModes = Object.values(ConnectorMode) as string[];
  if (settings.connectors && typeof settings.connectors === 'object') {
    for (const [cid, conn] of Object.entries(settings.connectors)) {
      if (!conn || typeof conn !== 'object') continue;
      if (!/^[a-z0-9][a-z0-9_-]{0,47}$/.test(cid)) {
        throw new Error(`Invalid connector_id '${cid}'. Must match /^[a-z0-9][a-z0-9_-]{0,47}$/`);
      }
      if (!validDrivers.includes(String(conn.driver || ''))) {
        throw new Error(
          `Invalid connector driver '${conn.driver}' on '${cid}'. Expected one of: ${validDrivers.join(', ')}`,
        );
      }
      if (!validModes.includes(String(conn.mode || ''))) {
        throw new Error(
          `Invalid connector mode '${conn.mode}' on '${cid}'. Expected one of: ${validModes.join(', ')}`,
        );
      }
      if (!Array.isArray(conn.assigned_agents)) {
        throw new Error(`connectors.${cid}.assigned_agents must be an array of plugin IDs`);
      }
      if (conn.secrets && typeof conn.secrets === 'object') {
        for (const [sKey, sRef] of Object.entries(conn.secrets)) {
          const v = String(sRef || '').trim();
          if (v && !v.startsWith('secret:') && !v.startsWith('env:')) {
            throw new Error(
              `connectors.${cid}.secrets.${sKey} must use a 'secret:<KEY>' or 'env:<KEY>' reference, never inline plaintext`,
            );
          }
        }
      }
    }
  }
  return settings;
}

export class RuntimeSettingsStore {
  db: DatabaseSync;
  seedFilePath?: string;
  snapshot: StoredSettingsSnapshot;
  listeners: Set<(snap: StoredSettingsSnapshot) => void>;

  constructor(db: DatabaseSync, seedFilePath?: string) {
    this.db = db;
    this.seedFilePath = seedFilePath || process.env.PAM_SETTINGS_FILE || undefined;
    this.listeners = new Set();
    this.initSchema();
    this.snapshot = this.loadOrSeed();
  }

  private initSchema(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS mesh_settings (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        revision INTEGER NOT NULL,
        updated_at_ms INTEGER NOT NULL,
        updated_by TEXT NOT NULL,
        settings_json TEXT NOT NULL
      );
    `);
  }

  private buildInitialDefaults(): MeshRuntimeSettings {
    let base = createDefaultRuntimeSettings(process.env);
    if (this.seedFilePath && fs.existsSync(this.seedFilePath)) {
      try {
        const raw = JSON.parse(fs.readFileSync(this.seedFilePath, 'utf8'));
        if (isPlainObject(raw)) {
          base = deepMerge(base, raw);
        }
      } catch {
        // Ignore unreadable seed file; defaults remain valid
      }
    }
    return validateRuntimeSettings(base);
  }

  private loadOrSeed(): StoredSettingsSnapshot {
    const row = this.db
      .prepare('SELECT revision, updated_at_ms, updated_by, settings_json FROM mesh_settings WHERE id = 1')
      .get() as { revision: number; updated_at_ms: number; updated_by: string; settings_json: string } | undefined;

    if (row) {
      const defaults = this.buildInitialDefaults();
      try {
        const parsed = JSON.parse(row.settings_json);
        return {
          revision: Number(row.revision),
          updated_at_ms: Number(row.updated_at_ms),
          updated_by: row.updated_by,
          settings: validateRuntimeSettings(deepMerge(defaults, parsed)),
        };
      } catch {
        // Fall through to re-seed cleanly
      }
    }

    const initial = this.buildInitialDefaults();
    const now = Date.now();
    this.db
      .prepare(
        `INSERT OR REPLACE INTO mesh_settings(id, revision, updated_at_ms, updated_by, settings_json)
         VALUES(1, 1, ?, 'system-init', ?)`,
      )
      .run(now, JSON.stringify(initial));

    return {
      revision: 1,
      updated_at_ms: now,
      updated_by: 'system-init',
      settings: initial,
    };
  }

  get(): MeshRuntimeSettings {
    return this.snapshot.settings;
  }

  getSnapshot(): StoredSettingsSnapshot {
    return this.snapshot;
  }

  onChange(listener: (snap: StoredSettingsSnapshot) => void): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  update(patch: Record<string, any>, actor = 'admin', merge = true): StoredSettingsSnapshot {
    const base = merge ? this.snapshot.settings : this.buildInitialDefaults();
    const nextSettings = validateRuntimeSettings(deepMerge(base, patch));
    const nextRev = this.snapshot.revision + 1;
    const now = Date.now();

    this.db
      .prepare(
        `INSERT OR REPLACE INTO mesh_settings(id, revision, updated_at_ms, updated_by, settings_json)
         VALUES(1, ?, ?, ?, ?)`,
      )
      .run(nextRev, now, actor || 'admin', JSON.stringify(nextSettings));

    this.snapshot = {
      revision: nextRev,
      updated_at_ms: now,
      updated_by: actor || 'admin',
      settings: nextSettings,
    };

    for (const fn of this.listeners) {
      try {
        fn(this.snapshot);
      } catch {
        // isolate subscriber errors
      }
    }
    return this.snapshot;
  }

  reset(actor = 'admin'): StoredSettingsSnapshot {
    const fresh = this.buildInitialDefaults();
    const nextRev = this.snapshot.revision + 1;
    const now = Date.now();
    this.db
      .prepare(
        `INSERT OR REPLACE INTO mesh_settings(id, revision, updated_at_ms, updated_by, settings_json)
         VALUES(1, ?, ?, ?, ?)`,
      )
      .run(nextRev, now, actor || 'admin', JSON.stringify(fresh));

    this.snapshot = {
      revision: nextRev,
      updated_at_ms: now,
      updated_by: actor || 'admin',
      settings: fresh,
    };

    for (const fn of this.listeners) {
      try {
        fn(this.snapshot);
      } catch {
        // ignore
      }
    }
    return this.snapshot;
  }
}
