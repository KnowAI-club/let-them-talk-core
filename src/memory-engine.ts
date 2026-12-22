import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import {
  IntegrityLevel,
  IntegrityRank,
  MemoryTier,
  RankToIntegrity,
  createDefaultRuntimeSettings,
} from '@let-them-talk/proto';
import type {
  CanonicalKey,
  IntegrityLevelName,
  MemoryEdge,
  MemoryRecord,
  MemoryTierName,
  MeshRuntimeSettings,
} from '@let-them-talk/proto';

const SLOT_ALIASES: Record<string, string> = {
  tz: 'pref.timezone',
  local_tz: 'pref.timezone',
  timezone: 'pref.timezone',
  time_zone: 'pref.timezone',
  deploy_region: 'infra.deploy_region',
  gcp_primary_region: 'infra.deploy_region',
  aws_region: 'infra.deploy_region',
  launch_date: 'project.launch_date',
  release_date: 'project.launch_date',
  video_launch_day: 'project.launch_date',
  brand_tone: 'brand.tone',
  voice_style: 'brand.tone',
};

const SIMHASH_CONFLICT_HAMMING_THRESHOLD = 10;

export function sanitizeFtsQuery(raw: string): string {
  const tokens = (raw || '').match(/[a-zA-Z0-9_]+/g) ?? [];
  if (tokens.length === 0) return '';
  return tokens.map((t) => `"${t.toLowerCase()}"`).join(' OR ');
}

export function normalizeSlot(slot: string, aliases?: Record<string, string>): string {
  const cleaned = (slot || '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '_')
    .replace(/\.+/g, '.');
  const map = aliases ?? SLOT_ALIASES;
  return map[cleaned] ?? cleaned;
}

export function normalizeEntity(entity: string): string {
  return (entity || 'global:self')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9:._-]+/g, '_');
}

/**
 * Computes a deterministic 64-bit SimHash (returned as 16-char lowercase hex)
 * over normalized word tokens + character 3-grams for lightweight semantic sibling conflict checks.
 */
export function computeSimHash64Hex(text: string): string {
  const normalized = (text || '').toLowerCase().replace(/[^a-z0-9\s]/g, ' ').trim();
  const words = normalized.split(/\s+/).filter(Boolean);
  const features: string[] = [];
  for (const w of words) {
    features.push(`w:${w}`);
    if (w.length >= 3) {
      for (let i = 0; i <= w.length - 3; i++) {
        features.push(`g:${w.slice(i, i + 3)}`);
      }
    }
  }
  if (features.length === 0) features.push('empty');

  const bits = new Int32Array(64);
  for (const feat of features) {
    const digest = crypto.createHash('sha256').update(feat).digest();
    const h = digest.readBigUInt64BE(0);
    for (let i = 0; i < 64; i++) {
      if (((h >> BigInt(i)) & 1n) === 1n) {
        bits[i] += 1;
      } else {
        bits[i] -= 1;
      }
    }
  }

  let out = 0n;
  for (let i = 0; i < 64; i++) {
    if (bits[i] >= 0) {
      out |= 1n << BigInt(i);
    }
  }
  return out.toString(16).padStart(16, '0');
}

export function hammingDistance64Hex(hexA: string, hexB: string): number {
  let x = BigInt(`0x${hexA || '0'}`) ^ BigInt(`0x${hexB || '0'}`);
  let dist = 0;
  while (x > 0n) {
    x &= x - 1n;
    dist++;
  }
  return dist;
}

export interface PutMemoryInput {
  pluginId: string;
  turnId: string;
  idempotencyKey?: string;
  tier: MemoryTierName;
  slotId?: string;
  canonical?: CanonicalKey;
  valueText: string;
  expectedSlotRevision?: number;
  effectiveIntegrity: IntegrityLevelName;
  effectiveConfMask: number;
  causalDepth: number;
  isBackgroundTrigger: boolean;
  parentMemoryIds: string[];
  sourceUri?: string;
  ttlSec?: number;
}

export interface PutMemoryOutput {
  record: MemoryRecord;
  deduplicated: boolean;
  conflicts: MemoryRecord[];
}

export interface QueryMemoryInput {
  namespace: string;
  ftsQuery?: string;
  tiers?: MemoryTierName[];
  scratchGraphId?: string;
  minIntegrity?: IntegrityLevelName;
  includeSuperseded?: boolean;
  limit?: number;
}

export class SharedMemoryEngine {
  db: DatabaseSync;
  getSettings: () => MeshRuntimeSettings;

  constructor(db: DatabaseSync, getSettings?: () => MeshRuntimeSettings) {
    this.db = db;
    const fallback = createDefaultRuntimeSettings();
    this.getSettings = getSettings ?? (() => fallback);
    this.initSchema();
  }

  initSchema(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS scratch_memories (
        memory_id TEXT PRIMARY KEY,
        graph_id TEXT NOT NULL,
        slot_id TEXT NOT NULL,
        value_text TEXT NOT NULL,
        author_plugin TEXT NOT NULL,
        turn_id TEXT NOT NULL,
        integrity_rank INTEGER NOT NULL,
        conf_mask INTEGER NOT NULL,
        causal_depth INTEGER NOT NULL DEFAULT 0,
        parent_ids_json TEXT NOT NULL DEFAULT '[]',
        source_uri TEXT NOT NULL DEFAULT '',
        created_at_ms INTEGER NOT NULL,
        expires_at_ms INTEGER NOT NULL,
        UNIQUE(graph_id, slot_id)
      );

      CREATE TABLE IF NOT EXISTS episodic_memories (
        memory_id TEXT PRIMARY KEY,
        namespace TEXT NOT NULL,
        slot_id TEXT NOT NULL,
        value_text TEXT NOT NULL,
        content_hash TEXT NOT NULL,
        simhash64_hex TEXT NOT NULL,
        author_plugin TEXT NOT NULL,
        turn_id TEXT NOT NULL,
        integrity_rank INTEGER NOT NULL,
        conf_mask INTEGER NOT NULL,
        causal_depth INTEGER NOT NULL DEFAULT 0,
        parent_ids_json TEXT NOT NULL DEFAULT '[]',
        source_uri TEXT NOT NULL DEFAULT '',
        created_at_ms INTEGER NOT NULL
      );

      CREATE VIRTUAL TABLE IF NOT EXISTS episodic_fts USING fts5(
        memory_id UNINDEXED,
        namespace UNINDEXED,
        slot_id,
        value_text
      );

      CREATE TABLE IF NOT EXISTS canonical_memories (
        memory_id TEXT PRIMARY KEY,
        namespace TEXT NOT NULL,
        entity_id TEXT NOT NULL,
        attribute_slot TEXT NOT NULL,
        value_text TEXT NOT NULL,
        content_hash TEXT NOT NULL,
        simhash64_hex TEXT NOT NULL,
        slot_revision INTEGER NOT NULL,
        status TEXT NOT NULL,
        superseded_by TEXT NOT NULL DEFAULT '',
        author_plugin TEXT NOT NULL,
        turn_id TEXT NOT NULL,
        integrity_rank INTEGER NOT NULL,
        conf_mask INTEGER NOT NULL,
        causal_depth INTEGER NOT NULL DEFAULT 0,
        parent_ids_json TEXT NOT NULL DEFAULT '[]',
        source_uri TEXT NOT NULL DEFAULT '',
        created_at_ms INTEGER NOT NULL
      );

      CREATE UNIQUE INDEX IF NOT EXISTS idx_canonical_active_slot
        ON canonical_memories(namespace, entity_id, attribute_slot)
        WHERE status = 'ACTIVE';

      CREATE VIRTUAL TABLE IF NOT EXISTS canonical_fts USING fts5(
        memory_id UNINDEXED,
        namespace UNINDEXED,
        entity_id,
        attribute_slot,
        value_text
      );

      CREATE TABLE IF NOT EXISTS memory_links (
        from_memory_id TEXT NOT NULL,
        to_memory_id TEXT NOT NULL,
        relation TEXT NOT NULL,
        created_by TEXT NOT NULL,
        created_at_ms INTEGER NOT NULL,
        PRIMARY KEY (from_memory_id, to_memory_id, relation)
      );
    `);
  }

  purgeExpiredScratch(nowMs = Date.now()): number {
    const res = this.db
      .prepare('DELETE FROM scratch_memories WHERE expires_at_ms <= ?')
      .run(nowMs);
    return Number(res.changes);
  }

  putMemory(input: PutMemoryInput): PutMemoryOutput {
    const now = Date.now();
    this.purgeExpiredScratch(now);

    const cfg = this.getSettings().memory;

    // Rule W1: Reflection-storm breaker
    if (input.isBackgroundTrigger && input.causalDepth > cfg.max_causal_depth) {
      const err = new Error(
        `RESOURCE_EXHAUSTED: background causal_depth ${input.causalDepth} exceeds max ${cfg.max_causal_depth}`,
      );
      (err as any).grpcCode = 8; // RESOURCE_EXHAUSTED
      throw err;
    }

    const integrityRank = IntegrityRank[input.effectiveIntegrity] ?? 0;

    if (input.tier === MemoryTier.SCRATCH) {
      return this.putScratch(input, integrityRank, now);
    }
    if (input.tier === MemoryTier.EPISODIC) {
      return this.putEpisodic(input, integrityRank, now);
    }
    return this.putCanonical(input, integrityRank, now);
  }

  private putScratch(input: PutMemoryInput, integrityRank: number, now: number): PutMemoryOutput {
    const slot = (input.slotId || '').trim();
    const sep = slot.indexOf(':');
    if (sep <= 0) {
      const err = new Error('INVALID_ARGUMENT: TIER_SCRATCH requires slot_id formatted as "<graph_id>:<slot>"');
      (err as any).grpcCode = 3;
      throw err;
    }
    const graphId = slot.slice(0, sep);
    const cfg = this.getSettings().memory;
    const ttlSec =
      input.ttlSec && input.ttlSec > 0
        ? Math.min(input.ttlSec, cfg.max_scratch_ttl_sec)
        : cfg.default_scratch_ttl_sec;
    const expiresAt = now + ttlSec * 1000;
    const memoryId = `mem_scr_${crypto.randomBytes(6).toString('hex')}`;

    this.db.exec('BEGIN IMMEDIATE');
    try {
      this.db
        .prepare(
          `INSERT INTO scratch_memories(
             memory_id, graph_id, slot_id, value_text, author_plugin, turn_id,
             integrity_rank, conf_mask, causal_depth, parent_ids_json, source_uri, created_at_ms, expires_at_ms
           ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(graph_id, slot_id) DO UPDATE SET
             memory_id = excluded.memory_id,
             value_text = excluded.value_text,
             author_plugin = excluded.author_plugin,
             turn_id = excluded.turn_id,
             integrity_rank = excluded.integrity_rank,
             conf_mask = excluded.conf_mask,
             causal_depth = excluded.causal_depth,
             parent_ids_json = excluded.parent_ids_json,
             source_uri = excluded.source_uri,
             created_at_ms = excluded.created_at_ms,
             expires_at_ms = excluded.expires_at_ms`,
        )
        .run(
          memoryId,
          graphId,
          slot,
          input.valueText,
          input.pluginId,
          input.turnId,
          integrityRank,
          input.effectiveConfMask,
          input.causalDepth,
          JSON.stringify(input.parentMemoryIds),
          input.sourceUri ?? '',
          now,
          expiresAt,
        );
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }

    return {
      deduplicated: false,
      conflicts: [],
      record: {
        memory_id: memoryId,
        tier: MemoryTier.SCRATCH,
        slot_id: slot,
        value_text: input.valueText,
        simhash64_hex: '',
        slot_revision: 1,
        status: 'ACTIVE',
        superseded_by: '',
        provenance: {
          author_plugin: input.pluginId,
          turn_id: input.turnId,
          integrity: input.effectiveIntegrity,
          conf_mask: input.effectiveConfMask,
          causal_depth: input.causalDepth,
          parent_memory_ids: input.parentMemoryIds,
          source_uri: input.sourceUri ?? '',
        },
        links: [],
        created_at_ms: now,
        expires_at_ms: expiresAt,
      },
    };
  }

  private putEpisodic(input: PutMemoryInput, integrityRank: number, now: number): PutMemoryOutput {
    const namespace = (input.canonical?.namespace || 'global').trim();
    const slotId = (input.slotId || `${input.turnId}:${now}`).trim();
    const contentHash = crypto.createHash('sha256').update(`${namespace}|${slotId}|${input.valueText}`).digest('hex');

    const dup = this.db
      .prepare('SELECT * FROM episodic_memories WHERE content_hash = ? LIMIT 1')
      .get(contentHash) as any;
    if (dup) {
      return {
        deduplicated: true,
        conflicts: [],
        record: this.rowToEpisodicRecord(dup),
      };
    }

    const memoryId = `mem_epi_${crypto.randomBytes(6).toString('hex')}`;
    const simhashHex = computeSimHash64Hex(`${slotId} ${input.valueText}`);

    this.db.exec('BEGIN IMMEDIATE');
    try {
      this.db
        .prepare(
          `INSERT INTO episodic_memories(
             memory_id, namespace, slot_id, value_text, content_hash, simhash64_hex,
             author_plugin, turn_id, integrity_rank, conf_mask, causal_depth, parent_ids_json, source_uri, created_at_ms
           ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          memoryId,
          namespace,
          slotId,
          input.valueText,
          contentHash,
          simhashHex,
          input.pluginId,
          input.turnId,
          integrityRank,
          input.effectiveConfMask,
          input.causalDepth,
          JSON.stringify(input.parentMemoryIds),
          input.sourceUri ?? '',
          now,
        );
      this.db
        .prepare('INSERT INTO episodic_fts(memory_id, namespace, slot_id, value_text) VALUES(?, ?, ?, ?)')
        .run(memoryId, namespace, slotId, input.valueText);
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }

    return {
      deduplicated: false,
      conflicts: [],
      record: {
        memory_id: memoryId,
        tier: MemoryTier.EPISODIC,
        slot_id: slotId,
        canonical: { namespace, entity_id: '', attribute_slot: '' },
        value_text: input.valueText,
        simhash64_hex: simhashHex,
        slot_revision: 1,
        status: 'ACTIVE',
        superseded_by: '',
        provenance: {
          author_plugin: input.pluginId,
          turn_id: input.turnId,
          integrity: input.effectiveIntegrity,
          conf_mask: input.effectiveConfMask,
          causal_depth: input.causalDepth,
          parent_memory_ids: input.parentMemoryIds,
          source_uri: input.sourceUri ?? '',
        },
        links: [],
        created_at_ms: now,
        expires_at_ms: 0,
      },
    };
  }

  private putCanonical(input: PutMemoryInput, integrityRank: number, now: number): PutMemoryOutput {
    if (!input.canonical?.namespace || !input.canonical?.entity_id || !input.canonical?.attribute_slot) {
      const err = new Error('INVALID_ARGUMENT: TIER_CANONICAL requires canonical {namespace, entity_id, attribute_slot}');
      (err as any).grpcCode = 3;
      throw err;
    }

    const cfg = this.getSettings().memory;
    const lowerVal = (input.valueText || '').toLowerCase();
    const blockedMatch = (cfg.blocked_injection_phrases ?? []).some(
      (phrase) => phrase && lowerVal.includes(phrase.toLowerCase()),
    );

    // Reject imperative prompt-override directives attempting to poison canonical truth
    if (input.valueText.length > cfg.max_canonical_chars || blockedMatch) {
      const err = new Error('INVALID_ARGUMENT: canonical value rejected by structural injection guard');
      (err as any).grpcCode = 3;
      throw err;
    }

    const namespace = input.canonical.namespace.trim();
    const entityId = normalizeEntity(input.canonical.entity_id);
    const attributeSlot = normalizeSlot(input.canonical.attribute_slot, cfg.slot_aliases);
    const contentHash = crypto
      .createHash('sha256')
      .update(`${namespace}|${entityId}|${attributeSlot}|${input.valueText.trim()}`)
      .digest('hex');
    const simhashHex = computeSimHash64Hex(`${entityId} ${input.valueText}`);
    const memoryId = `mem_can_${crypto.randomBytes(6).toString('hex')}`;
    const expectedRev = input.expectedSlotRevision ?? 0;

    const minCanonicalRank = IntegrityRank[cfg.canonical_min_integrity] ?? IntegrityRank[IntegrityLevel.AGENT_INFERRED];
    let status = 'ACTIVE';
    if (integrityRank < minCanonicalRank) {
      // Untrusted external data CANNOT become ACTIVE canonical truth
      status = 'PROPOSED';
    }

    const conflicts: MemoryRecord[] = [];
    let newRevision = 1;

    this.db.exec('BEGIN IMMEDIATE');
    try {
      const currentActive = this.db
        .prepare(
          `SELECT * FROM canonical_memories
           WHERE namespace = ? AND entity_id = ? AND attribute_slot = ? AND status = 'ACTIVE'
           LIMIT 1`,
        )
        .get(namespace, entityId, attributeSlot) as any;

      if (currentActive) {
        if (currentActive.content_hash === contentHash && status === 'ACTIVE') {
          this.db.exec('COMMIT');
          return {
            deduplicated: true,
            conflicts: [],
            record: this.rowToCanonicalRecord(currentActive),
          };
        }

        if (status === 'ACTIVE') {
          if (expectedRev !== currentActive.slot_revision) {
            const err = new Error(
              `ABORTED: CAS_CONFLICT on ${namespace}/${entityId}/${attributeSlot}: expected_slot_revision=${expectedRev}, actual=${currentActive.slot_revision}`,
            );
            (err as any).grpcCode = 10; // ABORTED
            throw err;
          }
          newRevision = currentActive.slot_revision + 1;
          this.db
            .prepare(
              `UPDATE canonical_memories
               SET status = 'SUPERSEDED', superseded_by = ?
               WHERE memory_id = ?`,
            )
            .run(memoryId, currentActive.memory_id);
          this.db
            .prepare(
              `INSERT OR IGNORE INTO memory_links(from_memory_id, to_memory_id, relation, created_by, created_at_ms)
               VALUES(?, ?, 'SUPERSEDES', ?, ?)`,
            )
            .run(memoryId, currentActive.memory_id, input.pluginId, now);
        }
      } else if (status === 'ACTIVE' && expectedRev !== 0) {
        const err = new Error(
          `ABORTED: CAS_CONFLICT on new slot ${namespace}/${entityId}/${attributeSlot}: expected_slot_revision=${expectedRev}, actual=0`,
        );
        (err as any).grpcCode = 10;
        throw err;
      }

      // Stage 2: Lexical FTS5 + 64-bit SimHash Sibling Conflict Quarantine
      if (status === 'ACTIVE') {
        const siblings = this.db
          .prepare(
            `SELECT * FROM canonical_memories
             WHERE namespace = ? AND entity_id = ? AND attribute_slot != ? AND status = 'ACTIVE'`,
          )
          .all(namespace, entityId, attributeSlot) as any[];

        const incomingTokens = new Set(
          (input.valueText.toLowerCase().match(/[a-z0-9_]{3,}/g) ?? []).filter(
            (t) => !['the', 'and', 'for', 'with', 'that', 'this', 'from'].includes(t),
          ),
        );

        for (const sib of siblings) {
          if (sib.value_text.trim().toLowerCase() === input.valueText.trim().toLowerCase()) {
            continue;
          }
          const hamming = hammingDistance64Hex(simhashHex, sib.simhash64_hex);
          const sibTokens = new Set(sib.value_text.toLowerCase().match(/[a-z0-9_]{3,}/g) ?? []);
          let overlap = 0;
          for (const tok of incomingTokens) {
            if (sibTokens.has(tok)) overlap++;
          }
          const overlapRatio = incomingTokens.size > 0 ? overlap / Math.min(incomingTokens.size, Math.max(1, sibTokens.size)) : 0;

          if (
            hamming <= (cfg.simhash_hamming_threshold ?? SIMHASH_CONFLICT_HAMMING_THRESHOLD) ||
            overlapRatio >= (cfg.token_overlap_threshold ?? 0.5)
          ) {
            status = 'CONFLICTED';
            conflicts.push(this.rowToCanonicalRecord(sib));
          }
        }
      }

      this.db
        .prepare(
          `INSERT INTO canonical_memories(
             memory_id, namespace, entity_id, attribute_slot, value_text, content_hash, simhash64_hex,
             slot_revision, status, superseded_by, author_plugin, turn_id, integrity_rank, conf_mask,
             causal_depth, parent_ids_json, source_uri, created_at_ms
           ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          memoryId,
          namespace,
          entityId,
          attributeSlot,
          input.valueText,
          contentHash,
          simhashHex,
          newRevision,
          status,
          input.pluginId,
          input.turnId,
          integrityRank,
          input.effectiveConfMask,
          input.causalDepth,
          JSON.stringify(input.parentMemoryIds),
          input.sourceUri ?? '',
          now,
        );

      this.db
        .prepare(
          `INSERT INTO canonical_fts(memory_id, namespace, entity_id, attribute_slot, value_text)
           VALUES(?, ?, ?, ?, ?)`,
        )
        .run(memoryId, namespace, entityId, attributeSlot, input.valueText);

      for (const peer of conflicts) {
        this.db
          .prepare(
            `INSERT OR IGNORE INTO memory_links(from_memory_id, to_memory_id, relation, created_by, created_at_ms)
             VALUES(?, ?, 'CONFLICT_WITH', ?, ?)`,
          )
          .run(memoryId, peer.memory_id, input.pluginId, now);
      }

      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }

    const row = this.db.prepare('SELECT * FROM canonical_memories WHERE memory_id = ?').get(memoryId) as any;
    return {
      deduplicated: false,
      conflicts,
      record: this.rowToCanonicalRecord(row),
    };
  }

  queryMemory(input: QueryMemoryInput): MemoryRecord[] {
    const now = Date.now();
    this.purgeExpiredScratch(now);

    const cfg = this.getSettings().memory;
    const rawTiers = input.tiers && input.tiers.length > 0 ? input.tiers : [MemoryTier.CANONICAL];
    const tiers = rawTiers.map((t) => {
      const u = String(t || '').trim().toUpperCase();
      return (u.startsWith('TIER_') ? u : `TIER_${u}`) as MemoryTierName;
    });
    const limit = Math.min(Math.max(1, input.limit ?? 10), cfg.max_query_limit);
    const ftsMatch = sanitizeFtsQuery(input.ftsQuery ?? '');
    const allNamespaces = input.namespace === '*';
    const results: MemoryRecord[] = [];

    for (const tier of tiers) {
      if (tier === MemoryTier.SCRATCH) {
        if (!input.scratchGraphId) continue;
        // TIER_SCRATCH is strictly excluded from FTS5; exact lookup by graph_id only.
        const rows = this.db
          .prepare(
            `SELECT * FROM scratch_memories
             WHERE graph_id = ? AND expires_at_ms > ?
             ORDER BY created_at_ms DESC LIMIT ?`,
          )
          .all(input.scratchGraphId, now, limit) as any[];
        for (const r of rows) {
          results.push(this.rowToScratchRecord(r));
        }
      } else if (tier === MemoryTier.EPISODIC) {
        const minRank = IntegrityRank[input.minIntegrity ?? IntegrityLevel.UNTRUSTED_EXTERNAL] ?? 0;
        let rows: any[];
        if (ftsMatch) {
          rows = allNamespaces
            ? (this.db
                .prepare(
                  `SELECT e.* FROM episodic_fts f
                   JOIN episodic_memories e ON e.memory_id = f.memory_id
                   WHERE f.episodic_fts MATCH ? AND e.integrity_rank >= ?
                   ORDER BY bm25(episodic_fts), e.created_at_ms DESC
                   LIMIT ?`,
                )
                .all(ftsMatch, minRank, limit) as any[])
            : (this.db
                .prepare(
                  `SELECT e.* FROM episodic_fts f
                   JOIN episodic_memories e ON e.memory_id = f.memory_id
                   WHERE f.episodic_fts MATCH ? AND e.namespace = ? AND e.integrity_rank >= ?
                   ORDER BY bm25(episodic_fts), e.created_at_ms DESC
                   LIMIT ?`,
                )
                .all(ftsMatch, input.namespace, minRank, limit) as any[]);
        } else {
          rows = allNamespaces
            ? (this.db
                .prepare(
                  `SELECT * FROM episodic_memories
                   WHERE integrity_rank >= ?
                   ORDER BY created_at_ms DESC LIMIT ?`,
                )
                .all(minRank, limit) as any[])
            : (this.db
                .prepare(
                  `SELECT * FROM episodic_memories
                   WHERE namespace = ? AND integrity_rank >= ?
                   ORDER BY created_at_ms DESC LIMIT ?`,
                )
                .all(input.namespace, minRank, limit) as any[]);
        }
        for (const r of rows) results.push(this.rowToEpisodicRecord(r));
      } else if (tier === MemoryTier.CANONICAL) {
        // Canonical recall defaults to configured canonical_min_integrity to isolate raw untrusted scrapes
        const minRank =
          IntegrityRank[
            input.minIntegrity ??
              (input.includeSuperseded ? IntegrityLevel.UNTRUSTED_EXTERNAL : cfg.canonical_min_integrity)
          ] ?? 0;
        const statusFilter = input.includeSuperseded
          ? `c.status IN ('ACTIVE', 'SUPERSEDED', 'CONFLICTED', 'PROPOSED')`
          : `c.status = 'ACTIVE'`;
        let rows: any[];
        if (ftsMatch) {
          rows = allNamespaces
            ? (this.db
                .prepare(
                  `SELECT c.* FROM canonical_fts f
                   JOIN canonical_memories c ON c.memory_id = f.memory_id
                   WHERE f.canonical_fts MATCH ? AND c.integrity_rank >= ? AND ${statusFilter}
                   ORDER BY bm25(canonical_fts), c.created_at_ms DESC
                   LIMIT ?`,
                )
                .all(ftsMatch, minRank, limit) as any[])
            : (this.db
                .prepare(
                  `SELECT c.* FROM canonical_fts f
                   JOIN canonical_memories c ON c.memory_id = f.memory_id
                   WHERE f.canonical_fts MATCH ? AND c.namespace = ? AND c.integrity_rank >= ? AND ${statusFilter}
                   ORDER BY bm25(canonical_fts), c.created_at_ms DESC
                   LIMIT ?`,
                )
                .all(ftsMatch, input.namespace, minRank, limit) as any[]);
        } else {
          rows = allNamespaces
            ? (this.db
                .prepare(
                  `SELECT * FROM canonical_memories c
                   WHERE c.integrity_rank >= ? AND ${statusFilter}
                   ORDER BY c.created_at_ms DESC LIMIT ?`,
                )
                .all(minRank, limit) as any[])
            : (this.db
                .prepare(
                  `SELECT * FROM canonical_memories c
                   WHERE c.namespace = ? AND c.integrity_rank >= ? AND ${statusFilter}
                   ORDER BY c.created_at_ms DESC LIMIT ?`,
                )
                .all(input.namespace, minRank, limit) as any[]);
        }
        for (const r of rows) results.push(this.rowToCanonicalRecord(r));
      }
    }

    return results.slice(0, limit);
  }

  linkMemory(fromId: string, toId: string, relation: string, authorPlugin: string): void {
    this.db
      .prepare(
        `INSERT OR IGNORE INTO memory_links(from_memory_id, to_memory_id, relation, created_by, created_at_ms)
         VALUES(?, ?, ?, ?, ?)`,
      )
      .run(fromId, toId, relation, authorPlugin, Date.now());
  }

  resolveConflict(
    winningMemoryId: string,
    losingMemoryId: string,
    actorPlugin: string,
    note = '',
  ): MemoryRecord {
    const now = Date.now();
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const winner = this.db
        .prepare('SELECT * FROM canonical_memories WHERE memory_id = ?')
        .get(winningMemoryId) as any;

      if (!winner) {
        const err = new Error(`NOT_FOUND: winning memory_id '${winningMemoryId}' does not exist`);
        (err as any).grpcCode = 5; // NOT_FOUND
        throw err;
      }

      const otherActives = this.db
        .prepare(
          `SELECT memory_id, slot_revision FROM canonical_memories
           WHERE namespace = ? AND entity_id = ? AND attribute_slot = ? AND status = 'ACTIVE' AND memory_id != ?`,
        )
        .all(winner.namespace, winner.entity_id, winner.attribute_slot, winningMemoryId) as any[];

      let maxRev = Number(winner.slot_revision || 1);
      for (const act of otherActives) {
        if (Number(act.slot_revision || 0) > maxRev) {
          maxRev = Number(act.slot_revision);
        }
        this.db
          .prepare(
            `UPDATE canonical_memories
             SET status = 'SUPERSEDED', superseded_by = ?
             WHERE memory_id = ?`,
          )
          .run(winningMemoryId, act.memory_id);
      }

      const nextRev = maxRev + 1;
      this.db
        .prepare(
          `UPDATE canonical_memories
           SET status = 'ACTIVE', superseded_by = '', slot_revision = ?
           WHERE memory_id = ?`,
        )
        .run(nextRev, winningMemoryId);

      if (losingMemoryId && losingMemoryId !== winningMemoryId) {
        const loser = this.db
          .prepare('SELECT memory_id FROM canonical_memories WHERE memory_id = ?')
          .get(losingMemoryId) as any;
        if (loser) {
          this.db
            .prepare(
              `UPDATE canonical_memories
               SET status = 'SUPERSEDED', superseded_by = ?
               WHERE memory_id = ?`,
            )
            .run(winningMemoryId, losingMemoryId);
          this.db
            .prepare(
              `INSERT OR IGNORE INTO memory_links(from_memory_id, to_memory_id, relation, created_by, created_at_ms)
               VALUES(?, ?, 'RESOLVED_OVER', ?, ?)`,
            )
            .run(winningMemoryId, losingMemoryId, actorPlugin || 'human-resolver', now);
        }
      }

      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }

    // note is preserved for audit callers; return fresh winning record with links
    void note;
    const updated = this.db
      .prepare('SELECT * FROM canonical_memories WHERE memory_id = ?')
      .get(winningMemoryId) as any;
    return this.rowToCanonicalRecord(updated);
  }

  private getLinks(memoryId: string): MemoryEdge[] {
    return this.db
      .prepare(
        `SELECT from_memory_id, to_memory_id, relation
         FROM memory_links
         WHERE from_memory_id = ? OR to_memory_id = ?`,
      )
      .all(memoryId, memoryId) as unknown as MemoryEdge[];
  }

  private rowToScratchRecord(r: any): MemoryRecord {
    return {
      memory_id: r.memory_id,
      tier: MemoryTier.SCRATCH,
      slot_id: r.slot_id,
      value_text: r.value_text,
      simhash64_hex: '',
      slot_revision: 1,
      status: 'ACTIVE',
      superseded_by: '',
      provenance: {
        author_plugin: r.author_plugin,
        turn_id: r.turn_id,
        integrity: RankToIntegrity[r.integrity_rank] ?? IntegrityLevel.UNTRUSTED_EXTERNAL,
        conf_mask: r.conf_mask,
        causal_depth: r.causal_depth,
        parent_memory_ids: JSON.parse(r.parent_ids_json || '[]'),
        source_uri: r.source_uri,
      },
      links: [],
      created_at_ms: r.created_at_ms,
      expires_at_ms: r.expires_at_ms,
    };
  }

  private rowToEpisodicRecord(r: any): MemoryRecord {
    return {
      memory_id: r.memory_id,
      tier: MemoryTier.EPISODIC,
      slot_id: r.slot_id,
      canonical: { namespace: r.namespace, entity_id: '', attribute_slot: '' },
      value_text: r.value_text,
      simhash64_hex: r.simhash64_hex,
      slot_revision: 1,
      status: 'ACTIVE',
      superseded_by: '',
      provenance: {
        author_plugin: r.author_plugin,
        turn_id: r.turn_id,
        integrity: RankToIntegrity[r.integrity_rank] ?? IntegrityLevel.UNTRUSTED_EXTERNAL,
        conf_mask: r.conf_mask,
        causal_depth: r.causal_depth,
        parent_memory_ids: JSON.parse(r.parent_ids_json || '[]'),
        source_uri: r.source_uri,
      },
      links: this.getLinks(r.memory_id),
      created_at_ms: r.created_at_ms,
      expires_at_ms: 0,
    };
  }

  private rowToCanonicalRecord(r: any): MemoryRecord {
    return {
      memory_id: r.memory_id,
      tier: MemoryTier.CANONICAL,
      slot_id: `${r.entity_id}/${r.attribute_slot}`,
      canonical: {
        namespace: r.namespace,
        entity_id: r.entity_id,
        attribute_slot: r.attribute_slot,
      },
      value_text: r.value_text,
      simhash64_hex: r.simhash64_hex,
      slot_revision: r.slot_revision,
      status: r.status,
      superseded_by: r.superseded_by,
      provenance: {
        author_plugin: r.author_plugin,
        turn_id: r.turn_id,
        integrity: RankToIntegrity[r.integrity_rank] ?? IntegrityLevel.UNTRUSTED_EXTERNAL,
        conf_mask: r.conf_mask,
        causal_depth: r.causal_depth,
        parent_memory_ids: JSON.parse(r.parent_ids_json || '[]'),
        source_uri: r.source_uri,
      },
      links: this.getLinks(r.memory_id),
      created_at_ms: r.created_at_ms,
      expires_at_ms: 0,
    };
  }
}
