import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import {
  ConfidentialityMask,
  EffectClass,
  EffectRank,
  IntegrityLevel,
  IntegrityRank,
  RankToIntegrity,
  createDefaultRuntimeSettings,
} from '@let-them-talk/proto';
import type {
  ApprovalTicketView,
  EffectClassName,
  IntegrityLevelName,
  MemoryRecord,
  MeshRuntimeSettings,
  TaskGraph,
} from '@let-them-talk/proto';

export interface ServerToolPolicy {
  tool_id: string;
  effect_class: EffectClassName;
  min_required_integrity: IntegrityLevelName;
  allowed_egress_conf_mask: number;
  allow_step_up: boolean;
}

export interface TurnSecurityContext {
  turn_id: string;
  plugin_id: string;
  integrity_rank: number;
  conf_mask: number;
  read_memory_ids: string[];
  taint_lineage: string[];
}

export interface PendingApprovalTicket {
  ticket_id: string;
  graph_id: string;
  tool_id: string;
  caller_plugin_id: string;
  turn_id: string;
  reason: string;
  taint_lineage: string[];
  payload_digest: string;
  created_at_ms: number;
  resolved: boolean;
  approved: boolean;
}

const DEFAULT_TOOL_POLICIES: ServerToolPolicy[] = [
  {
    tool_id: 'mesh.read_only',
    effect_class: EffectClass.READ_ONLY,
    min_required_integrity: IntegrityLevel.UNTRUSTED_EXTERNAL,
    allowed_egress_conf_mask:
      ConfidentialityMask.WORKSPACE_INTERNAL | ConfidentialityMask.USER_PRIVATE | ConfidentialityMask.SENSITIVE_LOCAL,
    allow_step_up: true,
  },
  {
    tool_id: 'grok_bot.x_research',
    effect_class: EffectClass.READ_ONLY,
    min_required_integrity: IntegrityLevel.UNTRUSTED_EXTERNAL,
    allowed_egress_conf_mask: ConfidentialityMask.PUBLIC | ConfidentialityMask.WORKSPACE_INTERNAL,
    allow_step_up: false,
  },
  {
    tool_id: 'meta_muse.publish_social',
    effect_class: EffectClass.EXTERNAL_MUTATION,
    min_required_integrity: IntegrityLevel.AGENT_INFERRED,
    allowed_egress_conf_mask: ConfidentialityMask.PUBLIC | ConfidentialityMask.WORKSPACE_INTERNAL,
    allow_step_up: true,
  },
  {
    tool_id: 'gemini_spark.workspace_mutate',
    effect_class: EffectClass.EXTERNAL_MUTATION,
    min_required_integrity: IntegrityLevel.AGENT_INFERRED,
    allowed_egress_conf_mask: ConfidentialityMask.WORKSPACE_INTERNAL | ConfidentialityMask.USER_PRIVATE,
    allow_step_up: true,
  },
  {
    tool_id: 'claude_duet.vm_shell_exec',
    effect_class: EffectClass.PRIVILEGED_EXEC,
    min_required_integrity: IntegrityLevel.USER_VERIFIED,
    allowed_egress_conf_mask:
      ConfidentialityMask.WORKSPACE_INTERNAL | ConfidentialityMask.USER_PRIVATE | ConfidentialityMask.SENSITIVE_LOCAL,
    allow_step_up: true,
  },
  {
    tool_id: 'claude_duet.code_draft',
    effect_class: EffectClass.MEMORY_WRITE,
    min_required_integrity: IntegrityLevel.AGENT_INFERRED,
    allowed_egress_conf_mask:
      ConfidentialityMask.WORKSPACE_INTERNAL | ConfidentialityMask.USER_PRIVATE | ConfidentialityMask.SENSITIVE_LOCAL,
    allow_step_up: true,
  },
];

const SECRET_PATTERNS: RegExp[] = [
  /\bsk-ant-[a-zA-Z0-9_-]{12,}\b/g,
  /\bsk-(?:proj-)?[a-zA-Z0-9_-]{16,}\b/g,
  /\bAIza[0-9A-Za-z_-]{20,}\b/g,
  /\bgh[pousr]_[A-Za-z0-9_]{20,}\b/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\bBearer\s+[A-Za-z0-9._-]{20,}\b/gi,
  /-----BEGIN [A-Z ]+ PRIVATE KEY-----[\s\S]*?-----END [A-Z ]+ PRIVATE KEY-----/g,
  /\b(API_KEY|SECRET_KEY|ACCESS_TOKEN|PASSWORD)\s*=\s*['"]?[^\s'"]{8,}['"]?/gi,
];

export function scrubSecrets(
  text: string,
  opts?: { enabled?: boolean; customPatterns?: string[] },
): { cleanText: string; redactedCount: number } {
  if (opts?.enabled === false) {
    return { cleanText: text || '', redactedCount: 0 };
  }
  let clean = text || '';
  let count = 0;
  for (const rx of SECRET_PATTERNS) {
    clean = clean.replace(rx, () => {
      count++;
      return '[REDACTED_SECRET]';
    });
  }
  for (const pat of opts?.customPatterns ?? []) {
    if (!pat) continue;
    try {
      const rx = new RegExp(pat, 'gi');
      clean = clean.replace(rx, () => {
        count++;
        return '[REDACTED_SECRET]';
      });
    } catch {
      // Ignore malformed custom regex
    }
  }
  return { cleanText: clean, redactedCount: count };
}

export function isNamespaceAllowed(requested: string, allowedPatterns: string[]): boolean {
  if (!allowedPatterns || allowedPatterns.length === 0) return false;
  for (const pat of allowedPatterns) {
    if (pat === '*' || pat === requested) return true;
    if (pat.endsWith(':*') && requested.startsWith(pat.slice(0, -1))) return true;
    if (pat.endsWith('.*') && requested.startsWith(pat.slice(0, -1))) return true;
  }
  return false;
}

export class DifcSecurityEngine {
  sharedSecret: string;
  db?: DatabaseSync;
  getSettings: () => MeshRuntimeSettings;
  extraSecretLiterals?: () => string[];
  privateKey: crypto.KeyObject;
  publicKey: crypto.KeyObject;
  publicKeyPem: string;
  toolPolicies: Map<string, ServerToolPolicy>;
  pluginCeilings: Map<string, number>;
  pluginNamespaces: Map<string, string[]>;
  turns: Map<string, TurnSecurityContext>;
  tickets: Map<string, PendingApprovalTicket>;
  pendingGraphs: Map<string, { req: any; graph: TaskGraph }>;

  constructor(
    sharedSecret = process.env.PAM_DEFAULT_DEV_SECRET || 'ltt-dev-secret',
    opts?: {
      db?: DatabaseSync;
      keyDir?: string;
      getSettings?: () => MeshRuntimeSettings;
      extraSecretLiterals?: () => string[];
    },
  ) {
    this.sharedSecret = sharedSecret;
    this.db = opts?.db;
    const fallback = createDefaultRuntimeSettings();
    this.getSettings = opts?.getSettings ?? (() => fallback);
    this.extraSecretLiterals = opts?.extraSecretLiterals;

    const loaded = this.loadOrGenerateKeypair(opts?.keyDir);
    this.privateKey = loaded.privateKey;
    this.publicKey = loaded.publicKey;
    this.publicKeyPem = loaded.publicKeyPem;

    this.toolPolicies = new Map();
    this.pluginCeilings = new Map();
    this.pluginNamespaces = new Map();
    this.turns = new Map();
    this.tickets = new Map();
    this.pendingGraphs = new Map();

    this.syncToolPolicies();

    if (this.db) {
      this.initTicketTable();
      this.reloadTicketsFromDb();
    }
  }

  syncToolPolicies(): void {
    const settings = this.getSettings();
    const configured = settings.security.tool_policies;
    const list = configured && configured.length > 0 ? configured : DEFAULT_TOOL_POLICIES;
    this.toolPolicies.clear();
    for (const p of list) {
      this.toolPolicies.set(p.tool_id, { ...p });
    }
    for (const conn of Object.values(settings.connectors || {})) {
      if (!conn || !conn.connector_id) continue;
      this.toolPolicies.set(`connector.${conn.connector_id}.read`, {
        tool_id: `connector.${conn.connector_id}.read`,
        effect_class: EffectClass.READ_ONLY,
        min_required_integrity: IntegrityLevel.UNTRUSTED_EXTERNAL,
        allowed_egress_conf_mask: ConfidentialityMask.PUBLIC | ConfidentialityMask.WORKSPACE_INTERNAL,
        allow_step_up: false,
      });
      this.toolPolicies.set(`connector.${conn.connector_id}.mutate`, {
        tool_id: `connector.${conn.connector_id}.mutate`,
        effect_class: EffectClass.EXTERNAL_MUTATION,
        min_required_integrity:
          conn.difc?.mutations_require_ed25519 !== false
            ? IntegrityLevel.USER_VERIFIED
            : IntegrityLevel.AGENT_INFERRED,
        allowed_egress_conf_mask: ConfidentialityMask.PUBLIC | ConfidentialityMask.WORKSPACE_INTERNAL,
        allow_step_up: true,
      });
    }
  }

  scrub(text: string): { cleanText: string; redactedCount: number } {
    const sec = this.getSettings().security;
    const vaultLiterals = (this.extraSecretLiterals?.() ?? []).map((val) =>
      val.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'),
    );
    return scrubSecrets(text, {
      enabled: sec.dlp_enabled,
      customPatterns: [...(sec.custom_dlp_patterns || []), ...vaultLiterals],
    });
  }

  private loadOrGenerateKeypair(keyDir?: string): {
    privateKey: crypto.KeyObject;
    publicKey: crypto.KeyObject;
    publicKeyPem: string;
  } {
    if (keyDir) {
      fs.mkdirSync(keyDir, { recursive: true });
      const privPath = path.join(keyDir, 'ed25519_private.pem');
      const pubPath = path.join(keyDir, 'ed25519_public.pem');
      if (fs.existsSync(privPath) && fs.existsSync(pubPath)) {
        const privPem = fs.readFileSync(privPath, 'utf8');
        const pubPem = fs.readFileSync(pubPath, 'utf8');
        return {
          privateKey: crypto.createPrivateKey(privPem),
          publicKey: crypto.createPublicKey(pubPem),
          publicKeyPem: pubPem,
        };
      }
      const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
      const privPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
      const pubPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
      fs.writeFileSync(privPath, privPem, { mode: 0o600 });
      fs.chmodSync(privPath, 0o600);
      fs.writeFileSync(pubPath, pubPem, { mode: 0o644 });
      fs.chmodSync(pubPath, 0o644);
      return { privateKey, publicKey, publicKeyPem: pubPem };
    }

    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    return {
      privateKey,
      publicKey,
      publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    };
  }

  private initTicketTable(): void {
    if (!this.db) return;
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS approval_tickets (
        ticket_id TEXT PRIMARY KEY,
        graph_id TEXT NOT NULL,
        tool_id TEXT NOT NULL,
        caller_plugin_id TEXT NOT NULL,
        turn_id TEXT NOT NULL,
        reason TEXT NOT NULL,
        taint_lineage_json TEXT NOT NULL,
        payload_digest TEXT NOT NULL,
        req_json TEXT NOT NULL DEFAULT '',
        graph_json TEXT NOT NULL DEFAULT '',
        created_at_ms INTEGER NOT NULL,
        resolved INTEGER NOT NULL DEFAULT 0,
        approved INTEGER NOT NULL DEFAULT 0
      );
    `);
  }

  private reloadTicketsFromDb(): void {
    if (!this.db) return;
    const rows = this.db
      .prepare('SELECT * FROM approval_tickets ORDER BY created_at_ms DESC')
      .all() as any[];
    for (const r of rows) {
      this.tickets.set(r.ticket_id, {
        ticket_id: r.ticket_id,
        graph_id: r.graph_id,
        tool_id: r.tool_id,
        caller_plugin_id: r.caller_plugin_id,
        turn_id: r.turn_id,
        reason: r.reason,
        taint_lineage: JSON.parse(r.taint_lineage_json || '[]'),
        payload_digest: r.payload_digest,
        created_at_ms: Number(r.created_at_ms),
        resolved: Boolean(r.resolved),
        approved: Boolean(r.approved),
      });
      if (!r.resolved && r.graph_json) {
        try {
          this.pendingGraphs.set(r.ticket_id, {
            req: r.req_json ? JSON.parse(r.req_json) : {},
            graph: JSON.parse(r.graph_json),
          });
        } catch {
          // ignore corrupted JSON
        }
      }
    }
  }

  savePendingGraph(ticketId: string, req: any, graph: TaskGraph): void {
    this.pendingGraphs.set(ticketId, { req, graph });
    if (this.db) {
      this.db
        .prepare('UPDATE approval_tickets SET req_json = ?, graph_json = ? WHERE ticket_id = ?')
        .run(JSON.stringify(req ?? {}), JSON.stringify(graph), ticketId);
    }
  }

  loadPendingGraph(ticketId: string): { req: any; graph: TaskGraph } | undefined {
    const cached = this.pendingGraphs.get(ticketId);
    if (cached) return cached;
    if (!this.db) return undefined;
    const row = this.db
      .prepare('SELECT req_json, graph_json FROM approval_tickets WHERE ticket_id = ?')
      .get(ticketId) as any;
    if (!row || !row.graph_json) return undefined;
    try {
      const parsed = {
        req: row.req_json ? JSON.parse(row.req_json) : {},
        graph: JSON.parse(row.graph_json) as TaskGraph,
      };
      this.pendingGraphs.set(ticketId, parsed);
      return parsed;
    } catch {
      return undefined;
    }
  }

  deletePendingGraph(ticketId: string): void {
    this.pendingGraphs.delete(ticketId);
    if (this.db) {
      this.db
        .prepare(`UPDATE approval_tickets SET req_json = '', graph_json = '' WHERE ticket_id = ?`)
        .run(ticketId);
    }
  }

  listTickets(includeResolved = false): ApprovalTicketView[] {
    const out: ApprovalTicketView[] = [];
    for (const t of this.tickets.values()) {
      if (!includeResolved && t.resolved) continue;
      out.push({
        ticket_id: t.ticket_id,
        graph_id: t.graph_id,
        tool_id: t.tool_id,
        caller_plugin_id: t.caller_plugin_id,
        turn_id: t.turn_id,
        reason: t.reason,
        taint_lineage: [...t.taint_lineage],
        created_at_ms: t.created_at_ms,
        resolved: t.resolved,
        approved: t.approved,
      });
    }
    out.sort((a, b) => b.created_at_ms - a.created_at_ms);
    return out;
  }

  registerToolPolicy(policy: ServerToolPolicy): void {
    this.toolPolicies.set(policy.tool_id, policy);
  }

  verifyAuthToken(pluginId: string, token: string): boolean {
    if (!token) return false;
    // Accept either shared secret or HMAC-SHA256(sharedSecret, pluginId)
    const expectedHmac = crypto
      .createHmac('sha256', this.sharedSecret)
      .update(pluginId)
      .digest('hex');

    const safeEq = (a: string, b: string): boolean => {
      const ba = Buffer.from(a);
      const bb = Buffer.from(b);
      return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
    };

    return safeEq(token, this.sharedSecret) || safeEq(token, expectedHmac);
  }

  registerPluginPolicy(
    pluginId: string,
    sourceIntegrityCeiling: IntegrityLevelName,
    allowedNamespaces: string[],
  ): void {
    const settings = this.getSettings();
    const override = settings.routing.plugin_overrides?.[pluginId];
    const effectiveCeiling = override?.source_integrity_ceiling ?? sourceIntegrityCeiling;
    const rank = IntegrityRank[effectiveCeiling] ?? 1;
    this.pluginCeilings.set(pluginId, rank);
    const defaultNs =
      settings.security.default_allowed_namespaces && settings.security.default_allowed_namespaces.length > 0
        ? settings.security.default_allowed_namespaces
        : ['global', 'project:*'];
    this.pluginNamespaces.set(
      pluginId,
      override?.allowed_namespaces && override.allowed_namespaces.length > 0
        ? override.allowed_namespaces
        : allowedNamespaces && allowedNamespaces.length > 0
          ? allowedNamespaces
          : defaultNs,
    );
  }

  private getEffectiveCeiling(pluginId: string): number {
    const override = this.getSettings().routing.plugin_overrides?.[pluginId];
    if (override?.source_integrity_ceiling && IntegrityRank[override.source_integrity_ceiling] !== undefined) {
      return IntegrityRank[override.source_integrity_ceiling];
    }
    return this.pluginCeilings.get(pluginId) ?? IntegrityRank[IntegrityLevel.AGENT_INFERRED];
  }

  assertNamespaceAllowed(pluginId: string, namespace: string): void {
    const override = this.getSettings().routing.plugin_overrides?.[pluginId];
    const allowed =
      override?.allowed_namespaces && override.allowed_namespaces.length > 0
        ? override.allowed_namespaces
        : this.pluginNamespaces.get(pluginId);
    if (!allowed || !isNamespaceAllowed(namespace, allowed)) {
      const err = new Error(`PERMISSION_DENIED: plugin '${pluginId}' not authorized for namespace '${namespace}'`);
      (err as any).grpcCode = 7; // PERMISSION_DENIED
      throw err;
    }
  }

  getOrCreateTurn(turnId: string, pluginId: string, initialIntegrity?: IntegrityLevelName, initialConf = 0): TurnSecurityContext {
    const existing = this.turns.get(turnId);
    if (existing) return existing;
    const ceiling = this.getEffectiveCeiling(pluginId);
    const startRank =
      initialIntegrity !== undefined ? Math.min(ceiling, IntegrityRank[initialIntegrity] ?? ceiling) : ceiling;
    const ctx: TurnSecurityContext = {
      turn_id: turnId,
      plugin_id: pluginId,
      integrity_rank: startRank,
      conf_mask: initialConf,
      read_memory_ids: [],
      taint_lineage: [`init:${pluginId}(${RankToIntegrity[startRank]})`],
    };
    this.turns.set(turnId, ctx);
    return ctx;
  }

  /**
   * Automatic server-side taint accumulation when a turn reads Shared Memory records.
   */
  applyMemoryReadTaint(turnId: string, pluginId: string, records: MemoryRecord[]): TurnSecurityContext {
    const ctx = this.getOrCreateTurn(turnId, pluginId);
    for (const r of records) {
      const rRank = IntegrityRank[r.provenance?.integrity ?? IntegrityLevel.AGENT_INFERRED] ?? 1;
      if (rRank < ctx.integrity_rank) {
        ctx.integrity_rank = rRank;
        ctx.taint_lineage.push(
          `read:${r.memory_id}<-${r.provenance?.author_plugin ?? 'unknown'}(${r.provenance?.integrity})`,
        );
      }
      const rConf = r.provenance?.conf_mask ?? 0;
      if ((ctx.conf_mask | rConf) !== ctx.conf_mask) {
        ctx.conf_mask |= rConf;
        ctx.taint_lineage.push(`conf:${r.memory_id}(mask=${rConf})`);
      }
      if (!ctx.read_memory_ids.includes(r.memory_id)) {
        ctx.read_memory_ids.push(r.memory_id);
      }
    }
    return ctx;
  }

  /**
   * Computes non-escalating provenance for a memory write.
   * Agents can lower trust (declare UNTRUSTED_EXTERNAL) but NEVER launder taint upward.
   */
  computeWriteProvenance(
    turnId: string,
    pluginId: string,
    declaredIntegrity: IntegrityLevelName,
    requestedConfMask: number,
  ): { integrity: IntegrityLevelName; confMask: number; parentMemoryIds: string[] } {
    const ctx = this.getOrCreateTurn(turnId, pluginId);
    const ceiling = this.getEffectiveCeiling(pluginId);
    const declaredRank = IntegrityRank[declaredIntegrity] ?? ceiling;
    const effectiveRank = Math.min(ctx.integrity_rank, declaredRank, ceiling);
    const effectiveConf = ctx.conf_mask | (requestedConfMask || 0);
    return {
      integrity: RankToIntegrity[effectiveRank] ?? IntegrityLevel.UNTRUSTED_EXTERNAL,
      confMask: effectiveConf,
      parentMemoryIds: [...ctx.read_memory_ids],
    };
  }

  /**
   * Non-bypassable server-owned Sink Gate (Biba Integrity + Bell-LaPadula Confidentiality).
   * Rejects exfiltration immediately; mints an Ed25519 step-up ticket if integrity is insufficient.
   */
  evaluateSinkExecution(params: {
    graphId: string;
    toolId: string;
    callerPluginId: string;
    turnId: string;
    stepUpTicketId?: string;
    stepUpSignature?: Buffer;
  }): { allowed: boolean; ticket?: PendingApprovalTicket; exfiltrationError?: string } {
    const toolId = params.toolId || 'mesh.read_only';
    const policy = this.toolPolicies.get(toolId);
    if (!policy) {
      return {
        allowed: false,
        exfiltrationError: `PERMISSION_DENIED: unregistered server tool_id '${toolId}'`,
      };
    }

    const ctx = this.getOrCreateTurn(params.turnId, params.callerPluginId);

    // Rule S2: Bell-LaPadula Confidentiality Egress Check (hard-deny exfiltration)
    const forbiddenBits = ctx.conf_mask & ~policy.allowed_egress_conf_mask;
    if (forbiddenBits !== 0) {
      return {
        allowed: false,
        exfiltrationError: `PERMISSION_DENIED: CONFIDENTIALITY_EGRESS_VIOLATION (turn_conf=${ctx.conf_mask}, allowed=${policy.allowed_egress_conf_mask}, tool=${toolId})`,
      };
    }

    // Rule S1: Biba Integrity Gate for EXTERNAL_MUTATION & PRIVILEGED_EXEC
    const requiredRank = IntegrityRank[policy.min_required_integrity] ?? 1;
    const isHighEffect = (EffectRank[policy.effect_class] ?? 1) >= EffectRank[EffectClass.EXTERNAL_MUTATION];

    if (isHighEffect && ctx.integrity_rank < requiredRank) {
      if (params.stepUpTicketId && params.stepUpSignature && params.stepUpSignature.length > 0) {
        const verified = this.verifyStepUpSignature(params.stepUpTicketId, params.stepUpSignature);
        if (verified) return { allowed: true };
      }

      const ticketId = `apr_${crypto.randomBytes(6).toString('hex')}`;
      const payloadDigest = crypto
        .createHash('sha256')
        .update(`${ticketId}|${params.graphId}|${toolId}|${ctx.read_memory_ids.join(',')}`)
        .digest('hex');

      const ticket: PendingApprovalTicket = {
        ticket_id: ticketId,
        graph_id: params.graphId,
        tool_id: toolId,
        caller_plugin_id: params.callerPluginId,
        turn_id: params.turnId,
        reason: `TAINTED_SESSION_STEP_UP_REQUIRED: turn integrity=${RankToIntegrity[ctx.integrity_rank]} < required=${policy.min_required_integrity} for ${toolId} (${policy.effect_class})`,
        taint_lineage: [...ctx.taint_lineage],
        payload_digest: payloadDigest,
        created_at_ms: Date.now(),
        resolved: false,
        approved: false,
      };
      this.tickets.set(ticketId, ticket);
      if (this.db) {
        this.db
          .prepare(
            `INSERT OR REPLACE INTO approval_tickets(
               ticket_id, graph_id, tool_id, caller_plugin_id, turn_id, reason,
               taint_lineage_json, payload_digest, req_json, graph_json, created_at_ms, resolved, approved
             ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, '', '', ?, 0, 0)`,
          )
          .run(
            ticket.ticket_id,
            ticket.graph_id,
            ticket.tool_id,
            ticket.caller_plugin_id,
            ticket.turn_id,
            ticket.reason,
            JSON.stringify(ticket.taint_lineage),
            ticket.payload_digest,
            ticket.created_at_ms,
          );
      }
      return { allowed: false, ticket };
    }

    return { allowed: true };
  }

  /**
   * Helper for local/mobile User Approval UI & CLI to cryptographically sign a step-up grant.
   */
  signStepUpTicket(ticketId: string, approved: boolean): Buffer {
    const ticket = this.tickets.get(ticketId);
    if (!ticket) throw new Error(`Unknown approval ticket: ${ticketId}`);
    const msg = Buffer.from(`${ticket.ticket_id}|${ticket.payload_digest}|${approved ? 'APPROVE' : 'REJECT'}`, 'utf8');
    return crypto.sign(null, msg, this.privateKey);
  }

  verifyStepUpSignature(ticketId: string, signature: Buffer, approved = true): boolean {
    const ticket = this.tickets.get(ticketId);
    if (!ticket) return false;
    const msg = Buffer.from(`${ticket.ticket_id}|${ticket.payload_digest}|${approved ? 'APPROVE' : 'REJECT'}`, 'utf8');
    try {
      return crypto.verify(null, msg, this.publicKey, signature);
    } catch {
      return false;
    }
  }

  resolveTicket(ticketId: string, approved: boolean, signature: Buffer): PendingApprovalTicket {
    const ticket = this.tickets.get(ticketId);
    if (!ticket) {
      const err = new Error(`NOT_FOUND: approval ticket '${ticketId}' does not exist`);
      (err as any).grpcCode = 5;
      throw err;
    }
    if (!this.verifyStepUpSignature(ticketId, signature, approved)) {
      const err = new Error(`PERMISSION_DENIED: invalid Ed25519 signature for ticket '${ticketId}'`);
      (err as any).grpcCode = 7;
      throw err;
    }
    ticket.resolved = true;
    ticket.approved = approved;
    if (this.db) {
      this.db
        .prepare('UPDATE approval_tickets SET resolved = 1, approved = ? WHERE ticket_id = ?')
        .run(approved ? 1 : 0, ticketId);
    }
    if (approved) {
      const ctx = this.turns.get(ticket.turn_id) ?? this.getOrCreateTurn(ticket.turn_id, ticket.caller_plugin_id);
      ctx.integrity_rank = IntegrityRank[IntegrityLevel.USER_VERIFIED];
      ctx.taint_lineage.push(`step_up_approved:${ticketId}`);
    }
    return ticket;
  }
}
