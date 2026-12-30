import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import grpc from '@grpc/grpc-js';
import {
  IntegrityLevel,
  IntegrityRank,
  MemoryTier,
  OutcomeCode,
  RankToIntegrity,
  WireLimits,
  loadPamProto,
} from '@let-them-talk/proto';
import type {
  ArtifactRef,
  ContextSlice,
  MeshAuditEvent,
  NodeOutputEntry,
  NodeProgressEntry,
  OutcomeCodeName,
  PlatformConnectorConfig,
  TaskDispatch,
  TaskGraph,
  TaskNode,
} from '@let-them-talk/proto';
import { ArtifactCasStore } from './cas-store.ts';
import { ConnectorSecretVault } from './connector-secrets.ts';
import { LeaseFenceAndWal } from './lease-fence.ts';
import { SharedMemoryEngine } from './memory-engine.ts';
import { DifcSecurityEngine, isNamespaceAllowed } from './difc-security.ts';
import type { PendingApprovalTicket } from './difc-security.ts';
import { BanditUtilityRouter } from './bandit-router.ts';
import { RuntimeSettingsStore } from './settings-store.ts';
import {
  DeadlockAndYieldBroker,
  computeGraphWaves,
  computeIntentFingerprint,
  decomposeCompoundPrompt,
  validateTaskDag,
} from './dag-yield-broker.ts';

export interface ControlPlaneServerOptions {
  dbPath?: string; // ':memory:' or file path
  casDir?: string;
  settingsFilePath?: string;
  sharedSecret?: string;
  tcpAddress?: string; // e.g., '0.0.0.0:50051' or '127.0.0.1:0'
  udsPath?: string; // e.g., '/tmp/km-dev/control.sock'
  tls?: {
    rootCerts: Buffer;
    keyCertPairs: Array<{ private_key: Buffer; cert_chain: Buffer }>;
    checkClientCertificate?: boolean;
  };
  onWakePlugin?: (pluginId: string, seqNo: number, dispatch: TaskDispatch) => void;
}

interface ActiveStreamRecord {
  plugin_id: string;
  lease_epoch: number;
  call: grpc.ServerDuplexStream<any, any>;
  receive_credits: number;
  heartbeatTimer?: NodeJS.Timeout;
  rotateTimer?: NodeJS.Timeout;
}

interface GraphRunState {
  graph: TaskGraph;
  caller_plugin_id: string;
  caller_turn_id: string;
  status: 'RUNNING' | 'COMPLETED' | 'FAILED';
  started_at_ms: number;
  completedOutputs: Map<string, ArtifactRef>;
  nodeOutputs: Map<string, NodeOutputEntry>;
  waiters: Array<() => void>;
  dispatchedNodes: Set<string>;
  failedPluginsByNode: Map<string, Set<string>>;
  nodeToAttempt: Map<string, string>;
  nodeToPlugin: Map<string, string>;
  nodeStartedAtMs: Map<string, number>;
  nodeCompletedAtMs: Map<string, number>;
  // Maps clarification sub-attempt -> parent suspended attempt
  clarifyWaiters: Map<string, { parentAttemptId: string; parentPluginId: string; continuationRef: ArtifactRef }>;
}

export class ControlPlaneServer {
  db: DatabaseSync;
  settingsStore: RuntimeSettingsStore;
  connectorVault: ConnectorSecretVault;
  cas: ArtifactCasStore;
  leaseWal: LeaseFenceAndWal;
  memory: SharedMemoryEngine;
  security: DifcSecurityEngine;
  router: BanditUtilityRouter;
  broker: DeadlockAndYieldBroker;

  server: grpc.Server;
  activeStreams: Map<string, ActiveStreamRecord>;
  graphs: Map<string, GraphRunState>;
  attemptToMeta: Map<string, { graphId: string; nodeId: string; pluginId: string; pillar: any; isClarification?: boolean }>;
  pendingApprovalGraphs: Map<string, { req: any; graph: TaskGraph }>;
  subgraphWaiters: Map<string, { parentAttemptId: string; parentPluginId: string; continuationRef: ArtifactRef }>;
  watchers: Set<{ filterGraphId: string; call: grpc.ServerWritableStream<any, any> }>;
  auditHistory: MeshAuditEvent[];
  onWakePlugin?: (pluginId: string, seqNo: number, dispatch: TaskDispatch) => void;
  watchdogTimer?: NodeJS.Timeout;

  boundTcpPort: number;
  boundUdsPath: string;
  private options: ControlPlaneServerOptions;

  constructor(options: ControlPlaneServerOptions = {}) {
    this.options = options;
    const dbPath = options.dbPath ?? ':memory:';
    if (dbPath !== ':memory:') {
      fs.mkdirSync(path.dirname(path.resolve(dbPath)), { recursive: true });
    }
    this.db = new DatabaseSync(dbPath);
    this.db.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;');

    this.settingsStore = new RuntimeSettingsStore(this.db, options.settingsFilePath);
    const getSettings = () => this.settingsStore.get();

    const sharedSecret = options.sharedSecret ?? (process.env.PAM_DEFAULT_DEV_SECRET || 'ltt-dev-secret');
    this.connectorVault = new ConnectorSecretVault(this.db, sharedSecret);

    const casDir = options.casDir ?? path.join('/tmp', `km-cas-${crypto.randomBytes(4).toString('hex')}`);
    this.cas = new ArtifactCasStore(casDir, getSettings);
    this.leaseWal = new LeaseFenceAndWal(this.db);
    this.memory = new SharedMemoryEngine(this.db, getSettings);
    this.security = new DifcSecurityEngine(sharedSecret, {
      db: this.db,
      keyDir: dbPath !== ':memory:' ? path.dirname(path.resolve(dbPath)) : undefined,
      getSettings,
      extraSecretLiterals: () => this.connectorVault.getAllPlaintextSecretsForDlp(),
    });
    this.router = new BanditUtilityRouter(getSettings);
    this.broker = new DeadlockAndYieldBroker();

    this.settingsStore.onChange((snap) => {
      this.security.syncToolPolicies();
      this.emitAudit(
        'SETTINGS',
        snap.updated_by || 'admin',
        '',
        `Runtime settings updated (v${snap.revision}, protocol=${snap.settings.routing.protocol})`,
        { version: snap.revision, protocol: snap.settings.routing.protocol },
      );
    });

    this.activeStreams = new Map();
    this.graphs = new Map();
    this.attemptToMeta = new Map();
    this.pendingApprovalGraphs = new Map();
    this.subgraphWaiters = new Map();
    this.watchers = new Set();
    this.auditHistory = [];
    this.onWakePlugin = options.onWakePlugin;
    this.boundTcpPort = 0;
    this.boundUdsPath = '';

    this.watchdogTimer = setInterval(() => this.runDeadlineWatchdog(), 1_000);
    this.watchdogTimer.unref?.();

    this.server = new grpc.Server({
      'grpc.max_receive_message_length': WireLimits.MAX_DATA_FRAME_BYTES,
      'grpc.max_send_message_length': WireLimits.MAX_DATA_FRAME_BYTES,
      'grpc.keepalive_permit_without_calls': 1,
      'grpc.http2.min_ping_interval_without_data_ms': 20_000,
    });

    this.registerServices();
  }

  getResolvedConnectorsForAgent(
    pluginId: string,
  ): Array<PlatformConnectorConfig & { resolved_secrets: Record<string, string> }> {
    const connectors = this.settingsStore.get().connectors || {};
    const out: Array<PlatformConnectorConfig & { resolved_secrets: Record<string, string> }> = [];
    for (const conn of Object.values(connectors)) {
      if (!conn || !conn.enabled) continue;
      const agents = Array.isArray(conn.assigned_agents) ? conn.assigned_agents : [];
      if (!agents.includes('*') && !agents.includes(pluginId)) continue;
      const resolved: Record<string, string> = {};
      for (const [k, ref] of Object.entries(conn.secrets || {})) {
        const val = this.connectorVault.resolveSecretRef(String(ref || ''));
        if (val) resolved[k] = val;
      }
      out.push({
        ...conn,
        resolved_secrets: resolved,
      });
    }
    return out;
  }

  emitAudit(category: string, pluginId: string, graphId: string, summary: string, meta: Record<string, unknown> = {}): void {
    const evt: MeshAuditEvent = {
      ts_ms: Date.now(),
      category,
      plugin_id: pluginId,
      graph_id: graphId,
      summary,
      json_meta: JSON.stringify(meta),
    };
    this.auditHistory.push(evt);
    const limit = this.settingsStore.get().transport.audit_history_limit || 500;
    while (this.auditHistory.length > limit) this.auditHistory.shift();

    for (const w of this.watchers) {
      if (!w.filterGraphId || w.filterGraphId === graphId) {
        try {
          w.call.write(evt);
        } catch {
          this.watchers.delete(w);
        }
      }
    }
  }

  private registerServices(): void {
    const pam = loadPamProto();

    this.server.addService(pam.ControlPlaneService.service, {
      Handshake: (call: any, cb: any) => this.handleHandshake(call, cb),
      OpenControlStream: (call: any) => this.handleOpenControlStream(call),
      SubmitTaskGraph: (call: any, cb: any) => this.handleSubmitTaskGraph(call, cb),
      AwaitTaskGraph: (call: any, cb: any) => this.handleAwaitTaskGraph(call, cb),
      ReportArtifactFeedback: (call: any, cb: any) => this.handleReportArtifactFeedback(call, cb),
    });

    this.server.addService(pam.ArtifactCasService.service, {
      UploadArtifact: (call: any, cb: any) => this.handleUploadArtifact(call, cb),
      DownloadArtifact: (call: any) => this.handleDownloadArtifact(call),
    });

    this.server.addService(pam.MemoryGovernanceService.service, {
      PutMemory: (call: any, cb: any) => this.handlePutMemory(call, cb),
      QueryMemory: (call: any, cb: any) => this.handleQueryMemory(call, cb),
      LinkMemory: (call: any, cb: any) => this.handleLinkMemory(call, cb),
      ResolveMemoryConflict: (call: any, cb: any) => this.handleResolveMemoryConflict(call, cb),
      InspectRoutes: (call: any, cb: any) => this.handleInspectRoutes(call, cb),
      ListApprovalTickets: (call: any, cb: any) => this.handleListApprovalTickets(call, cb),
      GrantStepUpApproval: (call: any, cb: any) => this.handleGrantStepUpApproval(call, cb),
      WatchMeshEvents: (call: any) => this.handleWatchMeshEvents(call),
      GetRuntimeSettings: (call: any, cb: any) => this.handleGetRuntimeSettings(call, cb),
      UpdateRuntimeSettings: (call: any, cb: any) => this.handleUpdateRuntimeSettings(call, cb),
      ResetRuntimeSettings: (call: any, cb: any) => this.handleResetRuntimeSettings(call, cb),
    });
  }

  async start(): Promise<{ tcpPort: number; udsPath: string }> {
    const creds = this.options.tls
      ? grpc.ServerCredentials.createSsl(
          this.options.tls.rootCerts,
          this.options.tls.keyCertPairs,
          this.options.tls.checkClientCertificate ?? false,
        )
      : grpc.ServerCredentials.createInsecure();

    const bindOne = (addr: string): Promise<number> =>
      new Promise((resolve, reject) => {
        this.server.bindAsync(addr, creds, (err, port) => {
          if (err) reject(err);
          else resolve(port);
        });
      });

    if (this.options.tcpAddress) {
      this.boundTcpPort = await bindOne(this.options.tcpAddress);
      this.emitAudit('TRANSPORT', 'pam-core', '', `ControlPlaneServer listening on TCP ${this.options.tcpAddress} (port ${this.boundTcpPort})`);
    }

    if (this.options.udsPath) {
      fs.mkdirSync(path.dirname(this.options.udsPath), { recursive: true });
      if (fs.existsSync(this.options.udsPath)) fs.unlinkSync(this.options.udsPath);
      await bindOne(`unix://${this.options.udsPath}`);
      this.boundUdsPath = this.options.udsPath;
      this.emitAudit('TRANSPORT', 'pam-core', '', `ControlPlaneServer listening on UDS unix://${this.options.udsPath}`);
    }

    if (!this.options.tcpAddress && !this.options.udsPath) {
      this.boundTcpPort = await bindOne('127.0.0.1:0');
    }

    return { tcpPort: this.boundTcpPort, udsPath: this.boundUdsPath };
  }

  async stop(): Promise<void> {
    if (this.watchdogTimer) {
      clearInterval(this.watchdogTimer);
      this.watchdogTimer = undefined;
    }
    for (const state of this.graphs.values()) {
      const waiters = state.waiters.splice(0, state.waiters.length);
      for (const wake of waiters) {
        try {
          wake();
        } catch {
          // ignore
        }
      }
    }
    for (const s of this.activeStreams.values()) {
      if (s.heartbeatTimer) clearInterval(s.heartbeatTimer);
      if (s.rotateTimer) clearTimeout(s.rotateTimer);
      try {
        s.call.end();
      } catch {
        // ignore
      }
    }
    this.activeStreams.clear();
    for (const w of this.watchers) {
      try {
        w.call.end();
      } catch {
        // ignore
      }
    }
    this.watchers.clear();

    await new Promise<void>((resolve) => {
      this.server.tryShutdown(() => {
        this.server.forceShutdown();
        resolve();
      });
    });

    try {
      this.db.close();
    } catch {
      // ignore
    }
    if (this.boundUdsPath && fs.existsSync(this.boundUdsPath)) {
      try {
        fs.unlinkSync(this.boundUdsPath);
      } catch {
        // ignore
      }
    }
  }

  private handleHandshake(call: any, cb: any): void {
    const req = call.request;
    if (req.protocol_version !== WireLimits.PROTOCOL_VERSION) {
      return cb({
        code: grpc.status.FAILED_PRECONDITION,
        message: `ABI mismatch: expected protocol_version=${WireLimits.PROTOCOL_VERSION}, got ${req.protocol_version}`,
      });
    }
    if (!this.security.verifyAuthToken(req.plugin_id, req.auth_token)) {
      return cb({
        code: grpc.status.UNAUTHENTICATED,
        message: `Invalid auth_token for plugin '${req.plugin_id}'`,
      });
    }

    const lease = this.leaseWal.acquireLease(req.plugin_id, req.instance_nonce || 'anon', req.last_acked_seq_no || 0);
    this.security.registerPluginPolicy(
      req.plugin_id,
      req.source_integrity_ceiling || IntegrityLevel.AGENT_INFERRED,
      req.allowed_namespaces || ['global', 'project:*'],
    );
    this.router.registerPlugin({
      pluginId: req.plugin_id,
      supportsYield: Boolean(req.supports_yield),
      maxConcurrency: req.max_concurrency || 2,
      pillars: req.pillars || [],
    });

    // Fence and terminate any previous zombie stream for this plugin_id immediately
    const oldStream = this.activeStreams.get(req.plugin_id);
    if (oldStream && oldStream.lease_epoch < lease.lease_epoch) {
      try {
        oldStream.call.write({
          lease_epoch: oldStream.lease_epoch,
          error: {
            code: 'STALE_LEASE_EPOCH',
            message: `Fenced by new lease_epoch=${lease.lease_epoch}`,
            attempt_id: '',
          },
        });
        oldStream.call.end();
      } catch {
        // ignore
      }
      if (oldStream.heartbeatTimer) clearInterval(oldStream.heartbeatTimer);
      if (oldStream.rotateTimer) clearTimeout(oldStream.rotateTimer);
      this.activeStreams.delete(req.plugin_id);
    }

    this.emitAudit('TRANSPORT', req.plugin_id, '', `Handshake OK (lease_epoch=${lease.lease_epoch}, local_cas=${req.supports_local_cas})`);

    const transportCfg = this.settingsStore.get().transport;
    cb(null, {
      session_id: lease.session_id,
      lease_epoch: lease.lease_epoch,
      server_last_acked_seq_no: lease.last_acked_seq_no,
      local_cas_dir: req.supports_local_cas ? this.cas.casDir : '',
      heartbeat_interval_sec: transportCfg.heartbeat_interval_sec,
      rotate_stream_after_sec: transportCfg.stream_rotate_after_sec,
      public_approval_key_pem: this.security.publicKeyPem,
    });
  }

  private handleOpenControlStream(call: grpc.ServerDuplexStream<any, any>): void {
    let boundPluginId = '';
    let boundEpoch = 0;

    call.on('data', (frame: any) => {
      const transportCfg = this.settingsStore.get().transport;
      const approxSize = Buffer.byteLength(JSON.stringify(frame), 'utf8');
      if (approxSize > transportCfg.max_control_frame_bytes) {
        call.write({
          lease_epoch: frame.lease_epoch || 0,
          error: {
            code: 'FRAME_TOO_LARGE',
            message: `Control frame ${approxSize} bytes exceeds ${transportCfg.max_control_frame_bytes}-byte cap; use ArtifactCasService`,
            attempt_id: '',
          },
        });
        return;
      }

      const pluginId = frame.plugin_id;
      const epoch = Number(frame.lease_epoch || 0);
      if (!pluginId || !this.leaseWal.isEpochValid(pluginId, epoch)) {
        call.write({
          lease_epoch: epoch,
          error: {
            code: 'STALE_LEASE_EPOCH',
            message: `Rejected frame for '${pluginId}': epoch=${epoch} is stale (active=${this.leaseWal.getActiveEpoch(pluginId)})`,
            attempt_id: '',
          },
        });
        call.end();
        return;
      }

      if (!boundPluginId) {
        boundPluginId = pluginId;
        boundEpoch = epoch;
        const rec: ActiveStreamRecord = {
          plugin_id: pluginId,
          lease_epoch: epoch,
          call,
          receive_credits: transportCfg.default_receive_credits || 8,
        };
        // Application DATA-frame heartbeat preventing proxy idle kill & ENHANCE_YOUR_CALM
        let tick = 0;
        rec.heartbeatTimer = setInterval(() => {
          tick += 1;
          try {
            call.write({
              lease_epoch: epoch,
              heartbeat: { tick, acked_seq_no: 0, active_slots: 0 },
            });
          } catch {
            // ignore
          }
        }, transportCfg.heartbeat_interval_sec * 1000);
        rec.heartbeatTimer.unref?.();

        // Proactive graceful stream rotation
        rec.rotateTimer = setTimeout(() => {
          try {
            call.write({
              lease_epoch: epoch,
              rotate: { drain_after_seq_no: 0, grace_ms: 10_000 },
            });
          } catch {
            // ignore
          }
        }, transportCfg.stream_rotate_after_sec * 1000);
        rec.rotateTimer.unref?.();

        const prev = this.activeStreams.get(pluginId);
        if (prev && prev.call !== call) {
          if (prev.heartbeatTimer) clearInterval(prev.heartbeatTimer);
          if (prev.rotateTimer) clearTimeout(prev.rotateTimer);
        }
        this.activeStreams.set(pluginId, rec);
        this.router.setOnline(pluginId, true);
        this.flushPendingWal(pluginId);
      }

      if (frame.ack) {
        this.leaseWal.ackUpTo(pluginId, frame.ack.acked_seq_no);
        const rec = this.activeStreams.get(pluginId);
        if (rec && frame.ack.receive_credits > 0) {
          rec.receive_credits = frame.ack.receive_credits;
          this.flushPendingWal(pluginId);
        }
      } else if (frame.heartbeat) {
        if (frame.heartbeat.acked_seq_no > 0) {
          this.leaseWal.ackUpTo(pluginId, frame.heartbeat.acked_seq_no);
        }
      } else if (frame.progress) {
        this.emitAudit(
          'DAG',
          pluginId,
          this.attemptToMeta.get(frame.progress.attempt_id)?.graphId ?? '',
          `Progress [${frame.progress.stage}]: ${frame.progress.detail}`,
        );
      } else if (frame.yield) {
        this.handleTaskYield(pluginId, frame.yield);
      } else if (frame.complete) {
        this.handleTaskComplete(pluginId, frame.complete);
      }
    });

    const cleanup = () => {
      if (boundPluginId) {
        const cur = this.activeStreams.get(boundPluginId);
        if (cur && cur.call === call) {
          if (cur.heartbeatTimer) clearInterval(cur.heartbeatTimer);
          if (cur.rotateTimer) clearTimeout(cur.rotateTimer);
          this.activeStreams.delete(boundPluginId);
          this.router.setOnline(boundPluginId, false);
          this.emitAudit('TRANSPORT', boundPluginId, '', `Plugin stream closed (epoch=${boundEpoch})`);
        }
      }
    };

    call.on('end', () => {
      cleanup();
      call.end();
    });
    call.on('error', cleanup);
    call.on('cancelled', cleanup);
  }

  private flushPendingWal(pluginId: string): void {
    const streamRec = this.activeStreams.get(pluginId);
    if (!streamRec) return;
    const pending = this.leaseWal.getPendingOutbound(pluginId, Math.max(1, streamRec.receive_credits));
    for (const row of pending) {
      const parsed = JSON.parse(row.frame_json);
      if (row.frame_type === 'dispatch') {
        parsed.seq_no = row.seq_no;
        streamRec.call.write({ lease_epoch: streamRec.lease_epoch, dispatch: parsed });
      } else if (row.frame_type === 'resume') {
        parsed.seq_no = row.seq_no;
        streamRec.call.write({ lease_epoch: streamRec.lease_epoch, resume: parsed });
      }
    }
  }

  private handleSubmitTaskGraph(call: any, cb: any): void {
    const req = call.request;
    const callerPlugin = req.caller_plugin_id || 'user-cli';
    const callerTurnId = req.caller_turn_id || `turn_${crypto.randomBytes(5).toString('hex')}`;

    const dagCfg = this.settingsStore.get().dag;
    let graph: TaskGraph;
    if (req.compound) {
      graph = decomposeCompoundPrompt(req.compound, dagCfg, this.settingsStore.get().connectors);
    } else if (req.graph) {
      graph = req.graph;
      if (!graph.graph_id) graph.graph_id = `grp_${crypto.randomBytes(6).toString('hex')}`;
    } else {
      return cb({ code: grpc.status.INVALID_ARGUMENT, message: 'SubmitTaskGraph requires graph or compound' });
    }

    const validation = validateTaskDag(graph, dagCfg.max_dag_nodes);
    if (!validation.valid) {
      return cb({ code: grpc.status.INVALID_ARGUMENT, message: validation.error });
    }

    const graphNs = graph.namespace || 'global';
    if (callerPlugin && this.security.pluginNamespaces.has(callerPlugin)) {
      try {
        this.security.assertNamespaceAllowed(callerPlugin, graphNs);
      } catch (err: any) {
        return cb({ code: grpc.status.PERMISSION_DENIED, message: err.message });
      }
    }

    // Connected-subset feasibility check & DIFC Sink Gate on every node
    const unsatisfied: string[] = [];
    const plannedNodes: string[] = [];
    const plannedByNode = new Map<string, string>();

    for (const node of graph.nodes) {
      // DLP scrub node instruction before dispatch
      const { cleanText, redactedCount } = this.security.scrub(node.instruction || '');
      if (redactedCount > 0) {
        node.instruction = cleanText;
        this.emitAudit('DIFC', callerPlugin, graph.graph_id, `DLP redacted ${redactedCount} secret(s) in node ${node.node_id}`);
      }

      // DIFC Sink Check (Server-owned EffectClass + Biba Integrity + Bell-LaPadula Confidentiality)
      const sinkCheck = this.security.evaluateSinkExecution({
        graphId: graph.graph_id,
        toolId: node.target_tool_id || 'mesh.read_only',
        callerPluginId: callerPlugin,
        turnId: callerTurnId,
        stepUpTicketId: req.step_up_ticket_id,
        stepUpSignature: req.step_up_signature,
      });

      if (sinkCheck.exfiltrationError) {
        this.emitAudit('DIFC', callerPlugin, graph.graph_id, sinkCheck.exfiltrationError);
        return cb({ code: grpc.status.PERMISSION_DENIED, message: sinkCheck.exfiltrationError });
      }

      if (!sinkCheck.allowed && sinkCheck.ticket) {
        this.pendingApprovalGraphs.set(sinkCheck.ticket.ticket_id, { req, graph });
        this.security.savePendingGraph(sinkCheck.ticket.ticket_id, req, graph);
        this.emitAudit('APPROVAL', callerPlugin, graph.graph_id, sinkCheck.ticket.reason, {
          ticket_id: sinkCheck.ticket.ticket_id,
          taint_lineage: sinkCheck.ticket.taint_lineage,
        });
        return cb(null, {
          graph_id: graph.graph_id,
          unsatisfied_pillars: [],
          approval_ticket_id: sinkCheck.ticket.ticket_id,
          approval_reason: sinkCheck.ticket.reason,
          planned_nodes: [],
          waves: [],
        });
      }

      const candidate = this.resolveNodeCandidate(node, undefined, graphNs);
      if (!candidate) {
        unsatisfied.push(`${node.node_id}:${node.pillar}`);
      } else {
        plannedNodes.push(`${node.node_id}->${candidate.plugin_id}`);
        plannedByNode.set(node.node_id, candidate.plugin_id);
      }
    }

    const waves = computeGraphWaves(graph).map(
      (layer, idx) =>
        `Wave ${idx + 1}: ${layer.map((id) => `${id}->${plannedByNode.get(id) ?? 'unassigned'}`).join(', ')}`,
    );

    if (unsatisfied.length > 0) {
      return cb(null, {
        graph_id: graph.graph_id,
        unsatisfied_pillars: unsatisfied,
        approval_ticket_id: '',
        approval_reason: '',
        planned_nodes: plannedNodes,
        waves,
      });
    }

    this.startGraphExecution(graph, callerPlugin, callerTurnId);

    cb(null, {
      graph_id: graph.graph_id,
      unsatisfied_pillars: [],
      approval_ticket_id: '',
      approval_reason: '',
      planned_nodes: plannedNodes,
      waves,
    });
  }

  private resolveNodeCandidate(node: TaskNode, excludePlugins?: Set<string>, namespace = 'global') {
    const allowOffline = this.settingsStore.get().routing.allow_offline_wal_queueing;
    const effectiveExclude = new Set<string>(excludePlugins ?? []);
    if (namespace) {
      for (const [pid, allowed] of this.security.pluginNamespaces.entries()) {
        if (!isNamespaceAllowed(namespace, allowed)) {
          effectiveExclude.add(pid);
        }
      }
    }
    let candidate = this.router.selectBest({
      pillar: node.pillar,
      reqFeatures: node.req_features,
      optFeatures: node.opt_features,
      explicitPluginId: node.explicit_plugin_id || undefined,
      excludePlugins: effectiveExclude,
      allowOffline,
    });

    // Never silently fall back to a different plugin when the caller explicitly pinned a target plugin
    if (!candidate && !node.explicit_plugin_id && node.fallbacks && node.fallbacks.length > 0) {
      for (const fb of node.fallbacks) {
        candidate = this.router.selectBest({
          pillar: fb,
          reqFeatures: 0,
          optFeatures: node.opt_features,
          excludePlugins: effectiveExclude,
          allowOffline,
        });
        if (candidate) break;
      }
    }
    return candidate;
  }

  buildNodeStates(state: GraphRunState): NodeProgressEntry[] {
    const now = Date.now();
    return state.graph.nodes.map((node) => {
      const out = state.nodeOutputs.get(node.node_id);
      const pluginId = out?.plugin_id || state.nodeToPlugin.get(node.node_id) || node.explicit_plugin_id || '';
      const started = state.nodeStartedAtMs.get(node.node_id);
      const completed = state.nodeCompletedAtMs.get(node.node_id);
      if (out) {
        const ok = out.outcome === OutcomeCode.SUCCEEDED || out.outcome === OutcomeCode.PARTIAL;
        return {
          node_id: node.node_id,
          pillar: String(node.pillar),
          plugin_id: pluginId,
          state: ok ? 'COMPLETED' : 'FAILED',
          elapsed_ms: started ? Math.max(0, (completed ?? now) - started) : 0,
          outcome: String(out.outcome),
        };
      }
      if (state.dispatchedNodes.has(node.node_id)) {
        return {
          node_id: node.node_id,
          pillar: String(node.pillar),
          plugin_id: pluginId,
          state: 'DISPATCHED',
          elapsed_ms: started ? Math.max(0, now - started) : 0,
          outcome: '',
        };
      }
      return {
        node_id: node.node_id,
        pillar: String(node.pillar),
        plugin_id: pluginId,
        state: 'QUEUED',
        elapsed_ms: 0,
        outcome: '',
      };
    });
  }

  private handleAwaitTaskGraph(call: any, cb: any): void {
    const req = call.request;
    const graphId = req.graph_id || '';
    const state = this.graphs.get(graphId);
    if (!state) {
      return cb(null, {
        graph_id: graphId,
        completed: false,
        status: 'NOT_FOUND',
        outputs: [],
        node_states: [],
      });
    }

    const respond = () => {
      cb(null, {
        graph_id: graphId,
        completed: state.status !== 'RUNNING',
        status: state.status,
        outputs: Array.from(state.nodeOutputs.values()),
        node_states: this.buildNodeStates(state),
      });
    };

    if (state.status !== 'RUNNING') {
      return respond();
    }

    const rawTimeout = req.timeout_ms;
    const timeoutMs =
      rawTimeout !== undefined && rawTimeout !== null && Number(rawTimeout) <= 0
        ? 0
        : Math.min(Number(rawTimeout) || 30_000, 120_000);
    if (timeoutMs === 0) {
      return respond();
    }
    let settled = false;

    const onDone = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      respond();
    };

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      const idx = state.waiters.indexOf(onDone);
      if (idx >= 0) state.waiters.splice(idx, 1);
      respond();
    }, timeoutMs);
    timer.unref?.();

    state.waiters.push(onDone);
  }

  private startGraphExecution(graph: TaskGraph, callerPluginId: string, callerTurnId: string): void {
    const state: GraphRunState = {
      graph,
      caller_plugin_id: callerPluginId,
      caller_turn_id: callerTurnId,
      status: 'RUNNING',
      started_at_ms: Date.now(),
      completedOutputs: new Map(),
      nodeOutputs: new Map(),
      waiters: [],
      dispatchedNodes: new Set(),
      failedPluginsByNode: new Map(),
      nodeToAttempt: new Map(),
      nodeToPlugin: new Map(),
      nodeStartedAtMs: new Map(),
      nodeCompletedAtMs: new Map(),
      clarifyWaiters: new Map(),
    };
    this.graphs.set(graph.graph_id, state);
    this.emitAudit('DAG', callerPluginId, graph.graph_id, `Started TaskGraph (${graph.nodes.length} nodes)`);
    this.scheduleReadyNodes(state);
  }

  private checkAndFinalizeGraph(state: GraphRunState): void {
    if (state.status !== 'RUNNING') return;
    const allTerminal = state.graph.nodes.every((n) => state.nodeOutputs.has(n.node_id));
    if (!allTerminal) return;

    const hasFailure = Array.from(state.nodeOutputs.values()).some(
      (o) => o.outcome !== OutcomeCode.SUCCEEDED && o.outcome !== OutcomeCode.PARTIAL,
    );
    state.status = hasFailure ? 'FAILED' : 'COMPLETED';

    this.emitAudit(
      'DAG',
      state.caller_plugin_id,
      state.graph.graph_id,
      `TaskGraph finalized (${state.status}, ${state.nodeOutputs.size}/${state.graph.nodes.length} outputs)`,
    );

    const waiters = state.waiters.splice(0, state.waiters.length);
    for (const wake of waiters) {
      try {
        wake();
      } catch {
        // ignore
      }
    }

    const subWaiter = this.subgraphWaiters.get(state.graph.graph_id);
    if (subWaiter) {
      this.subgraphWaiters.delete(state.graph.graph_id);
      const parentAttempt = this.broker.getAttempt(subWaiter.parentAttemptId);
      const newDeadline = Date.now() + 60_000;
      if (parentAttempt) {
        if (parentAttempt.waiting_on_plugin) {
          this.broker.removeWaitEdge(parentAttempt.plugin_id, parentAttempt.waiting_on_plugin);
          parentAttempt.waiting_on_plugin = undefined;
        }
        if (!parentAttempt.slot_held) {
          parentAttempt.slot_held = true;
          this.router.incrementInflight(subWaiter.parentPluginId);
        }
        parentAttempt.deadline_unix_ms = newDeadline;
      }

      const resolvedInputs: ContextSlice[] = [];
      for (const entry of state.nodeOutputs.values()) {
        if (entry.artifact) {
          resolvedInputs.push({
            artifact: entry.artifact,
            role: `subgraph:${entry.node_id}`,
            selector: '',
          });
        }
      }

      const resumePayload = {
        seq_no: 0,
        attempt_id: subWaiter.parentAttemptId,
        continuation_state: subWaiter.continuationRef,
        resolved_inputs: resolvedInputs,
        remaining_clarify_rounds: Math.max(0, parentAttempt?.remaining_clarify_rounds ?? 1),
        deadline_unix_ms: newDeadline,
      };

      this.leaseWal.enqueueOutbound(
        subWaiter.parentPluginId,
        `resume:${subWaiter.parentAttemptId}:subgraph:${state.graph.graph_id}`,
        'resume',
        resumePayload,
      );
      this.emitAudit(
        'DAG',
        subWaiter.parentPluginId,
        state.graph.graph_id,
        `TaskResume (subgraph join): delivered ${resolvedInputs.length} child output(s) from ${state.graph.graph_id} -> ${subWaiter.parentPluginId}`,
      );
      this.flushPendingWal(subWaiter.parentPluginId);
    }
  }

  private failoverOrFailNode(
    state: GraphRunState,
    nodeId: string,
    failedPluginId: string,
    outcome: OutcomeCodeName,
  ): void {
    const node = state.graph.nodes.find((n) => n.node_id === nodeId);
    if (!node) return;

    if (!state.failedPluginsByNode.has(nodeId)) {
      state.failedPluginsByNode.set(nodeId, new Set());
    }
    const excluded = state.failedPluginsByNode.get(nodeId)!;
    excluded.add(failedPluginId);

    if (node.explicit_plugin_id && excluded.has(node.explicit_plugin_id)) {
      node.explicit_plugin_id = '';
    }

    const fallback = this.resolveNodeCandidate(node, excluded, state.graph.namespace || 'global');
    if (fallback) {
      this.emitAudit(
        'ROUTER',
        failedPluginId,
        state.graph.graph_id,
        `Failover node '${nodeId}': ${failedPluginId} (${outcome}) -> ${fallback.plugin_id}`,
      );
      state.dispatchedNodes.delete(node.node_id);
      node.explicit_plugin_id = fallback.plugin_id;
      this.scheduleReadyNodes(state);
      return;
    }

    state.nodeCompletedAtMs.set(nodeId, Date.now());
    state.nodeOutputs.set(nodeId, {
      node_id: nodeId,
      plugin_id: failedPluginId,
      pillar: node.pillar,
      outcome,
    });
    this.emitAudit(
      'DAG',
      failedPluginId,
      state.graph.graph_id,
      `Node '${nodeId}' failed (${outcome}); no healthy fallback plugin available`,
    );

    const edges = state.graph.edges ?? [];
    const queue = [nodeId];
    while (queue.length > 0) {
      const cur = queue.shift()!;
      for (const e of edges) {
        if (e.from_node === cur && !state.nodeOutputs.has(e.to_node) && !state.dispatchedNodes.has(e.to_node)) {
          const downstream = state.graph.nodes.find((n) => n.node_id === e.to_node);
          if (downstream) {
            state.dispatchedNodes.add(downstream.node_id);
            state.nodeOutputs.set(downstream.node_id, {
              node_id: downstream.node_id,
              plugin_id: '',
              pillar: downstream.pillar,
              outcome,
            });
            queue.push(downstream.node_id);
          }
        }
      }
    }

    this.checkAndFinalizeGraph(state);
  }

  private runDeadlineWatchdog(): void {
    const now = Date.now();
    for (const attempt of Array.from(this.broker.attempts.values())) {
      if (!attempt.slot_held) continue;
      if (!attempt.deadline_unix_ms || now <= attempt.deadline_unix_ms) continue;

      const stream = this.activeStreams.get(attempt.plugin_id);
      if (stream) {
        try {
          stream.call.write({
            lease_epoch: stream.lease_epoch,
            cancel: {
              attempt_id: attempt.attempt_id,
              reason: `DEADLINE_EXCEEDED (deadline=${attempt.deadline_unix_ms}, now=${now})`,
            },
          });
        } catch {
          // ignore write error on closing stream
        }
      }

      this.broker.completeAttempt(attempt.attempt_id);
      this.router.decrementInflight(attempt.plugin_id);

      const elapsedMs = Math.max(1, now - attempt.started_at_ms);
      this.router.recordOutcome(
        attempt.plugin_id,
        attempt.pillar,
        OutcomeCode.DEADLINE_EXCEEDED,
        elapsedMs,
      );

      this.emitAudit(
        'ROUTER',
        attempt.plugin_id,
        attempt.graph_id,
        `Deadline watchdog expired attempt '${attempt.attempt_id}' on ${attempt.plugin_id} after ${elapsedMs}ms; triggering failover`,
      );

      const state = this.graphs.get(attempt.graph_id);
      if (state) {
        this.failoverOrFailNode(state, attempt.node_id, attempt.plugin_id, OutcomeCode.DEADLINE_EXCEEDED);
      }
    }
  }

  private scheduleReadyNodes(state: GraphRunState): void {
    const edges = state.graph.edges ?? [];
    for (const node of state.graph.nodes) {
      if (state.dispatchedNodes.has(node.node_id)) continue;
      const deps = edges.filter((e) => e.to_node === node.node_id);
      const allDepsDone = deps.every((d) => state.completedOutputs.has(d.from_node));
      if (!allDepsDone) continue;

      const candidate = this.resolveNodeCandidate(node, state.failedPluginsByNode.get(node.node_id), state.graph.namespace || 'global');
      if (!candidate) continue;

      state.dispatchedNodes.add(node.node_id);
      state.nodeToPlugin.set(node.node_id, candidate.plugin_id);
      if (!state.nodeStartedAtMs.has(node.node_id)) {
        state.nodeStartedAtMs.set(node.node_id, Date.now());
      }

      const attemptId = `att_${node.node_id}_${crypto.randomBytes(4).toString('hex')}`;
      const turnId = `turn_${attemptId}`;
      state.nodeToAttempt.set(node.node_id, attemptId);

      // Assemble scoped ContextSlices from upstream DependencyEdges + static_inputs
      const inputs: ContextSlice[] = [...(node.static_inputs ?? [])];
      for (const dep of deps) {
        const ref = state.completedOutputs.get(dep.from_node);
        if (ref) {
          inputs.push({ artifact: ref, selector: dep.selector || '', role: dep.role || dep.from_node });
        }
      }

      // Auto-inject clean Canonical memories (min_integrity >= AGENT_INFERRED)
      const ns = state.graph.namespace || 'global';
      const memories = this.memory.queryMemory({
        namespace: ns,
        ftsQuery: node.instruction,
        tiers: [MemoryTier.CANONICAL],
        minIntegrity: IntegrityLevel.AGENT_INFERRED,
        limit: 5,
      });

      const callerTurn = this.security.getOrCreateTurn(state.caller_turn_id, state.caller_plugin_id);
      const inheritedIntegrity = RankToIntegrity[callerTurn.integrity_rank] ?? IntegrityLevel.AGENT_INFERRED;
      this.security.getOrCreateTurn(turnId, candidate.plugin_id, inheritedIntegrity, callerTurn.conf_mask);

      const dagCfg = this.settingsStore.get().dag;
      const perNodeMs = Math.max(dagCfg.default_deadline_ms || 120_000, 180_000);
      const isFailover = (state.failedPluginsByNode.get(node.node_id)?.size ?? 0) > 0;
      const explicitGraphDeadline = Number(state.graph.deadline_unix_ms || 0);
      const attemptDeadline =
        explicitGraphDeadline > 0
          ? isFailover && explicitGraphDeadline <= Date.now()
            ? Date.now() + Math.min(perNodeMs, 30_000)
            : explicitGraphDeadline
          : Date.now() + perNodeMs;
      const intentFp = computeIntentFingerprint(node.instruction, inputs);
      const dispatch: TaskDispatch = {
        seq_no: 0,
        graph_id: state.graph.graph_id,
        node_id: node.node_id,
        attempt_id: attemptId,
        turn_id: turnId,
        pillar: node.pillar,
        instruction: node.instruction,
        namespace: ns,
        inputs,
        memories,
        call_stack: [{ plugin_id: candidate.plugin_id, pillar: node.pillar, intent_fingerprint: intentFp }],
        inherited_integrity: inheritedIntegrity,
        inherited_conf_mask: callerTurn.conf_mask,
        remaining_hops: state.graph.max_hops || dagCfg.default_max_hops,
        remaining_clarify_rounds: dagCfg.default_clarify_rounds,
        deadline_unix_ms: attemptDeadline,
        target_tool_id: node.target_tool_id || 'mesh.read_only',
      };

      this.attemptToMeta.set(attemptId, {
        graphId: state.graph.graph_id,
        nodeId: node.node_id,
        pluginId: candidate.plugin_id,
        pillar: node.pillar,
      });
      this.broker.registerAttempt({
        attempt_id: attemptId,
        graph_id: state.graph.graph_id,
        node_id: node.node_id,
        plugin_id: candidate.plugin_id,
        pillar: node.pillar,
        turn_id: turnId,
        slot_held: true,
        remaining_clarify_rounds: dagCfg.default_clarify_rounds,
        started_at_ms: Date.now(),
        deadline_unix_ms: dispatch.deadline_unix_ms,
      });
      this.router.incrementInflight(candidate.plugin_id);

      const { seqNo } = this.leaseWal.enqueueOutbound(
        candidate.plugin_id,
        `dispatch:${attemptId}`,
        'dispatch',
        dispatch as unknown as Record<string, unknown>,
      );
      dispatch.seq_no = seqNo;

      this.emitAudit('ROUTER', candidate.plugin_id, state.graph.graph_id, `Dispatched node '${node.node_id}' (${node.pillar}) -> ${candidate.plugin_id}`, {
        utility_score: candidate.utility_score,
        online: candidate.online,
      });

      if (this.activeStreams.has(candidate.plugin_id)) {
        this.flushPendingWal(candidate.plugin_id);
      }
      if (this.onWakePlugin) {
        this.onWakePlugin(candidate.plugin_id, seqNo, dispatch);
      }
    }
  }

  private handleTaskYield(pluginId: string, yld: any): void {
    const attempt = this.broker.getAttempt(yld.attempt_id);
    if (!attempt) return;
    const state = this.graphs.get(attempt.graph_id);
    if (!state) return;

    if (yld.slot_released && attempt.slot_held) {
      attempt.slot_held = false;
      this.router.decrementInflight(pluginId);
    }

    if (yld.clarify) {
      const q = yld.clarify;
      let targetPluginId = q.target_plugin_id || '';
      if (!targetPluginId && q.target_node_id && state.nodeToPlugin.has(q.target_node_id)) {
        targetPluginId = state.nodeToPlugin.get(q.target_node_id)!;
      }
      if (!targetPluginId && q.target_pillar) {
        const cand = this.router.selectBest({
          pillar: q.target_pillar,
          depth: 1,
          excludePlugins: new Set([pluginId]),
          allowOffline: this.settingsStore.get().routing.allow_offline_wal_queueing,
        });
        targetPluginId = cand?.plugin_id ?? '';
      }

      if (!targetPluginId) return;

      // Global Wait-For Graph deadlock check for non-yielding plugins
      if (!yld.slot_released) {
        if (this.broker.wouldCauseDeadlock(pluginId, targetPluginId)) {
          this.emitAudit('DAG', pluginId, attempt.graph_id, `DEADLOCK_PREVENTED: blocked cyclic wait ${pluginId} -> ${targetPluginId}`);
          const s = this.activeStreams.get(pluginId);
          s?.call.write({
            lease_epoch: s.lease_epoch,
            error: {
              code: 'DEADLOCK_PREVENTED',
              message: `Wait-For Graph cycle detected between ${pluginId} and ${targetPluginId}`,
              attempt_id: attempt.attempt_id,
            },
          });
          return;
        }
        attempt.waiting_on_plugin = targetPluginId;
        this.broker.addWaitEdge(pluginId, targetPluginId);
      }

      const clarifyAttemptId = `clr_${crypto.randomBytes(4).toString('hex')}`;
      state.clarifyWaiters.set(clarifyAttemptId, {
        parentAttemptId: attempt.attempt_id,
        parentPluginId: pluginId,
        continuationRef: yld.continuation_state,
      });

      this.attemptToMeta.set(clarifyAttemptId, {
        graphId: attempt.graph_id,
        nodeId: `clarify:${attempt.node_id}`,
        pluginId: targetPluginId,
        pillar: q.target_pillar || attempt.pillar,
        isClarification: true,
      });

      const dispatch: TaskDispatch = {
        seq_no: 0,
        graph_id: attempt.graph_id,
        node_id: `clarify:${attempt.node_id}`,
        attempt_id: clarifyAttemptId,
        turn_id: `turn_${clarifyAttemptId}`,
        pillar: q.target_pillar || attempt.pillar,
        instruction: `[CLARIFICATION from ${pluginId}]: ${q.question}`,
        namespace: state.graph.namespace || 'global',
        inputs: [],
        memories: [],
        call_stack: [],
        inherited_integrity: IntegrityLevel.AGENT_INFERRED,
        inherited_conf_mask: 0,
        remaining_hops: 2,
        remaining_clarify_rounds: Math.max(0, attempt.remaining_clarify_rounds - 1),
        deadline_unix_ms: Date.now() + 60_000,
        target_tool_id: 'mesh.read_only',
      };

      this.leaseWal.enqueueOutbound(
        targetPluginId,
        `clarify:${clarifyAttemptId}`,
        'dispatch',
        dispatch as unknown as Record<string, unknown>,
      );
      this.emitAudit('DAG', pluginId, attempt.graph_id, `TaskYield (${yld.slot_released ? 'slot released' : 'blocking'}): ${pluginId} -> ${targetPluginId}: "${q.question}"`);
      this.flushPendingWal(targetPluginId);
    } else if (yld.subgraph) {
      const childGraph: TaskGraph = yld.subgraph;
      if (!childGraph.graph_id) {
        childGraph.graph_id = `sub_${crypto.randomBytes(6).toString('hex')}`;
      }
      if (!childGraph.namespace) {
        childGraph.namespace = state.graph.namespace || 'global';
      }
      if (!childGraph.deadline_unix_ms) {
        childGraph.deadline_unix_ms = Date.now() + 60_000;
      }

      const validation = validateTaskDag(childGraph, this.settingsStore.get().dag.max_dag_nodes);
      if (!validation.valid) {
        const s = this.activeStreams.get(pluginId);
        s?.call.write({
          lease_epoch: s.lease_epoch,
          error: {
            code: 'INVALID_SUBGRAPH',
            message: validation.error || 'Invalid TaskYield.subgraph DAG',
            attempt_id: attempt.attempt_id,
          },
        });
        return;
      }

      this.subgraphWaiters.set(childGraph.graph_id, {
        parentAttemptId: attempt.attempt_id,
        parentPluginId: pluginId,
        continuationRef: yld.continuation_state,
      });

      this.emitAudit(
        'DAG',
        pluginId,
        attempt.graph_id,
        `TaskYield.subgraph fork: ${pluginId} spawned child graph '${childGraph.graph_id}' (${childGraph.nodes.length} nodes)`,
      );

      this.startGraphExecution(childGraph, pluginId, attempt.turn_id);
    }
  }

  private handleTaskComplete(pluginId: string, done: any): void {
    const meta = this.attemptToMeta.get(done.attempt_id);
    if (!meta || meta.pluginId !== pluginId) return;

    const state = this.graphs.get(meta.graphId);
    if (!state) return;

    // If this was a bidirectional clarification sub-attempt, resume the suspended caller!
    if (meta.isClarification) {
      const waiter = state.clarifyWaiters.get(done.attempt_id);
      if (waiter) {
        state.clarifyWaiters.delete(done.attempt_id);
        const parentAttempt = this.broker.getAttempt(waiter.parentAttemptId);
        if (parentAttempt) {
          if (parentAttempt.waiting_on_plugin) {
            this.broker.removeWaitEdge(parentAttempt.plugin_id, parentAttempt.waiting_on_plugin);
            parentAttempt.waiting_on_plugin = undefined;
          }
          if (!parentAttempt.slot_held) {
            parentAttempt.slot_held = true;
            this.router.incrementInflight(waiter.parentPluginId);
          }
          parentAttempt.deadline_unix_ms = Date.now() + 60_000;
        }

        const resumePayload = {
          seq_no: 0,
          attempt_id: waiter.parentAttemptId,
          continuation_state: waiter.continuationRef,
          resolved_inputs: done.output ? [{ artifact: done.output, role: 'clarification_answer', selector: '' }] : [],
          remaining_clarify_rounds: Math.max(0, (parentAttempt?.remaining_clarify_rounds ?? 1) - 1),
          deadline_unix_ms: parentAttempt?.deadline_unix_ms ?? Date.now() + 60_000,
        };
        this.leaseWal.enqueueOutbound(
          waiter.parentPluginId,
          `resume:${waiter.parentAttemptId}:${done.attempt_id}`,
          'resume',
          resumePayload,
        );
        this.emitAudit('DAG', pluginId, meta.graphId, `TaskResume: delivered clarification answer from ${pluginId} -> ${waiter.parentPluginId}`);
        this.flushPendingWal(waiter.parentPluginId);
      }
      return;
    }

    const finishedAttempt = this.broker.completeAttempt(done.attempt_id);
    if (!finishedAttempt) return;
    if (finishedAttempt.slot_held) {
      this.router.decrementInflight(pluginId);
    }

    this.router.recordOutcome(
      pluginId,
      meta.pillar,
      done.outcome || OutcomeCode.SUCCEEDED,
      done.compute_ms || 100,
    );

    if (done.outcome === OutcomeCode.SUCCEEDED || done.outcome === OutcomeCode.PARTIAL) {
      if (done.output) {
        state.completedOutputs.set(meta.nodeId, done.output);
      }
      state.nodeCompletedAtMs.set(meta.nodeId, Date.now());
      state.nodeOutputs.set(meta.nodeId, {
        node_id: meta.nodeId,
        plugin_id: pluginId,
        pillar: meta.pillar,
        outcome: done.outcome || OutcomeCode.SUCCEEDED,
        artifact: done.output || undefined,
      });
      this.emitAudit('DAG', pluginId, meta.graphId, `Node '${meta.nodeId}' completed (${done.outcome}) by ${pluginId}`);
      this.scheduleReadyNodes(state);
      this.checkAndFinalizeGraph(state);
    } else {
      this.emitAudit('ROUTER', pluginId, meta.graphId, `Node '${meta.nodeId}' failed (${done.outcome}) on ${pluginId}; attempting failover`);
      this.failoverOrFailNode(state, meta.nodeId, pluginId, done.outcome || OutcomeCode.REFUSED_CAPABILITY);
    }
  }

  private handleReportArtifactFeedback(call: any, cb: any): void {
    const req = call.request;
    const meta = this.attemptToMeta.get(req.producer_attempt_id);
    if (!meta) {
      return cb({ code: grpc.status.NOT_FOUND, message: `Unknown producer_attempt_id '${req.producer_attempt_id}'` });
    }
    this.router.recordConsumerFeedback(meta.pluginId, meta.pillar, Boolean(req.accepted));
    this.emitAudit(
      'ROUTER',
      req.reporter_plugin_id || 'consumer',
      meta.graphId,
      `ArtifactFeedback (${req.accepted ? 'ACK' : 'NACK'}) for ${meta.pluginId}/${meta.pillar}: ${req.reason}`,
    );
    cb(null, { ok: true, message: 'Feedback applied to Beta posterior' });
  }

  private handleUploadArtifact(call: grpc.ServerReadableStream<any, any>, cb: any): void {
    const chunks: Buffer[] = [];
    let mimeType = 'application/octet-stream';
    let synopsis = '';
    let expectedSha = '';

    call.on('data', (chunk: any) => {
      if (chunk.mime_type) mimeType = chunk.mime_type;
      if (chunk.synopsis) synopsis = chunk.synopsis;
      if (chunk.sha256_hex) expectedSha = chunk.sha256_hex;
      if (chunk.data) chunks.push(Buffer.isBuffer(chunk.data) ? chunk.data : Buffer.from(chunk.data));
    });

    call.on('end', () => {
      try {
        const ref = this.cas.put({
          data: Buffer.concat(chunks),
          mimeType,
          synopsis,
          expectedSha256: expectedSha || undefined,
        });
        cb(null, ref);
      } catch (err: any) {
        cb({ code: grpc.status.INVALID_ARGUMENT, message: err.message });
      }
    });
  }

  private handleDownloadArtifact(call: grpc.ServerWritableStream<any, any>): void {
    try {
      const req = call.request;
      const buf = this.cas.get(req.sha256_hex, req.selector || undefined);
      const chunkSize = this.settingsStore.get().transport.max_data_chunk_bytes || WireLimits.MAX_DATA_CHUNK_BYTES;
      let offset = Number(req.offset || 0);
      while (offset < buf.length) {
        const end = Math.min(buf.length, offset + chunkSize);
        call.write({
          sha256_hex: req.sha256_hex,
          offset,
          data: buf.subarray(offset, end),
        });
        offset = end;
      }
      call.end();
    } catch (err: any) {
      call.emit('error', { code: grpc.status.NOT_FOUND, message: err.message });
    }
  }

  private handlePutMemory(call: any, cb: any): void {
    const req = call.request;
    try {
      const ns = req.canonical?.namespace || 'global';
      if (req.plugin_id && this.security.pluginNamespaces.has(req.plugin_id)) {
        this.security.assertNamespaceAllowed(req.plugin_id, ns);
      }
      const { cleanText, redactedCount } = this.security.scrub(req.value_text || '');
      const prov = this.security.computeWriteProvenance(
        req.turn_id || `turn_${req.plugin_id}`,
        req.plugin_id || 'anonymous',
        req.declared_integrity || IntegrityLevel.AGENT_INFERRED,
        req.conf_mask || 0,
      );

      const res = this.memory.putMemory({
        pluginId: req.plugin_id || 'anonymous',
        turnId: req.turn_id || `turn_${req.plugin_id}`,
        idempotencyKey: req.idempotency_key,
        tier: req.tier || MemoryTier.CANONICAL,
        slotId: req.slot_id,
        canonical: req.canonical,
        valueText: cleanText,
        expectedSlotRevision: req.expected_slot_revision || 0,
        effectiveIntegrity: prov.integrity,
        effectiveConfMask: prov.confMask,
        causalDepth: req.causal_depth || 0,
        isBackgroundTrigger: Boolean(req.is_background_trigger),
        parentMemoryIds: prov.parentMemoryIds,
        sourceUri: req.source_uri,
        ttlSec: req.ttl_sec,
      });

      this.emitAudit(
        'MEMORY',
        req.plugin_id || 'anonymous',
        '',
        `PutMemory(${res.record.tier}, status=${res.record.status}, conflicts=${res.conflicts.length}, dlp=${redactedCount})`,
      );

      cb(null, {
        record: res.record,
        deduplicated: res.deduplicated,
        conflicts: res.conflicts,
        dlp_redactions: redactedCount,
      });
    } catch (err: any) {
      cb({ code: err.grpcCode ?? grpc.status.INVALID_ARGUMENT, message: err.message });
    }
  }

  private handleQueryMemory(call: any, cb: any): void {
    const req = call.request;
    try {
      const ns = req.namespace || 'global';
      if (req.plugin_id && this.security.pluginNamespaces.has(req.plugin_id)) {
        this.security.assertNamespaceAllowed(req.plugin_id, ns);
      }
      const records = this.memory.queryMemory({
        namespace: ns,
        ftsQuery: req.fts_query,
        tiers: req.tiers && req.tiers.length > 0 ? req.tiers : [MemoryTier.CANONICAL],
        scratchGraphId: req.scratch_graph_id,
        minIntegrity: req.min_integrity || undefined,
        includeSuperseded: Boolean(req.include_superseded),
        limit: req.limit || 10,
      });

      const turnCtx = this.security.applyMemoryReadTaint(
        req.turn_id || `turn_${req.plugin_id}`,
        req.plugin_id || 'anonymous',
        records,
      );

      cb(null, {
        records,
        resulting_turn_integrity: RankToIntegrity[turnCtx.integrity_rank] ?? IntegrityLevel.UNTRUSTED_EXTERNAL,
        resulting_turn_conf_mask: turnCtx.conf_mask,
      });
    } catch (err: any) {
      cb({ code: err.grpcCode ?? grpc.status.INVALID_ARGUMENT, message: err.message });
    }
  }

  private handleLinkMemory(call: any, cb: any): void {
    const req = call.request;
    try {
      this.memory.linkMemory(req.from_memory_id, req.to_memory_id, req.relation, req.plugin_id || 'anonymous');
      cb(null, { ok: true, message: 'Memory link recorded' });
    } catch (err: any) {
      cb({ code: grpc.status.INVALID_ARGUMENT, message: err.message });
    }
  }

  private handleResolveMemoryConflict(call: any, cb: any): void {
    const req = call.request;
    try {
      const record = this.memory.resolveConflict(
        req.winning_memory_id,
        req.losing_memory_id || '',
        req.plugin_id || 'human-resolver',
        req.resolution_note || '',
      );
      this.emitAudit(
        'MEMORY',
        req.plugin_id || 'human-resolver',
        '',
        `Resolved memory conflict: winner=${req.winning_memory_id}, loser=${req.losing_memory_id || 'none'}${req.resolution_note ? ` (${req.resolution_note})` : ''}`,
      );
      cb(null, record);
    } catch (err: any) {
      cb({ code: err.grpcCode ?? grpc.status.INVALID_ARGUMENT, message: err.message });
    }
  }

  private handleInspectRoutes(call: any, cb: any): void {
    const req = call.request;
    const candidates = this.router.rankCandidates({
      pillar: req.pillar,
      reqFeatures: req.req_features,
      optFeatures: req.opt_features,
      allowOffline: true,
    });
    cb(null, { candidates });
  }

  private handleListApprovalTickets(call: any, cb: any): void {
    const req = call.request;
    const tickets = this.security.listTickets(Boolean(req?.include_resolved));
    cb(null, { tickets });
  }

  resumeApprovalFromAdmin(
    ticketId: string,
    approved: boolean,
    note = '',
  ): { ok: boolean; ticket: PendingApprovalTicket; resumedGraphId?: string } {
    const sig = this.security.signStepUpTicket(ticketId, approved);
    const ticket = this.security.resolveTicket(ticketId, approved, sig);
    const pending = this.pendingApprovalGraphs.get(ticketId) ?? this.security.loadPendingGraph(ticketId);
    this.pendingApprovalGraphs.delete(ticketId);
    this.security.deletePendingGraph(ticketId);

    this.emitAudit(
      'APPROVAL',
      'mission-control-admin',
      ticket.graph_id,
      `Admin Step-Up Ticket ${ticket.ticket_id} ${ticket.approved ? 'APPROVED (Ed25519 signed)' : 'REJECTED'}: ${note}`,
    );

    if (ticket.approved && pending) {
      this.startGraphExecution(
        pending.graph,
        pending.req?.caller_plugin_id || ticket.caller_plugin_id || 'user-cli',
        ticket.turn_id,
      );
      return { ok: true, ticket, resumedGraphId: pending.graph.graph_id };
    }

    return { ok: true, ticket };
  }

  private handleGrantStepUpApproval(call: any, cb: any): void {
    const req = call.request;
    try {
      const sig = Buffer.isBuffer(req.ed25519_signature)
        ? req.ed25519_signature
        : Buffer.from(req.ed25519_signature || []);
      const ticket = this.security.resolveTicket(req.ticket_id, Boolean(req.approved), sig);
      const pending = this.pendingApprovalGraphs.get(req.ticket_id) ?? this.security.loadPendingGraph(req.ticket_id);
      this.pendingApprovalGraphs.delete(req.ticket_id);
      this.security.deletePendingGraph(req.ticket_id);

      this.emitAudit(
        'APPROVAL',
        'human-approver',
        ticket.graph_id,
        `Step-Up Ticket ${ticket.ticket_id} ${ticket.approved ? 'APPROVED (Ed25519 verified)' : 'REJECTED'}: ${req.note || ''}`,
      );

      if (ticket.approved && pending) {
        this.startGraphExecution(
          pending.graph,
          pending.req?.caller_plugin_id || ticket.caller_plugin_id || 'user-cli',
          ticket.turn_id,
        );
      }

      cb(null, { ok: true, message: ticket.approved ? 'Approved and resumed graph' : 'Rejected' });
    } catch (err: any) {
      cb({ code: err.grpcCode ?? grpc.status.PERMISSION_DENIED, message: err.message });
    }
  }

  private handleGetRuntimeSettings(_call: any, cb: any): void {
    const snap = this.settingsStore.getSnapshot();
    cb(null, {
      settings_json: JSON.stringify(snap.settings),
      version: snap.revision,
      updated_at_ms: snap.updated_at_ms,
      updated_by: snap.updated_by,
    });
  }

  private handleUpdateRuntimeSettings(call: any, cb: any): void {
    const req = call.request;
    try {
      const patch = JSON.parse(req.settings_json || '{}');
      const snap = this.settingsStore.update(
        patch,
        req.actor || 'grpc-admin',
        req.merge !== false,
      );
      cb(null, {
        settings_json: JSON.stringify(snap.settings),
        version: snap.revision,
        updated_at_ms: snap.updated_at_ms,
        updated_by: snap.updated_by,
      });
    } catch (err: any) {
      cb({ code: grpc.status.INVALID_ARGUMENT, message: err.message });
    }
  }

  private handleResetRuntimeSettings(call: any, cb: any): void {
    const req = call.request;
    const snap = this.settingsStore.reset(req?.actor || 'grpc-admin');
    cb(null, {
      settings_json: JSON.stringify(snap.settings),
      version: snap.revision,
      updated_at_ms: snap.updated_at_ms,
      updated_by: snap.updated_by,
    });
  }

  private handleWatchMeshEvents(call: grpc.ServerWritableStream<any, any>): void {
    const filterGraphId = call.request?.graph_id || '';
    const entry = { filterGraphId, call };
    this.watchers.add(entry);

    // Filter before slicing so graph-specific log queries don't lose older events
    const filtered = filterGraphId
      ? this.auditHistory.filter((evt) => evt.graph_id === filterGraphId)
      : this.auditHistory;
    for (const evt of filtered.slice(-50)) {
      call.write(evt);
    }

    const remove = () => this.watchers.delete(entry);
    call.on('cancelled', remove);
    call.on('error', remove);
    call.on('close', remove);
  }
}
