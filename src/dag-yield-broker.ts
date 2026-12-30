import crypto from 'node:crypto';
import { CapabilityPillar, ConnectorMode, FeatureFlags, PillarMask, WireLimits } from '@let-them-talk/proto';
import type {
  CapabilityPillarName,
  CompoundPrompt,
  ContextSlice,
  DependencyEdge,
  MeshRuntimeSettings,
  PlatformConnectorConfig,
  TaskGraph,
  TaskNode,
} from '@let-them-talk/proto';

export interface ActiveAttempt {
  attempt_id: string;
  graph_id: string;
  node_id: string;
  plugin_id: string;
  pillar: CapabilityPillarName;
  turn_id: string;
  slot_held: boolean;
  waiting_on_plugin?: string;
  continuation_ref?: any;
  remaining_clarify_rounds: number;
  started_at_ms: number;
  deadline_unix_ms: number;
}

export function computeIntentFingerprint(instruction: string, inputs: ContextSlice[] = []): string {
  const hash = crypto.createHash('sha256');
  hash.update((instruction || '').trim().toLowerCase());
  for (const inp of inputs) {
    hash.update('|');
    hash.update(inp.artifact?.sha256_hex ?? '');
  }
  return hash.digest('hex').slice(0, 16);
}

/**
 * Validates that a TaskGraph has <= MAX_DAG_NODES nodes and zero cycles using Kahn's algorithm.
 */
export function validateTaskDag(
  graph: TaskGraph,
  maxNodes = WireLimits.MAX_DAG_NODES,
): { valid: boolean; topoOrder: string[]; error?: string } {
  if (!graph.nodes || graph.nodes.length === 0) {
    return { valid: false, topoOrder: [], error: 'TaskGraph must contain at least 1 TaskNode' };
  }
  if (graph.nodes.length > maxNodes) {
    return {
      valid: false,
      topoOrder: [],
      error: `TaskGraph node count ${graph.nodes.length} exceeds cap ${maxNodes}`,
    };
  }

  const indegree = new Map<string, number>();
  const adj = new Map<string, string[]>();
  for (const n of graph.nodes) {
    if (indegree.has(n.node_id)) {
      return { valid: false, topoOrder: [], error: `Duplicate node_id '${n.node_id}'` };
    }
    if (!n.pillar || n.pillar === CapabilityPillar.UNSPECIFIED) {
      return { valid: false, topoOrder: [], error: `Node '${n.node_id}' must specify exactly one CapabilityPillar` };
    }
    indegree.set(n.node_id, 0);
    adj.set(n.node_id, []);
  }

  for (const e of graph.edges ?? []) {
    if (!indegree.has(e.from_node) || !indegree.has(e.to_node)) {
      return { valid: false, topoOrder: [], error: `Edge references unknown node: ${e.from_node} -> ${e.to_node}` };
    }
    adj.get(e.from_node)!.push(e.to_node);
    indegree.set(e.to_node, (indegree.get(e.to_node) ?? 0) + 1);
  }

  const queue: string[] = [];
  for (const [id, deg] of indegree.entries()) {
    if (deg === 0) queue.push(id);
  }

  const topoOrder: string[] = [];
  while (queue.length > 0) {
    const cur = queue.shift()!;
    topoOrder.push(cur);
    for (const nxt of adj.get(cur) ?? []) {
      const nextDeg = (indegree.get(nxt) ?? 1) - 1;
      indegree.set(nxt, nextDeg);
      if (nextDeg === 0) queue.push(nxt);
    }
  }

  if (topoOrder.length !== graph.nodes.length) {
    return { valid: false, topoOrder: [], error: 'TaskGraph contains a dependency cycle (rejected by Kahn check)' };
  }
  return { valid: true, topoOrder };
}

/**
 * Computes level-by-level parallel execution waves using Kahn's layering algorithm.
 */
export function computeGraphWaves(graph: TaskGraph): string[][] {
  const indegree = new Map<string, number>();
  const adj = new Map<string, string[]>();
  for (const n of graph.nodes) {
    indegree.set(n.node_id, 0);
    adj.set(n.node_id, []);
  }
  for (const e of graph.edges ?? []) {
    if (indegree.has(e.from_node) && indegree.has(e.to_node)) {
      adj.get(e.from_node)!.push(e.to_node);
      indegree.set(e.to_node, (indegree.get(e.to_node) ?? 0) + 1);
    }
  }
  let frontier: string[] = [];
  for (const n of graph.nodes) {
    if ((indegree.get(n.node_id) ?? 0) === 0) frontier.push(n.node_id);
  }
  const waves: string[][] = [];
  while (frontier.length > 0) {
    waves.push(frontier);
    const next: string[] = [];
    for (const cur of frontier) {
      for (const nxt of adj.get(cur) ?? []) {
        const d = (indegree.get(nxt) ?? 1) - 1;
        indegree.set(nxt, d);
        if (d === 0) next.push(nxt);
      }
    }
    frontier = next;
  }
  return waves;
}

/**
 * Deterministically decomposes a multi-pillar CompoundPrompt into an atomic 1-pillar-per-node DAG
 * respecting natural producer -> consumer flow: RESEARCH -> CODING / TASKS -> CONTENT.
 */
export function decomposeCompoundPrompt(
  compound: CompoundPrompt,
  dagSettings?: MeshRuntimeSettings['dag'],
  connectors?: Record<string, PlatformConnectorConfig>,
): TaskGraph {
  const graphId = `grp_${crypto.randomBytes(6).toString('hex')}`;
  const mask = compound.pillars_mask >>> 0;
  const nodes: TaskNode[] = [];
  const edges: DependencyEdge[] = [];
  const defaultFallbacks =
    dagSettings?.default_fallbacks && dagSettings.default_fallbacks.length > 0
      ? dagSettings.default_fallbacks
      : [CapabilityPillar.RESEARCH, CapabilityPillar.CODING];
  const toolFor = (pillar: CapabilityPillarName, fallbackTool: string): string =>
    dagSettings?.pillar_default_tools?.[pillar] || fallbackTool;

  // Match enabled Platform Connectors against prompt trigger keywords
  const promptLower = String(compound.prompt || '').toLowerCase();
  let matchedFeatureMask = 0;
  let mutationToolId = '';
  const isMutationPrompt =
    /\b(publish|post\s+(?:this|a|the|to)|reply\s+to|comment\s+on|upload|schedule\s+(?:reel|post)|delete\s+(?:post|comment)|send\s+dm)\b/i.test(
      compound.prompt || '',
    );
  for (const conn of Object.values(connectors || {})) {
    if (!conn || !conn.enabled || !Array.isArray(conn.assigned_agents) || conn.assigned_agents.length === 0) {
      continue;
    }
    const keywords = Array.isArray(conn.trigger_keywords) ? conn.trigger_keywords : [];
    const matched = keywords.some((kw) => kw && promptLower.includes(String(kw).toLowerCase()));
    if (!matched) continue;
    const bit = Number((FeatureFlags as Record<string, number>)[conn.feature_flag] || 0);
    if (bit) matchedFeatureMask |= bit;
    if (
      !mutationToolId &&
      conn.mode === ConnectorMode.READ_WRITE &&
      conn.difc?.mutations_require_ed25519 !== false &&
      isMutationPrompt
    ) {
      mutationToolId = `connector.${conn.connector_id}.mutate`;
    }
  }

  const addNode = (
    id: string,
    pillar: CapabilityPillarName,
    directive: string,
    fallbackTool = 'mesh.read_only',
    applyConnectorFeatures = false,
  ) => {
    nodes.push({
      node_id: id,
      pillar,
      ...(applyConnectorFeatures && matchedFeatureMask
        ? { req_features: matchedFeatureMask, opt_features: matchedFeatureMask }
        : {}),
      instruction: `[${pillar}] ${directive} — Context: ${compound.prompt}`,
      target_tool_id:
        applyConnectorFeatures && mutationToolId ? mutationToolId : toolFor(pillar, fallbackTool),
      static_inputs: compound.inputs ?? [],
      fallbacks: [...defaultFallbacks],
    });
  };

  if (mask & PillarMask.MEMORY) {
    addNode('n_memory', CapabilityPillar.MEMORY, 'Recall verified facts & past decisions');
  }
  if (mask & PillarMask.RESEARCH) {
    addNode(
      'n_research',
      CapabilityPillar.RESEARCH,
      'Gather live trends, evidence & references',
      'grok_bot.x_research',
      true,
    );
  }
  if (mask & PillarMask.CODING) {
    addNode('n_coding', CapabilityPillar.CODING, 'Architect & implement verified code artifacts', 'claude_duet.code_draft');
  }
  if (mask & PillarMask.TASKS) {
    addNode(
      'n_tasks',
      CapabilityPillar.TASKS,
      'Schedule calendar, workspace sheets & operational tasks',
      'mesh.read_only',
      !(mask & PillarMask.RESEARCH),
    );
  }
  if (mask & PillarMask.CONTENT) {
    addNode(
      'n_content',
      CapabilityPillar.CONTENT,
      'Draft high-impact social/creator packaging',
      'mesh.read_only',
      !(mask & PillarMask.RESEARCH) && !(mask & PillarMask.TASKS),
    );
  }

  if (nodes.length === 0) {
    addNode('n_research', CapabilityPillar.RESEARCH, 'Analyze and execute request');
  }

  const has = (id: string) => nodes.some((n) => n.node_id === id);
  const fastParallel = dagSettings?.fast_parallel_waves !== false;
  if (fastParallel) {
    // v1.2 Fast 2-Wave Parallel DAG:
    // Wave 1 (parallel roots): n_memory || n_research
    // Wave 2 (parallel fan-out): n_coding || n_tasks || n_content
    const wave2 = ['n_coding', 'n_tasks', 'n_content'].filter(has);
    for (const target of wave2) {
      if (has('n_memory')) {
        edges.push({ from_node: 'n_memory', to_node: target, role: 'prior_memory' });
      }
      if (has('n_research')) {
        edges.push({ from_node: 'n_research', to_node: target, role: 'research_evidence' });
      }
    }
  } else {
    // Legacy 4-wave serial chain: n_memory -> n_research -> n_coding/n_tasks -> n_content
    if (has('n_memory') && has('n_research')) {
      edges.push({ from_node: 'n_memory', to_node: 'n_research', role: 'prior_memory' });
    }
    if (has('n_research') && has('n_coding')) {
      edges.push({ from_node: 'n_research', to_node: 'n_coding', role: 'research_evidence' });
    }
    if (has('n_research') && has('n_tasks')) {
      edges.push({ from_node: 'n_research', to_node: 'n_tasks', role: 'research_evidence' });
    }
    if (has('n_coding') && has('n_content')) {
      edges.push({ from_node: 'n_coding', to_node: 'n_content', role: 'technical_artifact' });
    } else if (has('n_research') && has('n_content')) {
      edges.push({ from_node: 'n_research', to_node: 'n_content', role: 'research_evidence' });
    }
    if (has('n_tasks') && has('n_content')) {
      edges.push({ from_node: 'n_tasks', to_node: 'n_content', role: 'schedule_context' });
    }
  }

  return {
    graph_id: graphId,
    nodes,
    edges,
    deadline_unix_ms: compound.deadline_unix_ms || 0,
    max_hops: dagSettings?.default_max_hops ?? 4,
    namespace: compound.namespace || 'global',
  };
}

/**
 * Maintains the global Wait-For Graph (WFG) across non-yielding plugins
 * and enforces tuple-based cycle detection (plugin_id, pillar, intent_fingerprint).
 */
export class DeadlockAndYieldBroker {
  // holderPlugin -> Set<waitedOnPlugin> (ONLY for attempts where slot_held === true)
  waitEdges: Map<string, Set<string>>;
  attempts: Map<string, ActiveAttempt>;

  constructor() {
    this.waitEdges = new Map();
    this.attempts = new Map();
  }

  registerAttempt(attempt: ActiveAttempt): void {
    this.attempts.set(attempt.attempt_id, attempt);
  }

  getAttempt(attemptId: string): ActiveAttempt | undefined {
    return this.attempts.get(attemptId);
  }

  completeAttempt(attemptId: string): ActiveAttempt | undefined {
    const att = this.attempts.get(attemptId);
    if (!att) return undefined;
    if (att.waiting_on_plugin) {
      this.removeWaitEdge(att.plugin_id, att.waiting_on_plugin);
    }
    this.attempts.delete(attemptId);
    return att;
  }

  /**
   * Checks if adding a blocking wait edge (holderPlugin -> targetPlugin) would create a global WFG cycle.
   * Runs in O(V + E), <50 microseconds for typical agent meshes.
   */
  wouldCauseDeadlock(holderPlugin: string, targetPlugin: string): boolean {
    if (holderPlugin === targetPlugin) return true;
    const visited = new Set<string>();
    const stack: string[] = [targetPlugin];
    while (stack.length > 0) {
      const cur = stack.pop()!;
      if (cur === holderPlugin) return true;
      if (visited.has(cur)) continue;
      visited.add(cur);
      for (const nxt of this.waitEdges.get(cur) ?? []) {
        stack.push(nxt);
      }
    }
    return false;
  }

  addWaitEdge(holderPlugin: string, targetPlugin: string): void {
    if (!this.waitEdges.has(holderPlugin)) {
      this.waitEdges.set(holderPlugin, new Set());
    }
    this.waitEdges.get(holderPlugin)!.add(targetPlugin);
  }

  removeWaitEdge(holderPlugin: string, targetPlugin: string): void {
    this.waitEdges.get(holderPlugin)?.delete(targetPlugin);
  }

  /**
   * Tuple-based re-entrancy check: blocks exact (plugin_id, pillar, intent_fingerprint) loops
   * while permitting valid cross-pillar re-entrancy (e.g. Claude[CODING] -> Grok[RESEARCH] -> Claude[MEMORY]).
   */
  hasTupleCycle(
    callStack: Array<{ plugin_id: string; pillar: CapabilityPillarName; intent_fingerprint: string }>,
    candidate: { plugin_id: string; pillar: CapabilityPillarName; intent_fingerprint: string },
  ): boolean {
    return callStack.some(
      (f) =>
        f.plugin_id === candidate.plugin_id &&
        f.pillar === candidate.pillar &&
        f.intent_fingerprint === candidate.intent_fingerprint,
    );
  }
}
