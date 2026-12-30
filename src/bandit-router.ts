import crypto from 'node:crypto';
import {
  CapabilityPillar,
  ConfidentialityMask,
  ConnectorMode,
  EffectClass,
  FeatureFlags,
  OutcomeCode,
  PillarSlaMs,
  RoutingProtocol,
  createDefaultRuntimeSettings,
} from '@let-them-talk/proto';
import type {
  CapabilityPillarName,
  MeshRuntimeSettings,
  OutcomeCodeName,
  PillarRegistration,
} from '@let-them-talk/proto';

export interface PluginRuntimeEntry {
  plugin_id: string;
  online: boolean;
  supports_yield: boolean;
  max_concurrency: number;
  inflight: number;
  last_consumer_activity_ms?: number;
  pillars: Map<CapabilityPillarName, PillarRegistration>;
}

interface BanditStats {
  alpha: number;
  beta: number;
  ewmaLatencyMs: number;
  consecutiveFailures: number;
  circuitOpenUntilMs: number;
  cooldownStep: number;
}

export interface ScoredCandidate {
  plugin_id: string;
  utility_score: number;
  beta_quality_mean: number;
  estimated_wait_ms: number;
  circuit_open: boolean;
  online: boolean;
  inflight: number;
  max_concurrency: number;
}

function popcount32(n: number): number {
  let x = n >>> 0;
  let c = 0;
  while (x) {
    x &= x - 1;
    c++;
  }
  return c;
}

export class BanditUtilityRouter {
  plugins: Map<string, PluginRuntimeEntry>;
  stats: Map<string, BanditStats>;
  rrCursor: Map<string, number>;
  getSettings: () => MeshRuntimeSettings;

  constructor(getSettings?: () => MeshRuntimeSettings) {
    this.plugins = new Map();
    this.stats = new Map();
    this.rrCursor = new Map();
    const fallback = createDefaultRuntimeSettings();
    this.getSettings = getSettings ?? (() => fallback);
  }

  private statKey(pluginId: string, pillar: CapabilityPillarName): string {
    return `${pluginId}::${pillar}`;
  }

  private isPluginDisabled(pluginId: string): boolean {
    const r = this.getSettings().routing;
    if (r.disabled_plugins.includes(pluginId)) return true;
    const ov = r.plugin_overrides[pluginId];
    if (ov && ov.enabled === false) return true;
    return false;
  }

  private getEffectiveConcurrency(plugin: PluginRuntimeEntry): number {
    const ov = this.getSettings().routing.plugin_overrides[plugin.plugin_id];
    return Math.max(1, ov?.max_concurrency ?? plugin.max_concurrency);
  }

  private getWeightOverride(pluginId: string, pillar: CapabilityPillarName): number | undefined {
    const ov = this.getSettings().routing.plugin_overrides[pluginId];
    return ov?.weight_overrides?.[pillar];
  }

  private getEffectivePillarSpec(
    plugin: PluginRuntimeEntry,
    pillar: CapabilityPillarName,
  ): PillarRegistration | undefined {
    const connectors = this.getSettings().connectors || {};
    let managedFlagsMask = 0;
    let assignedFlagsMask = 0;
    let dynamicGrant = false;
    let dynamicWrite = false;

    for (const conn of Object.values(connectors)) {
      if (!conn || !conn.enabled) continue;
      const flagBit = Number((FeatureFlags as Record<string, number>)[conn.feature_flag] || 0);
      if (flagBit) managedFlagsMask |= flagBit;
      const agents = Array.isArray(conn.assigned_agents) ? conn.assigned_agents : [];
      const isAssigned = agents.includes('*') || agents.includes(plugin.plugin_id);
      if (!isAssigned) continue;
      if (flagBit) assignedFlagsMask |= flagBit;
      const grantPillars =
        Array.isArray(conn.grant_pillars) && conn.grant_pillars.length > 0
          ? conn.grant_pillars
          : [CapabilityPillar.RESEARCH];
      if (grantPillars.includes(pillar)) {
        dynamicGrant = true;
        if (conn.mode === ConnectorMode.READ_WRITE) dynamicWrite = true;
      }
    }

    const baseSpec = plugin.pillars.get(pillar);
    if (baseSpec) {
      const effectiveMask = ((baseSpec.supported_features_mask >>> 0) & ~managedFlagsMask) | assignedFlagsMask;
      return {
        ...baseSpec,
        supported_features_mask: effectiveMask,
      };
    }

    if (!dynamicGrant) return undefined;

    const key = this.statKey(plugin.plugin_id, pillar);
    if (!this.stats.has(key)) {
      const cfg = this.getSettings().routing;
      const sla = cfg.pillar_sla_ms[pillar] ?? PillarSlaMs[pillar] ?? 10_000;
      this.stats.set(key, {
        alpha: 4 * 0.9,
        beta: 4 * 0.1,
        ewmaLatencyMs: sla * 0.35,
        consecutiveFailures: 0,
        circuitOpenUntilMs: 0,
        cooldownStep: 0,
      });
    }

    return {
      pillar,
      supported_features_mask: assignedFlagsMask,
      prior_weight: 0.9,
      max_sink_effect: dynamicWrite ? EffectClass.EXTERNAL_MUTATION : EffectClass.READ_ONLY,
      allowed_egress_conf_mask: ConfidentialityMask.PUBLIC | ConfidentialityMask.WORKSPACE_INTERNAL,
    };
  }

  registerPlugin(params: {
    pluginId: string;
    supportsYield: boolean;
    maxConcurrency: number;
    pillars: PillarRegistration[];
  }): void {
    const cfg = this.getSettings().routing;
    const pillarMap = new Map<CapabilityPillarName, PillarRegistration>();
    for (const p of params.pillars) {
      pillarMap.set(p.pillar, p);
      const key = this.statKey(params.pluginId, p.pillar);
      if (!this.stats.has(key)) {
        const w = Math.min(0.99, Math.max(0.05, p.prior_weight || 0.5));
        const sla = cfg.pillar_sla_ms[p.pillar] ?? PillarSlaMs[p.pillar] ?? 10_000;
        this.stats.set(key, {
          alpha: 4 * w,
          beta: 4 * (1 - w),
          ewmaLatencyMs: sla * 0.35,
          consecutiveFailures: 0,
          circuitOpenUntilMs: 0,
          cooldownStep: 0,
        });
      }
    }

    const existing = this.plugins.get(params.pluginId);
    this.plugins.set(params.pluginId, {
      plugin_id: params.pluginId,
      online: true,
      supports_yield: params.supportsYield,
      max_concurrency: Math.max(1, params.maxConcurrency || 2),
      inflight: existing?.inflight ?? 0,
      last_consumer_activity_ms: existing?.last_consumer_activity_ms,
      pillars: pillarMap,
    });
  }

  setOnline(pluginId: string, online: boolean): void {
    const entry = this.plugins.get(pluginId);
    if (entry) entry.online = online;
  }

  markConsumerActive(pluginId: string, nowMs = Date.now()): void {
    const entry = this.plugins.get(pluginId);
    if (entry) entry.last_consumer_activity_ms = nowMs;
  }

  incrementInflight(pluginId: string): void {
    const entry = this.plugins.get(pluginId);
    if (entry) entry.inflight += 1;
  }

  decrementInflight(pluginId: string): void {
    const entry = this.plugins.get(pluginId);
    if (entry && entry.inflight > 0) entry.inflight -= 1;
  }

  recordOutcome(
    pluginId: string,
    pillar: CapabilityPillarName,
    outcome: OutcomeCodeName,
    computeMs: number,
    nowMs = Date.now(),
  ): void {
    const key = this.statKey(pluginId, pillar);
    const st = this.stats.get(key);
    if (!st) return;

    const cfg = this.getSettings().routing;
    const gamma = cfg.forgetting_gamma;
    const threshold = Math.max(1, cfg.circuit_breaker_failure_threshold);
    const cooldowns = cfg.circuit_breaker_cooldowns_ms.length > 0
      ? cfg.circuit_breaker_cooldowns_ms
      : [15_000, 60_000, 300_000];

    let reward = 0;
    if (outcome === OutcomeCode.SUCCEEDED) reward = 1.0;
    else if (outcome === OutcomeCode.PARTIAL) reward = 0.5;
    else reward = 0.0;

    st.alpha = gamma * st.alpha + reward;
    st.beta = gamma * st.beta + (1 - reward);

    if (computeMs > 0) {
      st.ewmaLatencyMs = 0.7 * st.ewmaLatencyMs + 0.3 * computeMs;
    }

    if (reward === 0) {
      st.consecutiveFailures += 1;
      if (outcome === OutcomeCode.RATE_LIMITED || st.consecutiveFailures >= threshold) {
        const idx = Math.min(st.cooldownStep, cooldowns.length - 1);
        st.circuitOpenUntilMs = nowMs + cooldowns[idx];
        st.cooldownStep = Math.min(st.cooldownStep + 1, cooldowns.length - 1);
      }
    } else {
      st.consecutiveFailures = 0;
      st.cooldownStep = 0;
      st.circuitOpenUntilMs = 0;
    }
  }

  recordConsumerFeedback(
    producerPluginId: string,
    pillar: CapabilityPillarName,
    accepted: boolean,
    nowMs = Date.now(),
  ): void {
    this.recordOutcome(
      producerPluginId,
      pillar,
      accepted ? OutcomeCode.SUCCEEDED : OutcomeCode.SCHEMA_INVALID,
      0,
      nowMs,
    );
  }

  rankCandidates(params: {
    pillar: CapabilityPillarName;
    reqFeatures?: number;
    optFeatures?: number;
    depth?: number;
    namespace?: string;
    excludePlugins?: Set<string>;
    allowOffline?: boolean;
    nowMs?: number;
  }): ScoredCandidate[] {
    const cfg = this.getSettings().routing;
    const now = params.nowMs ?? Date.now();
    const reqMask = (params.reqFeatures ?? 0) >>> 0;
    const optMask = (params.optFeatures ?? 0) >>> 0;
    const depth = params.depth ?? 0;
    const allowOffline = params.allowOffline ?? cfg.allow_offline_wal_queueing;
    const sla = cfg.pillar_sla_ms[params.pillar] ?? PillarSlaMs[params.pillar] ?? 15_000;
    const preferredOrder = cfg.preferred_plugins_by_pillar[params.pillar] ?? [];
    const activeWindowMs = 15 * 60_000;
    const anyActiveConsumer = Array.from(this.plugins.values()).some(
      (p) => (p.last_consumer_activity_ms ?? 0) > now - activeWindowMs,
    );
    const out: ScoredCandidate[] = [];

    for (const plugin of this.plugins.values()) {
      if (this.isPluginDisabled(plugin.plugin_id)) continue;
      if (params.excludePlugins?.has(plugin.plugin_id)) continue;
      const spec = this.getEffectivePillarSpec(plugin, params.pillar);
      if (!spec) continue;
      if (((spec.supported_features_mask >>> 0) & reqMask) !== reqMask) continue;

      const st = this.stats.get(this.statKey(plugin.plugin_id, params.pillar));
      if (!st) continue;

      const circuitOpen = st.circuitOpenUntilMs > now;
      const weightOv = this.getWeightOverride(plugin.plugin_id, params.pillar);
      const qMean = weightOv !== undefined ? Math.min(0.99, Math.max(0.05, weightOv)) : st.alpha / (st.alpha + st.beta);

      const maxConc = this.getEffectiveConcurrency(plugin);
      const effectiveCap =
        !plugin.supports_yield && depth === 0 && maxConc >= 2 ? maxConc - 1 : maxConc;
      const saturated = plugin.inflight >= effectiveCap;

      const optMatches = popcount32((spec.supported_features_mask >>> 0) & optMask);
      const phi = 1 + cfg.feature_affinity_factor * Math.log(1 + optMatches);
      const estWaitMs = ((plugin.inflight + 1) / Math.max(1, maxConc)) * st.ewmaLatencyMs;
      const delayFactor = 1 / (1 + estWaitMs / sla);

      let utility = 0;
      if (cfg.protocol === RoutingProtocol.STRICT_PRIORITY) {
        const idx = preferredOrder.indexOf(plugin.plugin_id);
        // Priority order strictly dominates (1000, 900, 800...); unpinned fall back to prior weight
        utility = idx >= 0 ? 1000 - idx * 50 : qMean * 10;
      } else if (cfg.protocol === RoutingProtocol.LOWEST_LATENCY) {
        utility = 1 / (1 + estWaitMs / 1000);
      } else if (cfg.protocol === RoutingProtocol.STICKY_AFFINITY) {
        const key = `${params.namespace || 'global'}::${params.pillar}::${plugin.plugin_id}`;
        const hashVal = crypto.createHash('sha256').update(key).digest().readUInt32BE(0) / 0xffffffff;
        utility = 0.5 + 0.5 * hashVal;
      } else {
        // BANDIT_UTILITY (default) & ROUND_ROBIN base score
        utility = qMean * phi * delayFactor;
      }

      if (!plugin.online) utility *= allowOffline ? cfg.offline_utility_multiplier : 0;
      if (anyActiveConsumer && (plugin.last_consumer_activity_ms ?? 0) <= now - activeWindowMs) {
        utility *= 0.25;
      }
      if (circuitOpen) utility = 0;
      if (saturated && cfg.protocol !== RoutingProtocol.STRICT_PRIORITY) {
        utility *= cfg.saturated_utility_multiplier;
      }

      out.push({
        plugin_id: plugin.plugin_id,
        utility_score: Number(utility.toFixed(6)),
        beta_quality_mean: Number(qMean.toFixed(4)),
        estimated_wait_ms: Math.round(estWaitMs),
        circuit_open: circuitOpen,
        online: plugin.online,
        inflight: plugin.inflight,
        max_concurrency: maxConc,
      });
    }

    if (cfg.protocol === RoutingProtocol.ROUND_ROBIN) {
      out.sort((a, b) => a.plugin_id.localeCompare(b.plugin_id));
      const eligible = out.filter((c) => !c.circuit_open && (allowOffline || c.online));
      if (eligible.length > 1) {
        const cursor = (this.rrCursor.get(params.pillar) ?? 0) % eligible.length;
        const rotated = [...eligible.slice(cursor), ...eligible.slice(0, cursor)];
        const rest = out.filter((c) => c.circuit_open || (!allowOffline && !c.online));
        return [...rotated, ...rest];
      }
      return out;
    }

    out.sort((a, b) => b.utility_score - a.utility_score);
    return out;
  }

  selectBest(params: {
    pillar: CapabilityPillarName;
    reqFeatures?: number;
    optFeatures?: number;
    explicitPluginId?: string;
    depth?: number;
    namespace?: string;
    excludePlugins?: Set<string>;
    allowOffline?: boolean;
  }): ScoredCandidate | null {
    const cfg = this.getSettings().routing;
    const allowOffline = params.allowOffline ?? cfg.allow_offline_wal_queueing;

    if (params.explicitPluginId) {
      if (this.isPluginDisabled(params.explicitPluginId)) return null;
      if (params.excludePlugins?.has(params.explicitPluginId)) return null;
      const p = this.plugins.get(params.explicitPluginId);
      if (!p) return null;
      if (!allowOffline && !p.online) return null;
      const st = this.stats.get(this.statKey(p.plugin_id, params.pillar));
      return {
        plugin_id: p.plugin_id,
        utility_score: p.online ? 1.0 : cfg.offline_utility_multiplier,
        beta_quality_mean: st ? st.alpha / (st.alpha + st.beta) : 0.8,
        estimated_wait_ms: st ? Math.round(st.ewmaLatencyMs) : 1000,
        circuit_open: st ? st.circuitOpenUntilMs > Date.now() : false,
        online: p.online,
        inflight: p.inflight,
        max_concurrency: this.getEffectiveConcurrency(p),
      };
    }

    const ranked = this.rankCandidates({ ...params, allowOffline });
    const eligible = ranked.filter((c) => !c.circuit_open && (allowOffline || c.online));
    const winner = eligible[0] ?? null;

    if (winner && cfg.protocol === RoutingProtocol.ROUND_ROBIN) {
      const next = ((this.rrCursor.get(params.pillar) ?? 0) + 1) % Math.max(1, eligible.length);
      this.rrCursor.set(params.pillar, next);
    }

    return winner;
  }
}
