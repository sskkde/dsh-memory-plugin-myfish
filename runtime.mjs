import { isCaptureEnabled } from "./shared/capture-utils.mjs";
import { captureEventId, withMemberId } from "./src/myfish/capture.mjs";
import { buildProfileBlock } from "./shared/profile-inject.mjs";
import { buildRecallBlock, isRecallEnabled } from "./shared/recall-core.mjs";
import {
  dequeue,
  enqueue,
  listPending,
  replayPending,
} from "./shared/pending-queue.mjs";
import { isRetryableFailure } from "./shared/retryable.mjs";
import { resolveEffectivePeerId } from "./shared/workspace-peer.mjs";
import {
  captureEvent,
  isOpenVikingPluginMessage,
  pluginMessage,
  promptText,
} from "./capture.mjs";
import { deriveDshSessionId } from "./session-id.mjs";
import { effectiveMemoryScope, memoryPolicyFor, refreshedEffectiveScope } from "./src/myfish/memory-scope.mjs";
import { authorizePendingReplay } from "./src/myfish/replay-scope.mjs";

export class OpenVikingRuntime {
  constructor(client, config, logger = console, resolveSessionPeer = null, broker = null, hooks = {}) {
    this.client = client;
    this.config = config;
    this.logger = logger;
    this.resolveSessionPeer = resolveSessionPeer;
    // DSH-my-fish R4 fork delta: the myfish broker gates capture/replay (null = upstream behavior).
    this.broker = broker;
    this.hooks = hooks;
    this.states = new Map();
    // Authorization-held entries are not replayable writes: they stay in the
    // queue as evidence but must not hold back a new assistant capture/commit.
    this.heldKeys = new Set();
    this.drainTimer = null;
    this.drainRunning = false;
    this.drainPromise = Promise.resolve();
    this.drainHealth = null;
  }

  stateFor(session) {
    let state = this.states.get(session.id);
    if (state) return state;
    const cwd = session.header?.cwd || process.cwd();
    const peer = this.resolveSessionPeer?.(cwd) ?? resolveEffectivePeerId({
      cfg: {
        peerId: this.config.explicitPeerId,
        peerSource: this.config.peerSource,
        workspacePeer: this.config.workspacePeer,
        harness: this.config.harness,
      },
      cwd,
    });
    const hardBlocked = session?.header?.origin === "subagent"
      || session?.header?.agentPreset === "dsh-superagent-worker";
    const scope = effectiveMemoryScope(session, id => this.hooks?.resolveMemoryScope?.(id) ?? null, this.broker !== null);
    const memoryPeerId = scope?.kind === "scoped" && scope.peer_ids.length > 0 ? scope.peer_ids[0] : "";
    state = {
      dshSessionId: String(session.id),
      ovSessionId: deriveDshSessionId(session.id),
      agentPreset: session.header?.agentPreset,
      hardBlocked,
      upstreamPeerId: peer.peerId,
      upstreamLegacyPeerId: peer.legacyPeerId,
      // A scoped session must not use the actor-peer view: it always includes
      // self. Profile/recall target the exact peer path instead.
      config: { ...this.config, peerId: scope ? "" : peer.peerId, legacyPeerId: scope ? "" : peer.legacyPeerId },
      memoryScope: scope,
      memoryPeerId,
      memoryPolicy: memoryPolicyFor(scope),
      disabled: scope?.kind === "none",
      ready: false,
      profileBlock: "",
      profileDelivered: false,
      toolNames: new Map(),
      writes: Promise.resolve(),
      initializationRetryable: false,
      hasPendingWrites: false,
      pendingCreatedAt: 0,
      turnsSinceCommit: 0,
      // W1 commit-owed marker: set when turn/end skips because a deferred write
      // is still queued; re-evaluated only after an authorized replay owned by
      // this same Session/scope has landed.
      commitOwed: null,
      disposing: null,
    };
    this.states.set(session.id, state);
    return state;
  }

  refreshScope(state) {
    const raw = this.hooks?.resolveMemoryScope?.(state.dshSessionId) ?? null;
    const next = state.hardBlocked === true
      ? Object.freeze({ kind: "none" })
      : refreshedEffectiveScope(state.memoryScope, raw, this.broker !== null);
    if (JSON.stringify(next) === JSON.stringify(state.memoryScope)) return state;
    state.memoryScope = next;
    state.memoryPeerId = next?.kind === "scoped" && next.peer_ids.length > 0 ? next.peer_ids[0] : "";
    state.memoryPolicy = memoryPolicyFor(next);
    state.disabled = next?.kind === "none";
    if (state.disabled || next?.allow_capture === false) state.commitOwed = null;
    state.config.peerId = next ? "" : state.upstreamPeerId;
    state.config.legacyPeerId = next ? "" : state.upstreamLegacyPeerId;
    state.ready = false;
    state.profileBlock = "";
    state.profileDelivered = false;
    return state;
  }

  async initialize(agent) {
    const state = this.stateFor(agent.session);
    return this.ensureState(state);
  }

  async ensureState(state) {
    if (state.disabled) return state;
    if (state.ready) return state;
    if (state.initializing) return state.initializing;
    state.initializing = this.initializeState(state).finally(() => {
      state.initializing = null;
    });
    return state.initializing;
  }

  async initializeState(state) {
    state.initializationRetryable = false;
    const health = await this.client.healthResult();
    if (!health.ok) {
      state.initializationRetryable = isRetryableFailure(health);
      return state;
    }
    const ensured = await this.client.ensureSessionResult(
      state.ovSessionId,
      state.config.peerId,
      state.memoryPolicy,
    );
    if (
      !ensured.ok
      && !(ensured.status === 409 && ensured.error?.code === "ALREADY_EXISTS")
    ) {
      state.initializationRetryable = isRetryableFailure(ensured);
      return state;
    }
    if (isCaptureEnabled(state.config) && state.memoryScope?.allow_capture !== false) {
      await this.replayPendingQueue();
    }
    await this.refreshPendingState(state);
    if (state.memoryScope?.allow_read === false) {
      state.profileBlock = "";
    } else {
      const profile = await buildProfileBlock(
        // The permit manager keys the authority lookup by the ACTUAL DSH session
        // id; the OV id on the wire and the actor peer are not identities.
        (path, init, options) => this.client.fetchJSON(path, init, { ...(options ?? {}), dshSessionId: state.dshSessionId }),
        state.config.profileTokenBudget,
        state.config.peerId,
        { ...state.config, memoryPeerId: state.memoryPeerId, ...(state.memoryPeerId ? { skillCatalog: false } : {}) },
      );
      state.profileBlock = profile?.block
        ? [
            '<openviking-context source="profile">',
            profile.block,
            "</openviking-context>",
          ].join("\n")
        : "";
    }
    state.ready = true;
    return state;
  }

  async profileMessage(agent) {
    const state = this.refreshScope(this.stateFor(agent.session));
    if (state.disabled || state.memoryScope?.allow_read === false) return null;
    await this.ensureState(state);
    if (!state.ready || !state.profileBlock || state.profileDelivered) return null;
    if (hasStartupProfile(agent)) {
      state.profileDelivered = true;
      return null;
    }
    state.profileDelivered = true;
    return pluginMessage(state.profileBlock, { form: "instructions" });
  }

  async recallMessage(agent, messages) {
    const state = this.refreshScope(this.stateFor(agent.session));
    if (state.disabled || state.memoryScope?.allow_read === false) return null;
    await this.ensureState(state);
    if (state.disabled || !state.ready || !isRecallEnabled(state.config)) return null;
    const query = promptText(messages);
    if (!query || query.length < state.config.minQueryLength) return null;
    const block = await buildRecallBlock(
      // Same binding as profile: permit lookups use the actual DSH session id,
      // never the derived OV session id or the actor peer.
      (path, init, options) => this.client.fetchJSON(path, init, { ...(options ?? {}), dshSessionId: state.dshSessionId }),
      state.config,
      query,
      {
        actorPeerId: state.config.peerId,
        legacyPeerId: state.config.legacyPeerId,
        memoryPeerId: state.memoryPeerId,
        sessionId: state.ovSessionId,
        excludeUris: state.config.recallExcludeUris,
        log: (stage, data) => this.log(stage, data),
      },
    );
    return block ? pluginMessage(block, { form: "recall" }) : null;
  }

  capture(session, event) {
    const state = this.refreshScope(this.stateFor(session));
    if (state.disabled || state.memoryScope?.allow_capture === false) return;
    if (!isCaptureEnabled(state.config)) return;
    let payload = captureEvent(event, state.config, state.toolNames);
    if (!payload) return;
    const withPeer = (value) => (
      state.memoryPeerId && value && typeof value === "object" && !Array.isArray(value)
        ? { ...value, peer_id: state.memoryPeerId }
        : value
    );
    payload = withPeer(payload);
    // Content attribution only: the stable member id is bound by the SA's canonical inbound,
    // never derived from the prompt or model text. It must not become a peer/authorization value.
    payload = withMemberId(payload, this.hooks?.resolveMemberId?.(session.id, event));
    // R4 W1: the canonical-capture gate runs BEFORE any queueing — a non-canonical
    // or duplicate event never reaches the pending queue or the provider. Files
    // and other non-text parts are reduced to delivery metadata here.
    if (this.broker) {
      const decision = this.broker.authorizeCapture({ event, payload, sessionId: state.ovSessionId, dshSessionId: state.dshSessionId });
      if (decision === "defer") {
        // Assistant final whose Outbox receipt is not confirmed yet. Keep it in the pending queue with its DSH message
        // id; the replay gate re-reads the authority and only a durable `sent` receipt lets it reach the provider.
        const messageId = captureEventId(event);
        if (typeof messageId === "string" && messageId !== "") {
          const reduced = typeof this.hooks.reduceToDeliveryMetadata === "function"
            ? this.hooks.reduceToDeliveryMetadata(payload)
            : payload;
          const marked = { ...reduced, myfish_capture: { message_id: messageId, dsh_session_id: state.dshSessionId } };
          this.enqueueWrite(state, () => this.enqueuePendingMessage(state, marked));
          this.scheduleDeferredReplay(state);
        }
        return;
      }
      if (decision !== true) return;
      // Canonical payload substitution: an admitted event may be stored as its verbatim inbound text, never as the
      // Router's prompt wrapper. A null answer keeps the captured payload unchanged.
      const canonical = typeof this.broker.capturePayload === "function"
        ? this.broker.capturePayload({ event, payload, sessionId: state.ovSessionId })
        : null;
      if (canonical && typeof canonical === "object") payload = canonical;
      if (typeof this.hooks.reduceToDeliveryMetadata === "function") {
        payload = this.hooks.reduceToDeliveryMetadata(payload);
      }
      payload = withPeer(payload);
      // Canonical substitution may have dropped the attribution; re-attach it.
      payload = withMemberId(payload, this.hooks?.resolveMemberId?.(session.id, event));
    }
    this.enqueueWrite(state, async () => {
      if (state.hasPendingWrites) {
        await this.enqueuePendingMessage(state, payload);
        return;
      }
      if (!state.ready && !(await this.ensureState(state)).ready) {
        if (state.initializationRetryable) {
          await this.enqueuePendingMessage(state, payload);
        }
        return;
      }
      if (state.hasPendingWrites) {
        await this.enqueuePendingMessage(state, payload);
        return;
      }
      const response = await this.client.addMessage(
        state.ovSessionId,
        payload,
        state.config.peerId,
      );
      if (isRetryableFailure(response)) {
        await this.enqueuePendingMessage(state, payload);
      }
    });
  }

  maybeCommit(session, event) {
    if (event.type !== "turn/end") return;
    const state = this.refreshScope(this.stateFor(session));
    if (state.disabled || state.memoryScope?.allow_capture === false) {
      state.commitOwed = null;
      return;
    }
    if (!isCaptureEnabled(state.config)) return;
    this.enqueueWrite(state, async () => {
      const turnThreshold = Number(state.config.commitTurnThreshold) || 0;
      if (turnThreshold > 0) state.turnsSinceCommit += 1;
      if (state.hasPendingWrites) {
        // The pending queue still owns part of this turn (a deferred assistant
        // final or a failed write). Record the owed commit with the exact
        // Session/scope snapshot and the ORIGINAL threshold; a later authorized
        // replay re-verifies them before committing. Dropping this here is the
        // W1 bug: dispose is already too late (revoked authority denies it).
        this.deferCommit(state);
        return;
      }
      const force = turnThreshold > 0 && state.turnsSinceCommit >= turnThreshold;
      await this.commitTurn(state, force ? 0 : state.config.commitTokenThreshold);
    });
  }

  /** Record the commit one turn still owes after its pending writes replay. */
  deferCommit(state) {
    const turnThreshold = Number(state.config.commitTurnThreshold) || 0;
    state.commitOwed = {
      dshSessionId: state.dshSessionId,
      memoryScope: state.memoryScope ?? null,
      threshold: Number(state.config.commitTokenThreshold) || 0,
      force: turnThreshold > 0 && state.turnsSinceCommit >= turnThreshold,
      at: Date.now(),
    };
    this.log("commit_owed", {
      sessionId: state.ovSessionId,
      pending: state.hasPendingWrites,
      threshold: state.commitOwed.threshold,
    });
  }

  /**
   * Commit one turn if the provider's pending-token count already met the
   * threshold. Clears the owed marker first so a duplicate trigger (drainer,
   * deferred replay, restart or a second turn/end) can never commit twice.
   */
  async commitTurn(state, threshold) {
    state.commitOwed = null;
    if (state.disabled || state.memoryScope?.allow_capture === false || !isCaptureEnabled(state.config)) return false;
    const metadata = await this.client.getSession(
      state.ovSessionId,
      state.config.peerId,
    );
    const pendingTokens = Number(metadata?.pending_tokens || 0);
    if (!(pendingTokens >= threshold)) {
      this.log("commit_skipped_threshold", {
        sessionId: state.ovSessionId,
        pending_tokens: pendingTokens,
        threshold,
      });
      return false;
    }
    const response = await this.client.commitSession(
      state.ovSessionId,
      state.config.peerId,
      { memoryPolicy: state.memoryPolicy, dshSessionId: state.dshSessionId },
    );
    this.log("commit", {
      sessionId: state.ovSessionId,
      ok: response.ok,
      trace_id: response.result?.trace_id || response.traceId,
      error: response.ok ? undefined : response.error?.message || response.error?.code,
    });
    if (isRetryableFailure(response)) {
      await this.enqueueFinalCommit(state, { keep_recent_count: 0, memory_policy: state.memoryPolicy });
    }
    if (response.ok === true) state.turnsSinceCommit = 0;
    return response.ok === true;
  }

  /**
   * Re-check one recorded owed commit after the pending queue drained for this
   * Session. The live authority is re-read (a revoked or changed audience wins
   * over the recorded snapshot), the Session generation proxy is the scope
   * snapshot itself (the SA authority returns the same scope only while the
   * recorded generation is current), and the threshold is the ORIGINAL one.
   */
  async checkOwedCommit(state) {
    const owed = state.commitOwed;
    if (!owed) return;
    if (state.disposing) {
      state.commitOwed = null;
      return;
    }
    this.refreshScope(state);
    if (state.disabled || state.memoryScope?.allow_capture === false || !isCaptureEnabled(state.config)) {
      state.commitOwed = null;
      this.log("commit_owed_dropped", {
        sessionId: state.ovSessionId,
        reason: state.disabled ? "scope_revoked" : state.memoryScope?.allow_capture === false ? "capture_not_allowed" : "capture_disabled",
      });
      return;
    }
    if (state.dshSessionId !== owed.dshSessionId || !sameScope(owed.memoryScope, state.memoryScope)) {
      state.commitOwed = null;
      this.log("commit_owed_dropped", {
        sessionId: state.ovSessionId,
        reason: "scope_or_generation_changed",
      });
      return;
    }
    // Still queued (a held/unauthorized entry or a new failure): the replay was
    // not the authorized drain this owed commit is waiting for.
    if (state.hasPendingWrites) return;
    if (!state.ready) {
      const initialized = await this.ensureState(state);
      if (!initialized.ready) {
        if (!state.initializationRetryable) {
          state.commitOwed = null;
          this.log("commit_owed_dropped", {
            sessionId: state.ovSessionId,
            reason: "provider_unavailable",
          });
        }
        return;
      }
      // Initialization re-reads the authority and can replay the queue itself.
      this.refreshScope(state);
      if (state.disabled || state.memoryScope?.allow_capture === false
        || state.dshSessionId !== owed.dshSessionId || !sameScope(owed.memoryScope, state.memoryScope)) {
        state.commitOwed = null;
        this.log("commit_owed_dropped", {
          sessionId: state.ovSessionId,
          reason: state.disabled || state.memoryScope?.allow_capture === false
            ? "capture_not_allowed"
            : "scope_or_generation_changed",
        });
        return;
      }
      if (state.hasPendingWrites) return;
    }
    await this.commitTurn(state, owed.force === true ? 0 : owed.threshold);
  }

  /**
   * Give every Session with an owed commit one more chance after a replay run.
   * The latch is refreshed first so the check sees the queue as it is now; the
   * check itself is appended to the Session's write chain (never awaited here,
   * because this sweep can run inside that chain).
   */
  async sweepOwedCommits() {
    for (const state of [...this.states.values()]) {
      if (state.disposing || !state.commitOwed) continue;
      try {
        await this.refreshPendingState(state);
      } catch (error) {
        this.log("commit_owed_sweep_error", {
          sessionId: state.ovSessionId,
          error: error instanceof Error ? error.message : String(error),
        });
        continue;
      }
      if (state.disposing || !state.commitOwed) continue;
      // Run the check even while the queue still holds items: the check drops a
      // revoked/changed scope BEFORE it decides to wait, so a stale owed marker
      // can never survive a revocation and revive on a later replay.
      this.enqueueWrite(state, () => this.checkOwedCommit(state));
    }
  }

  dispose(session) {
    const state = this.states.get(session.id);
    if (!state) return;
    if (state.disabled) {
      this.states.delete(session.id);
      return;
    }
    if (state.disposing) return state.disposing;
    state.disposing = (async () => {
      this.refreshScope(state);
      this.enqueueWrite(state, async () => {
        if (state.disabled || state.memoryScope?.allow_capture === false || !isCaptureEnabled(state.config)) return;
        const commitPayload = { keep_recent_count: 0, memory_policy: state.memoryPolicy };
        if (state.hasPendingWrites) {
          await this.enqueueFinalCommit(state, commitPayload);
          return;
        }
        if (!state.ready && !(await this.ensureState(state)).ready) return;
        const response = await this.client.commitSession(
          state.ovSessionId,
          state.config.peerId,
          { timeoutMs: Math.min(3000, Number(state.config.requestTimeoutMs) || 3000), memoryPolicy: state.memoryPolicy, dshSessionId: state.dshSessionId },
        );
        this.log("shutdown_commit", {
          sessionId: state.ovSessionId,
          ok: response.ok,
          trace_id: response.result?.trace_id || response.traceId,
        });
        if (isRetryableFailure(response)) {
          await this.enqueueFinalCommit(state, commitPayload);
        }
      });
      try {
        await state.writes;
      } finally {
        if (state.deferredTimer) {
          clearTimeout(state.deferredTimer);
          state.deferredTimer = null;
        }
        if (this.states.get(session.id) === state) this.states.delete(session.id);
      }
    })();
    return state.disposing;
  }

  async disposeAll() {
    await Promise.all([...this.states.values()].map(state => this.dispose({
      id: state.dshSessionId,
    })));
  }

  /**
   * One bounded, unref'd retry shortly after a deferral: the Dialogue turn usually hands the final text to the Outbox
   * within milliseconds, so a single 2s replay attempt turns `pending` into `sent` without polling forever. If the
   * receipt is still not confirmed, the item simply stays queued for the normal session-start/drainer replay.
   */
  scheduleDeferredReplay(state) {
    if (state.deferredTimer) return;
    const parsed = parseInt(process.env.OPENVIKING_DEFERRED_REPLAY_MS || "", 10);
    const delayMs = Number.isFinite(parsed) && parsed >= 0 ? parsed : 2000;
    const timer = setTimeout(() => {
      state.deferredTimer = null;
      if (state.disposing) return;
      this.replayPendingQueue({ consumeRetries: false })
        .then(() => this.refreshPendingState(state))
        .catch(error => this.log("deferred_replay_error", {
          sessionId: state.ovSessionId,
          error: error instanceof Error ? error.message : String(error),
        }));
    }, delayMs);
    timer.unref?.();
    state.deferredTimer = timer;
  }

  enqueueWrite(state, operation) {
    state.writes = state.writes
      .then(operation)
      .catch(error => this.log("write_error", {
        sessionId: state.ovSessionId,
        error: error instanceof Error ? error.message : String(error),
      }));
  }

  async enqueuePending(state, type, payload) {
    const createdAt = Math.max(Date.now(), state.pendingCreatedAt + 1);
    state.pendingCreatedAt = createdAt;
    // Under the myfish broker every write carries the Session id and the scope
    // snapshot it was captured under, so replay can re-authorize it later. With
    // no broker (upstream plugin) the entry stays exactly upstream-shaped.
    const provenance = this.broker
      ? { dshSessionId: state.dshSessionId, memoryScope: state.memoryScope }
      : {};
    const result = await enqueue(type, state.ovSessionId, payload, { createdAt, ...provenance });
    if (result.ok) {
      // Log the latch transition only: every message that follows while the
      // latch holds takes the cheap enqueue path, so this fires once per
      // outage, not once per message.
      if (!state.hasPendingWrites) {
        this.log("pending_latched", { sessionId: state.ovSessionId, type });
      }
      state.hasPendingWrites = true;
    }
    if (!result.ok) {
      this.log("pending_enqueue_error", {
        sessionId: state.ovSessionId,
        type,
        error: result.error,
      });
    }
    return result;
  }

  async enqueueFinalCommit(state, payload) {
    await this.removePendingCommits(state);
    return this.enqueuePending(state, "commitSession", payload);
  }

  async enqueuePendingMessage(state, payload) {
    const result = await this.enqueuePending(state, "addMessage", payload);
    if (result.ok) await this.removePendingCommits(state);
    return result;
  }

  async removePendingCommits(state) {
    const pending = await listPending();
    for (const item of pending) {
      if (
        item.entry?.type === "commitSession"
        && item.entry.sessionId === state.ovSessionId
      ) {
        await dequeue(item.filename);
      }
    }
  }

  async refreshPendingState(state) {
    const wasPending = state.hasPendingWrites;
    const pending = (await listPending()).filter(
      item => item.entry?.sessionId === state.ovSessionId
        && !this.heldKeys.has(item.entry?.dedupKey)
        && !this.heldKeys.has(item.filename),
    );
    state.hasPendingWrites = pending.length > 0;
    state.pendingCreatedAt = pending.reduce(
      (latest, item) => Math.max(latest, Number(item.entry?.createdAt || 0)),
      state.pendingCreatedAt,
    );
    // Only the flip back to direct sends is logged: the recovery moment that
    // proves the drainer worked, once per outage.
    if (wasPending && !state.hasPendingWrites) {
      this.log("pending_cleared", { sessionId: state.ovSessionId });
    }
  }

  /**
   * Replay the pending queue through this runtime's client. The session-start
   * path calls it without options and keeps consuming retries; the drainer
   * passes consumeRetries:false so transient failures stay retryable.
   */
  async replayPendingQueue(options = {}) {
    const settings = this.broker
      ? {
          ...options,
          authorizeEntry: entry => this.authorizeReplayEntry(entry),
          onHeld: (entry, reason, filename) => {
            this.heldKeys.add(entry?.dedupKey || filename);
            this.log("pending_held", { type: entry?.type, sessionId: entry?.sessionId, reason, filename });
          },
          // The queue entry carries the ORIGINAL DSH session id: that is the
          // key for the permit lookup (authorized entries are always scoped,
          // so no actor view may be inferred from the boot-time workspace peer).
          entryOptions: entry => ({
            dshSessionId: typeof entry?.dshSessionId === "string" ? entry.dshSessionId : "",
            actorPeerId: "",
          }),
        }
      : options;
    const result = await replayPending(
      (path, init, transportOptions) => this.client.fetchJSON(path, init, transportOptions),
      (stage, data) => this.log(stage, data),
      settings,
    );
    // A replay is the only event that can turn a deferred turn/end into a
    // committable one. Do it here, immediately, instead of waiting for the
    // next turn or dispose (the W1 blocker).
    await this.sweepOwedCommits();
    return result;
  }

  /**
   * Re-authorize one queued write before it is sent. See replay-scope.mjs: a
   * queue entry is replayable only when its original DSH Session still has the
   * SAME scoped authority now; no provenance / none / changed audience holds it.
   */
  authorizeReplayEntry(entry) {
    if (this.broker?.allowRestore?.(entry) === false) {
      return { allow: false, reason: "revocation_restore_blocked" };
    }
    return authorizePendingReplay(entry, {
      resolveMemoryScope: id => this.hooks?.resolveMemoryScope?.(id) ?? null,
      deriveSessionId: deriveDshSessionId,
    });
  }


  /**
   * One drainer tick, following the session-start replay flow: probe health
   * first and only replay when the server answers. Replays run without
   * consuming retry budgets, then every session's latch is re-derived from
   * the queue. An empty queue clears the latches with zero HTTP traffic, so
   * once a transient write failure recovers, capture and commit resume on
   * their own without restarting the long-lived dsh process.
   */
  async drainTick() {
    if (this.drainRunning) return;
    this.drainRunning = true;
    try {
      // Strict v2 withdrawals are relayed on this bounded tick even when the
      // user never reads or the pending queue is empty. The relay keeps its
      // own single-flight/state; a failure closes strict permits and retries
      // on the next tick without logging provider detail.
      if (typeof this.hooks?.authoritySync === "function") {
        try {
          await this.hooks.authoritySync();
        } catch {
          this.log("authority_sync_error", {});
        }
      }
      const pending = await listPending();
      if (pending.length > 0) {
        const health = await this.client.healthResult();
        if (!health.ok) {
          // Only the flip into the outage is logged, not every 60s probe.
          if (this.drainHealth !== false) {
            this.log("drain_health_down", { status: health.status || 0 });
          }
          this.drainHealth = false;
        } else {
          if (this.drainHealth === false) {
            this.log("drain_health_restored", {});
          }
          this.drainHealth = true;
          await this.replayPendingQueue({ consumeRetries: false });
        }
      }
      for (const state of this.states.values()) {
        await this.refreshPendingState(state);
      }
      // A deferred turn/end can be owed even when the pending queue is empty:
      // the assistant capture may have been written directly, so no replay (and
      // therefore no sweep from replayPendingQueue) will ever run. Sweep here on
      // every drain tick so the owed commit is not stranded until the next turn.
      await this.sweepOwedCommits();
    } finally {
      this.drainRunning = false;
    }
  }

  /**
   * Start the background drainer. The interval is fixed per process; each tick
   * is single-flight, so a slow replay run never overlaps the next one.
   */
  startDrainer() {
    if (this.drainTimer) return this.drainTimer;
    const parsed = parseInt(process.env.OPENVIKING_PENDING_DRAIN_INTERVAL_MS || "", 10);
    const intervalMs = Number.isFinite(parsed) && parsed > 0 ? parsed : 60000;
    this.drainTimer = setInterval(() => {
      this.drainPromise = this.drainTick().catch(error => this.log("drain_error", {
        error: error instanceof Error ? error.message : String(error),
      }));
    }, intervalMs);
    this.drainTimer.unref?.();
    return this.drainTimer;
  }

  stopDrainer() {
    if (!this.drainTimer) return;
    clearInterval(this.drainTimer);
    this.drainTimer = null;
  }

  async flush(session) {
    const state = this.states.get(session.id);
    if (state) await state.writes;
  }

  log(stage, data) {
    this.logger?.debug?.(`[openviking:dsh] ${stage} ${JSON.stringify(data)}`);
  }
}

function hasStartupProfile(agent) {
  const session = agent.session;
  const ownEvents = typeof session?.ownEvents === "function"
    ? session.ownEvents()
    : (session?.events || []).slice(session?.header?.seedLength ?? 0);
  const inHistory = ownEvents.some(event => (
    event?.type === "user/message" && isStartupProfile(event.data)
  ));
  if (inHistory) return true;
  return [agent.inbox?.nextTurn, agent.inbox?.nextStep].some(messages => (
    (messages || []).some(isStartupProfile)
  ));
}

function isStartupProfile(message) {
  return isOpenVikingPluginMessage(message)
    && message.source.form === "instructions";
}

/** Exact scope equality: `allow_self` and the ordered peer list both decide the audience. */
function sameScope(left, right) {
  return JSON.stringify(left ?? null) === JSON.stringify(right ?? null);
}
