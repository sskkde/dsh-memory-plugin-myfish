import { randomUUID } from "node:crypto";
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
import { effectiveMemoryScope, memoryPolicyFor, normalizeMemoryScope, refreshedEffectiveScope } from "./src/myfish/memory-scope.mjs";
import { isMemoryUriInRoots, isSafeMemoryId, memoryRootsForScope } from "./src/myfish/access-view.mjs";
import { authorizePendingReplay } from "./src/myfish/replay-scope.mjs";

/** Assistant-final events: DSH nests the message under `data.message`; fixture shapes put the role on `data`. */
function isAssistantMessageEvent(event) {
  return event?.data?.message?.role === "assistant"
    || (event?.type === "assistant/message" && event?.data?.role === "assistant");
}

/** Whether an assistant payload carries any non-empty text part (legacy payloads may still carry a `content` string). */
function hasNonEmptyAssistantText(payload) {
  const parts = Array.isArray(payload?.parts) ? payload.parts : [];
  if (parts.some(part => part?.type === "text" && typeof part.text === "string" && part.text !== "")) return true;
  return typeof payload?.content === "string" && payload.content !== "";
}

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
    // Diagnostic/control surface (read-only snapshot + controlled triggers).
    this.lastDrainAt = null;
    this.lastDrainSummary = null;
    this.lastCommitAt = null;
    this.lastHealth = null;
    this.healthProbe = null;
    this.manualDrainPromise = null;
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
      idleCommitTimer: null,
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
    if (state.disabled || next?.allow_capture === false) {
      state.commitOwed = null;
      this.clearIdleCommit(state);
    }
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
    const assistantEvent = isAssistantMessageEvent(event);
    let payload = captureEvent(event, state.config, state.toolNames);
    if (!payload) {
      // A tool-only assistant final has no text for the upstream extractor. Under the broker the authority may still
      // bind the actually delivered bubbles' canonical text (multi-bubble tool loop, docs #32), so a minimal skeleton
      // goes to the capture gate. Every other event keeps the historical early return, and an explicit
      // captureAssistantTurns=false still wins.
      if (!this.broker || !assistantEvent || state.config.captureAssistantTurns === false) return;
      payload = { role: "assistant", parts: [] };
    }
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
          this.scheduleIdleCommit(state);
          this.scheduleDeferredReplay(state);
        }
        return;
      }
      if (decision !== true) return;
      // Canonical payload substitution: an admitted event may be stored as its verbatim inbound text, never as the
      // Router's prompt wrapper. A null answer keeps the captured payload unchanged.
      const canonical = typeof this.broker.capturePayload === "function"
        ? this.broker.capturePayload({ event, payload, sessionId: state.ovSessionId, dshSessionId: state.dshSessionId })
        : null;
      if (canonical && typeof canonical === "object") payload = canonical;
      if (typeof this.hooks.reduceToDeliveryMetadata === "function") {
        payload = this.hooks.reduceToDeliveryMetadata(payload);
      }
      payload = withPeer(payload);
      // Canonical substitution may have dropped the attribution; re-attach it.
      payload = withMemberId(payload, this.hooks?.resolveMemberId?.(session.id, event));
      // Never write an empty assistant message: a tool-only skeleton without authoritative text (all bubbles
      // dropped/withdrawn, or a legacy authority with no `text`) has nothing to store.
      if (payload?.role === "assistant" && !hasNonEmptyAssistantText(payload)) return;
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
    this.scheduleIdleCommit(state);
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
        this.scheduleIdleCommit(state);
        return;
      }
      const force = turnThreshold > 0 && state.turnsSinceCommit >= turnThreshold;
      let commitTriggered = false;
      const committed = await this.commitTurn(state, force ? 0 : state.config.commitTokenThreshold, {
        onCommitTriggered: () => {
          commitTriggered = true;
        },
      });
      if (!commitTriggered && !committed) this.scheduleIdleCommit(state);
    });
  }

  /**
   * Arm/reset the per-Session idle-commit debounce. Only an eligible Session
   * with a positive `commitIdleMs` gets a timer; the timer is unreferenced so
   * it never keeps the host process alive on shutdown.
   */
  scheduleIdleCommit(state) {
    const idleMs = Number(state.config?.commitIdleMs) || 0;
    if (
      !(idleMs > 0)
      || state.disabled
      || state.memoryScope?.allow_capture === false
      || !isCaptureEnabled(state.config)
    ) {
      return;
    }
    this.clearIdleCommit(state);
    const timer = setTimeout(() => {
      if (state.idleCommitTimer === timer) state.idleCommitTimer = null;
      this.handleIdleCommitTimeout(state);
    }, idleMs);
    timer.unref?.();
    state.idleCommitTimer = timer;
  }

  /** Disarm the idle-commit debounce, if one is pending. */
  clearIdleCommit(state) {
    if (!state.idleCommitTimer) return;
    clearTimeout(state.idleCommitTimer);
    state.idleCommitTimer = null;
  }

  /**
   * Run the idle commit serially in the Session's write chain. The live scope
   * is re-checked first (a revoked/changed authority wins over the timer), a
   * still-queued write defers the commit to `checkOwedCommit`, and the direct
   * path requires at least one pending token so it can never commit an empty
   * session. `commitTurn(state, 1)` — never 0 — is what enforces that floor.
   */
  handleIdleCommitTimeout(state) {
    this.enqueueWrite(state, async () => {
      await this.refreshScope(state);
      if (
        state.disposing
        || state.disabled
        || state.memoryScope?.allow_capture === false
        || !isCaptureEnabled(state.config)
      ) {
        return;
      }
      if (state.hasPendingWrites) {
        this.deferCommit(state, true);
        return;
      }
      await this.commitTurn(state, 1);
    });
  }

  /** Record the commit one turn still owes after its pending writes replay. */
  deferCommit(state, force = false) {
    const turnThreshold = Number(state.config.commitTurnThreshold) || 0;
    state.commitOwed = {
      dshSessionId: state.dshSessionId,
      memoryScope: state.memoryScope ?? null,
      threshold: Number(state.config.commitTokenThreshold) || 0,
      force: force === true || (turnThreshold > 0 && state.turnsSinceCommit >= turnThreshold),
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
  async commitTurn(state, threshold, options = {}) {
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
    this.clearIdleCommit(state);
    options.onCommitTriggered?.();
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
    if (response.ok === true) {
      state.turnsSinceCommit = 0;
      this.lastCommitAt = Date.now();
    }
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
    this.clearIdleCommit(state);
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
        if (response.ok === true) this.lastCommitAt = Date.now();
        if (isRetryableFailure(response)) {
          await this.enqueueFinalCommit(state, commitPayload);
        }
      });
      try {
        await state.writes;
      } finally {
        this.clearIdleCommit(state);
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
            // Stable OV session id the entry was queued under: the replay dedup key and session path identity,
            // never the actor peer id.
            ovSessionId: typeof entry?.sessionId === "string" ? entry.sessionId : "",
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
    if (this.drainRunning) return null;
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
      let replay = null;
      if (pending.length > 0) {
        const health = typeof this.client.healthResult === "function"
          ? await this.client.healthResult()
          : { ok: true, status: 0 };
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
          replay = await this.replayPendingQueue({ consumeRetries: false });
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
      const remaining = await listPending();
      this.lastDrainAt = Date.now();
      this.lastDrainSummary = {
        ok: this.drainHealth !== false,
        health: this.drainHealth === null ? "unknown" : (this.drainHealth ? "ok" : "down"),
        replayed: Number(replay?.replayed ?? 0),
        failed: Number(replay?.failed ?? 0),
        skipped: Number(replay?.skipped ?? 0),
        held: Number(replay?.held ?? 0),
        pendingQueueCount: remaining.length,
        heldCount: this.heldKeys.size,
        drainedAt: new Date(this.lastDrainAt).toISOString(),
      };
      return this.lastDrainSummary;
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

  /** Which deployment mode the control console should report. */
  controlMode() {
    const mode = this.hooks?.control?.mode;
    if (mode === "upstream" || mode === "myfish_standard" || mode === "myfish_strict_v2") return mode;
    // A composed broker with a live strict authority is strict-v2 even when the
    // host did not pass an explicit mode hint.
    if (this.broker?.permits?.strictSnapshot?.()) return "myfish_strict_v2";
    return this.broker === null ? "upstream" : "myfish_standard";
  }

  strictEnabled() {
    const flag = this.hooks?.control?.strictEnabled;
    if (typeof flag === "boolean") return flag;
    return this.controlMode() === "myfish_strict_v2";
  }

  /**
   * Strictly redacted diagnostics for the unified MyFish console.
   *
   * Every field here is a scalar, a count or a value copied from
   * `config.effectiveConfig` (which never contains `apiKey`). The raw config
   * object is deliberately never returned or spread: it holds the credential
   * chain's resolved key. The endpoint is stripped of userinfo and of any
   * credential-looking query parameter before it leaves this method.
   */
  async getControlSnapshot() {
    const pending = await listPending();
    const sessions = [...this.states.values()];
    return {
      connected: this.client?.connected === true,
      drainHealth: this.drainHealth === null ? "unknown" : (this.drainHealth ? "ok" : "down"),
      mode: this.controlMode(),
      strictEnabled: this.strictEnabled(),
      endpoint: sanitizeEndpoint(this.config?.baseUrl || this.config?.endpoint || ""),
      activeSessions: {
        total: sessions.length,
        ready: sessions.filter(state => state.ready === true).length,
        pendingWrites: sessions.filter(state => state.hasPendingWrites === true).length,
        disabled: sessions.filter(state => state.disabled === true).length,
      },
      pendingQueueCount: pending.length,
      heldCount: this.heldKeys.size,
      lastCommitAt: this.lastCommitAt === null ? null : new Date(this.lastCommitAt).toISOString(),
      effectiveConfig: clonePlain(this.config?.effectiveConfig ?? {}),
      overrideConflicts: clonePlain(this.config?.overrideConflicts ?? []),
    };
  }

  /**
   * Trigger one immediate `/health` probe. Concurrent callers share the same
   * in-flight probe (single-flight), and the promise is cleared once it settles
   * so a later call probes again rather than returning stale health forever.
   */
  async checkHealthNow() {
    if (this.healthProbe !== null) return this.healthProbe;
    this.healthProbe = (async () => {
      let response;
      try {
        response = await this.client.healthResult();
      } catch {
        response = { ok: false, status: 0 };
      }
      const summary = {
        ok: response?.ok === true,
        status: Number(response?.status) || 0,
        checkedAt: new Date().toISOString(),
      };
      this.lastHealth = summary;
      return summary;
    })().finally(() => {
      this.healthProbe = null;
    });
    return this.healthProbe;
  }

  /**
   * Trigger one immediate pending-queue drain. It follows the same drainer tick
   * as the background interval (health first, then authorized replay), and is
   * single-flight: two concurrent panel clicks share one run.
   */
  async triggerDrainNow() {
    if (this.manualDrainPromise !== null) return this.manualDrainPromise;
    this.manualDrainPromise = (async () => {
      if (this.drainRunning) {
        await this.drainPromise.catch(() => {});
      } else {
        this.drainPromise = this.drainTick().catch(error => {
          this.log("drain_error", {
            error: error instanceof Error ? error.message : String(error),
          });
          return null;
        });
        await this.drainPromise;
      }
      if (this.lastDrainSummary !== null) return { ...this.lastDrainSummary };
      const pending = await listPending();
      return {
        ok: this.drainHealth !== false,
        health: this.drainHealth === null ? "unknown" : (this.drainHealth ? "ok" : "down"),
        replayed: 0,
        failed: 0,
        skipped: 0,
        held: 0,
        pendingQueueCount: pending.length,
        heldCount: this.heldKeys.size,
        drainedAt: new Date().toISOString(),
      };
    })().finally(() => {
      this.manualDrainPromise = null;
    });
    return this.manualDrainPromise;
  }

  /**
   * Format structured BaseProfileFields into the canonical "主人档案声明" and
   * write it through the same controlled Session channel capture/commit use.
   *
   * Degradation is part of the contract: an explicitly disabled OV, an
   * unreachable provider, a strict-v2 cold start without a canonical
   * `maintenanceScopeInputsV2` source, a broker/revocation denial and a
   * validation failure all come back as a status object — this method never
   * throws into the caller that is trying to save the profile locally.
   *
   * `options.dshSessionId` is optional and only used as the server-side permit
   * lookup key; the declaration itself lives in a dedicated profile Session so
   * a profile edit never commits unrelated live turns.
   */
  async syncOwnerProfile(input, options = {}) {
    try {
      const fields = normalizeOwnerProfileFields(input);
      if (fields === null) return { status: "failed", reason: "invalid_profile_fields" };
      if (this.config?.enabled === false) return { status: "local_only", reason: "ov_disabled" };
      const dshSessionId = typeof options?.dshSessionId === "string"
        ? options.dshSessionId
        : (typeof input?.dshSessionId === "string" ? input.dshSessionId : "");
      if (this.strictEnabled()) {
        const source = await this.resolveStrictSource(dshSessionId);
        if (source === null) {
          // Strict v2 has no canonical pre-existing source to write against, so
          // the declaration stays local instead of pretending a retry can help.
          return { status: "local_only", reason: "strict_v2_source_unavailable" };
        }
      }
      if (typeof this.client.healthResult === "function") {
        const health = await this.checkHealthNow();
        if (!health.ok) {
          return {
            status: isRetryableFailure(health) ? "pending_retry" : "failed",
            reason: health.status === 0 ? "ov_unreachable" : "ov_health_rejected",
          };
        }
      }
      const statement = formatOwnerProfileStatement(fields);
      const ovSessionId = deriveDshSessionId(OWNER_PROFILE_SESSION_ID);
      const ensure = await this.client.ensureSessionResult(
        ovSessionId,
        this.config?.peerId ?? "",
        OWNER_PROFILE_MEMORY_POLICY,
      );
      if (!ensure?.ok && !(ensure?.status === 409 && ensure?.error?.code === "ALREADY_EXISTS")) {
        return this.profileSyncFailure(ensure);
      }
      const payload = {
        role: "user",
        parts: [{ type: "text", text: statement }],
        created_at: new Date().toISOString(),
      };
      if (this.config?.peerId) payload.peer_id = this.config.peerId;
      const write = await this.client.addMessage(ovSessionId, payload, this.config?.peerId ?? "");
      if (!write?.ok) return this.profileSyncFailure(write);
      const commit = await this.client.commitSession(ovSessionId, this.config?.peerId ?? "", {
        memoryPolicy: OWNER_PROFILE_MEMORY_POLICY,
        ...(dshSessionId ? { dshSessionId } : {}),
      });
      if (!commit?.ok) return this.profileSyncFailure(commit);
      this.lastCommitAt = Date.now();
      return { status: "synced" };
    } catch {
      // Never surface provider detail (or a stack) through the profile API.
      return { status: "failed", reason: "unexpected_error" };
    }
  }

  /** strict-v2 requires a pre-existing canonical source for the bound Session. */
  async resolveStrictSource(dshSessionId) {
    const strictInputs = this.hooks?.control?.strictInputs;
    if (typeof strictInputs === "function") {
      try {
        return await strictInputs(dshSessionId);
      } catch {
        return null;
      }
    }
    const permits = this.broker?.permits;
    if (permits && typeof permits._inputsFor === "function") {
      try {
        return await permits._inputsFor(dshSessionId, "maintenanceScopeInputsV2");
      } catch {
        return null;
      }
    }
    return null;
  }

  /** Translate one controlled-channel refusal into the profile sync contract. */
  profileSyncFailure(response) {
    const code = typeof response?.error?.code === "string" ? response.error.code : "";
    if (code === "MYFISH_PERMIT_UNAVAILABLE") {
      return { status: "pending_retry", reason: "strict_v2_permit_unavailable" };
    }
    if (code === "MYFISH_VIEW_DENIED" || code === "MYFISH_RESTORE_DENIED"
      || code === "MYFISH_CAPTURE_NOT_CANONICAL") {
      return { status: "failed", reason: "permission_denied" };
    }
    return isRetryableFailure(response)
      ? { status: "pending_retry", reason: "ov_write_retry" }
      : { status: "failed", reason: "ov_write_rejected" };
  }

  /**
   * docs #60: the audited memory subject (the OV user space). The configured
   * OV user is the exact subject the server verified; when it is absent the
   * server-reported status user is the only fallback. Callers never supply it.
   */
  async memorySubject() {
    const configured = typeof this.config?.user === "string" ? this.config.user.trim() : "";
    if (isSafeMemoryId(configured)) return configured;
    if (this.memorySubjectCache !== undefined) return this.memorySubjectCache;
    let subject = null;
    try {
      const status = await this.client.fetchJSON("/api/v1/system/status", {}, {});
      const user = typeof status?.result?.user === "string" ? status.result.user.trim() : "";
      if (status?.ok === true && isSafeMemoryId(user)) subject = user;
    } catch {
      subject = null;
    }
    this.memorySubjectCache = subject;
    return subject;
  }

  /** The normalized memory scope bound to one DSH session; unknown/no-authority fails closed. */
  memoryScopeForSession(dshSessionId) {
    if (typeof dshSessionId !== "string" || dshSessionId === "") return Object.freeze({ kind: "none" });
    let raw = null;
    try {
      raw = this.hooks?.resolveMemoryScope?.(dshSessionId) ?? null;
    } catch {
      raw = null;
    }
    return normalizeMemoryScope(raw) ?? Object.freeze({ kind: "none" });
  }

  /** Scope + the exact memories/ roots that scope is allowed to touch. */
  async memoryAudienceFor(dshSessionId) {
    const scope = this.memoryScopeForSession(dshSessionId);
    if (scope.kind !== "scoped") return { scope, roots: [] };
    const subject = await this.memorySubject();
    return { scope, roots: memoryRootsForScope(subject, scope) };
  }

  /**
   * docs #60 memory_search: bounded, audience-filtered memory search. Group
   * scopes search only that group's peer root; self results from a
   * misbehaving server are dropped locally before they can reach the caller.
   */
  async searchMemories(input = {}) {
    try {
      if (this.config?.enabled === false) return { ok: false, code: "OV_DISABLED" };
      const query = typeof input?.query === "string" ? input.query.trim() : "";
      if (query === "") return { ok: false, code: "INVALID_QUERY" };
      if (query.length > MEMORY_SEARCH_MAX_QUERY_CHARS) return { ok: false, code: "QUERY_TOO_LONG" };
      const dshSessionId = typeof input?.dshSessionId === "string" ? input.dshSessionId : "";
      const { scope, roots } = await this.memoryAudienceFor(dshSessionId);
      if (scope.kind !== "scoped" || roots.length === 0) return { ok: false, code: "SCOPE_UNAVAILABLE" };
      if (scope.allow_read === false) return { ok: false, code: "READ_NOT_ALLOWED" };
      const limit = memoryLimit(input?.limit, MEMORY_SEARCH_DEFAULT_LIMIT, MEMORY_SEARCH_MAX_LIMIT);
      const items = [];
      const seen = new Set();
      let succeeded = 0;
      let failure = null;
      for (const targetUri of roots) {
        let response;
        try {
          response = typeof this.client?.searchMemories === "function"
            ? await this.client.searchMemories({ query, targetUri, limit, dshSessionId, memoryRoots: roots })
            : await this.client.fetchJSON(
                "/api/v1/search/find",
                { method: "POST", body: JSON.stringify({ query, target_uri: targetUri, limit, score_threshold: 0 }) },
                { dshSessionId, memoryRoots: roots },
              );
        } catch {
          response = { ok: false, status: 0 };
        }
        if (response?.ok !== true) {
          failure = response ?? null;
          continue;
        }
        succeeded += 1;
        const bucket = Array.isArray(response.result?.memories)
          ? response.result.memories
          : (Array.isArray(response.result?.items) ? response.result.items : []);
        for (const entry of bucket) {
          const uri = typeof entry?.uri === "string" ? entry.uri : "";
          if (uri === "" || seen.has(uri)) continue;
          if (!isMemoryUriInRoots(uri, roots, { allowRoot: false })) continue;
          seen.add(uri);
          const item = { uri };
          const abstract = typeof entry?.abstract === "string"
            ? entry.abstract.trim()
            : (typeof entry?.overview === "string" ? entry.overview.trim() : "");
          if (abstract !== "") item.abstract = abstract.slice(0, MEMORY_SEARCH_ABSTRACT_MAX_CHARS);
          const score = Number(entry?.score);
          if (Number.isFinite(score)) item.score = score;
          items.push(item);
        }
      }
      if (succeeded === 0) return { ok: false, code: memoryFailureCode(failure, "SEARCH_FAILED") };
      items.sort((left, right) => (right.score ?? 0) - (left.score ?? 0));
      return { ok: true, items: items.slice(0, limit) };
    } catch {
      return { ok: false, code: "UNEXPECTED_ERROR" };
    }
  }

  /**
   * docs #60 memory_read: one bounded memory file inside the audience roots.
   * The URI is checked against the scope's memories/ subtree before the wire.
   */
  async readMemory(input = {}) {
    try {
      if (this.config?.enabled === false) return { ok: false, code: "OV_DISABLED" };
      const dshSessionId = typeof input?.dshSessionId === "string" ? input.dshSessionId : "";
      const uri = typeof input?.uri === "string" ? input.uri.trim() : "";
      if (uri === "") return { ok: false, code: "INVALID_URI" };
      const { scope, roots } = await this.memoryAudienceFor(dshSessionId);
      if (scope.kind !== "scoped" || roots.length === 0) return { ok: false, code: "SCOPE_UNAVAILABLE" };
      if (scope.allow_read === false) return { ok: false, code: "READ_NOT_ALLOWED" };
      if (!isMemoryUriInRoots(uri, roots, { allowRoot: false })) return { ok: false, code: "INVALID_URI" };
      const maxChars = memoryMaxChars(input?.maxChars);
      let response;
      try {
        response = typeof this.client?.readMemory === "function"
          ? await this.client.readMemory({ uri, dshSessionId, memoryRoots: roots })
          : await this.client.fetchJSON(
              `/api/v1/content/read?uri=${encodeURIComponent(uri)}`,
              {},
              { dshSessionId, memoryRoots: roots },
            );
      } catch {
        response = { ok: false, status: 0 };
      }
      if (response?.ok !== true) return { ok: false, code: memoryFailureCode(response, "READ_FAILED") };
      const content = typeof response.result === "string"
        ? response.result
        : (typeof response.result?.content === "string" ? response.result.content : null);
      if (content === null) return { ok: false, code: "READ_FAILED" };
      const truncated = content.length > maxChars;
      return { ok: true, uri, content: truncated ? content.slice(0, maxChars) : content, truncated };
    } catch {
      return { ok: false, code: "UNEXPECTED_ERROR" };
    }
  }

  /**
   * docs #60 memory_remember: owner-private only. The fact is written through
   * a dedicated controlled Session (same path as syncOwnerProfile / the
   * native MCP remember tool) and committed with the existing commit permit.
   * Degradation never throws: disabled/strict-cold-start are local_only, an
   * unreachable or refusing provider is failed with a code.
   */
  async rememberFact(input = {}) {
    try {
      const dshSessionId = typeof input?.dshSessionId === "string" ? input.dshSessionId : "";
      const scope = this.memoryScopeForSession(dshSessionId);
      if (scope.kind !== "scoped") return { ok: false, status: "failed", code: "SCOPE_UNAVAILABLE" };
      if (!isOwnerPrivateScope(scope)) return { ok: false, status: "failed", code: "OWNER_PRIVATE_REQUIRED" };
      if (this.config?.enabled === false) return { ok: false, status: "local_only", code: "OV_DISABLED" };
      const content = typeof input?.content === "string" ? input.content.trim() : "";
      if (content === "") return { ok: false, status: "failed", code: "INVALID_CONTENT" };
      if (content.length > REMEMBER_FACT_MAX_CHARS) return { ok: false, status: "failed", code: "CONTENT_TOO_LONG" };
      if (this.strictEnabled()) {
        const source = await this.resolveStrictSource(dshSessionId);
        if (source === null) return { ok: false, status: "local_only", code: "STRICT_SOURCE_UNAVAILABLE" };
      }
      if (typeof this.client?.healthResult === "function") {
        const health = await this.checkHealthNow();
        if (!health.ok) return { ok: false, status: "failed", code: "OV_UNAVAILABLE" };
      }
      const statement = buildRememberStatement(content, input?.categoryHint);
      const sessionId = `${REMEMBER_SESSION_PREFIX}${randomUUID()}`;
      const peerId = typeof this.config?.peerId === "string" ? this.config.peerId : "";
      const ensure = await this.client.ensureSessionResult(sessionId, peerId, OWNER_PROFILE_MEMORY_POLICY);
      if (!isEnsureAccepted(ensure)) return rememberFailure(ensure);
      const payload = {
        role: "user",
        parts: [{ type: "text", text: statement }],
        created_at: new Date().toISOString(),
      };
      if (peerId !== "") payload.peer_id = peerId;
      const write = await this.client.addMessage(sessionId, payload, peerId);
      if (!write?.ok) return rememberFailure(write);
      const commit = await this.client.commitSession(sessionId, peerId, {
        memoryPolicy: OWNER_PROFILE_MEMORY_POLICY,
        ...(dshSessionId !== "" ? { dshSessionId } : {}),
      });
      if (!commit?.ok) return rememberFailure(commit);
      this.lastCommitAt = Date.now();
      return { ok: true, status: "queued" };
    } catch {
      return { ok: false, status: "failed", code: "UNEXPECTED_ERROR" };
    }
  }

  /**
   * docs #60 memory_forget: owner-private only, one non-recursive leaf inside
   * `viking://user/<subject>/memories/`. Directory/root/traversal/out-of-scope
   * URIs are refused before any wire call; the broker repeats the guard and
   * the request carries the write permit.
   */
  async forgetMemory(input = {}) {
    try {
      const dshSessionId = typeof input?.dshSessionId === "string" ? input.dshSessionId : "";
      const uri = typeof input?.uri === "string" ? input.uri.trim() : "";
      const scope = this.memoryScopeForSession(dshSessionId);
      if (scope.kind !== "scoped") return { ok: false, code: "SCOPE_UNAVAILABLE" };
      if (!isOwnerPrivateScope(scope)) return { ok: false, code: "OWNER_PRIVATE_REQUIRED" };
      if (this.config?.enabled === false) return { ok: false, code: "OV_DISABLED" };
      const subject = await this.memorySubject();
      const roots = memoryRootsForScope(subject, scope);
      if (roots.length === 0) return { ok: false, code: "SCOPE_UNAVAILABLE" };
      if (!isMemoryUriInRoots(uri, roots, { leafFile: true })) return { ok: false, code: "INVALID_URI" };
      let response;
      try {
        response = typeof this.client?.deleteMemoryFile === "function"
          ? await this.client.deleteMemoryFile({ uri, dshSessionId, memoryRoots: roots })
          : await this.client.fetchJSON(
              `/api/v1/fs?uri=${encodeURIComponent(uri)}&recursive=false`,
              { method: "DELETE" },
              { dshSessionId, memoryRoots: roots },
            );
      } catch {
        response = { ok: false, status: 0 };
      }
      if (response?.ok !== true) return { ok: false, code: memoryFailureCode(response, "DELETE_FAILED") };
      return { ok: true, uri };
    } catch {
      return { ok: false, code: "UNEXPECTED_ERROR" };
    }
  }

  async flush(session) {
    const state = this.states.get(session.id);
    if (state) await state.writes;
  }

  log(stage, data) {
    this.logger?.debug?.(`[openviking:dsh] ${stage} ${JSON.stringify(data)}`);
  }
}

/**
 * docs #60: controlled memory tool bounds. Every number is applied before the
 * wire so a Brain tool call can never ask for unbounded recall or writes.
 */
const MEMORY_SEARCH_DEFAULT_LIMIT = 8;
const MEMORY_SEARCH_MAX_LIMIT = 20;
const MEMORY_SEARCH_MAX_QUERY_CHARS = 500;
const MEMORY_SEARCH_ABSTRACT_MAX_CHARS = 300;
const MEMORY_READ_DEFAULT_MAX_CHARS = 4000;
const MEMORY_READ_MAX_CHARS = 8000;
const REMEMBER_FACT_MAX_CHARS = 2000;
const REMEMBER_CATEGORY_HINT_MAX_CHARS = 64;
const REMEMBER_SESSION_PREFIX = "myfish-brain-remember-";

function memoryLimit(value, fallback, max) {
  const parsed = Number(value);
  if (!Number.isInteger(parsed) || parsed <= 0) return fallback;
  return Math.min(parsed, max);
}

function memoryMaxChars(value) {
  const parsed = Number(value);
  if (!Number.isFinite(parsed) || parsed <= 0) return MEMORY_READ_DEFAULT_MAX_CHARS;
  return Math.min(Math.floor(parsed), MEMORY_READ_MAX_CHARS);
}

function isOwnerPrivateScope(scope) {
  return scope?.kind === "scoped"
    && scope.allow_self === true
    && Array.isArray(scope.peer_ids)
    && scope.peer_ids.length === 0;
}

function isEnsureAccepted(response) {
  return response?.ok === true
    || (response?.status === 409 && response?.error?.code === "ALREADY_EXISTS");
}

/** Translate one brokered/HTTP refusal into a stable, non-leaking code. */
function memoryFailureCode(response, fallback) {
  const code = typeof response?.error?.code === "string" ? response.error.code : "";
  if (code === "MYFISH_PERMIT_UNAVAILABLE") return "PERMIT_UNAVAILABLE";
  if (code === "MYFISH_VIEW_DENIED" || code === "MYFISH_RESTORE_DENIED"
    || code === "MYFISH_CAPTURE_NOT_CANONICAL") {
    return "PERMISSION_DENIED";
  }
  const status = Number(response?.status) || 0;
  if (status === 0 || response?.retryable === true) return "OV_UNAVAILABLE";
  if (status === 401 || status === 403) return "PERMISSION_DENIED";
  if (status === 404) return "NOT_FOUND";
  return fallback;
}

/** remembers one fact for the owner; the hint is optional and single-line. */
function rememberFailure(response) {
  if (response?.error?.code === "MYFISH_CAPTURE_PENDING") {
    return { ok: false, status: "local_only", code: "CAPTURE_PENDING" };
  }
  return { ok: false, status: "failed", code: memoryFailureCode(response, "WRITE_FAILED") };
}

function buildRememberStatement(content, categoryHint) {
  const hint = typeof categoryHint === "string"
    ? categoryHint.replace(/[\u0000-\u001F\u007F]+/gu, " ").trim().slice(0, REMEMBER_CATEGORY_HINT_MAX_CHARS)
    : "";
  return hint === "" ? content : `【记忆事实】类别：${hint}\n${content}`;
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

/**
 * The stable OV Session that owns explicit owner-profile declarations. A
 * dedicated Session keeps a profile edit from committing unrelated live turns;
 * strict deployments can still name the real DSH Session in `commitSession`'s
 * permit-lookup option.
 */
const OWNER_PROFILE_SESSION_ID = "myfish-owner-profile";

/** Owner-private memory policy: the declaration belongs to self memory, not peer memory. */
const OWNER_PROFILE_MEMORY_POLICY = Object.freeze({
  self: Object.freeze({ enabled: true }),
  peer: Object.freeze({ enabled: false }),
});

/** BaseProfileFields whitelist and the maximum length each field may carry. */
const PROFILE_FIELD_LIMITS = Object.freeze({
  aiName: 32,
  ownerAddress: 32,
  aiPersona: 240,
  ownerBackground: 320,
  ownerPreferences: 320,
  notes: 400,
});

const PROFILE_FIELD_LABELS = Object.freeze([
  ["aiName", "AI 名字"],
  ["ownerAddress", "对主人的称呼"],
  ["aiPersona", "AI 角色定位与说话风格"],
  ["ownerBackground", "主人基本背景"],
  ["ownerPreferences", "主人沟通与习惯偏好"],
  ["notes", "补充备注"],
]);

/**
 * Validate and normalize one BaseProfileFields payload.
 *
 * Only the whitelisted fields survive; control characters are stripped and
 * every value is trimmed to its documented cap. The caller may pass either the
 * bare fields object or `{ fields }` from the profile record. Returns null when
 * nothing usable remains so the caller can report `failed`.
 */
export function normalizeOwnerProfileFields(input) {
  const source = input && typeof input === "object" && !Array.isArray(input)
    ? (input.fields && typeof input.fields === "object" && !Array.isArray(input.fields) ? input.fields : input)
    : null;
  if (source === null) return null;
  const fields = {};
  for (const [key, limit] of Object.entries(PROFILE_FIELD_LIMITS)) {
    const raw = source[key];
    if (typeof raw !== "string") continue;
    const cleaned = raw
      // C0/C1 controls first; tab, newline and carriage return are kept for
      // the whitespace pass so they become plain separators instead of
      // disappearing (which would glue words together).
      .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F]/gu, "")
      // Zero-width, bidi and other invisible format controls never belong in
      // a one-line declaration; strip them before line breaks are collapsed.
      .replace(/[\u00AD\u061C\u180E\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/gu, "")
      .replace(/[\t\n\r\u2028\u2029]+/gu, " ")
      .replace(/\s+/gu, " ")
      .trim()
      .slice(0, limit);
    if (cleaned) fields[key] = cleaned;
  }
  return Object.keys(fields).length > 0 ? fields : null;
}

/** Render the canonical declaration that is written into OV. */
export function formatOwnerProfileStatement(fields) {
  const lines = ["【主人档案声明】", "以下内容由主人通过 MyFish 控制台确认，请作为长期档案记忆："];
  for (const [key, label] of PROFILE_FIELD_LABELS) {
    const value = typeof fields?.[key] === "string" ? fields[key].trim() : "";
    if (value) lines.push(`- ${label}：${value}`);
  }
  return lines.join("\n");
}

/**
 * Remove credentials from an endpoint before it reaches the console. Both
 * userinfo (`https://user:pass@host`) and query-string credential parameters
 * are dropped; the rest of the URL is kept so the diagnostic stays useful.
 */
function sanitizeEndpoint(value) {
  const raw = typeof value === "string" ? value.trim() : "";
  if (!raw) return "";
  try {
    const url = new URL(raw);
    url.username = "";
    url.password = "";
    for (const key of [...url.searchParams.keys()]) {
      if (/key|token|secret|password|passwd/iu.test(key)) url.searchParams.delete(key);
    }
    return url.toString().replace(/\/$/u, "");
  } catch {
    return raw.replace(/\/\/[^/@]*@/u, "//");
  }
}

/** Small structured clone for JSON-shaped diagnostics (no secrets by construction). */
function clonePlain(value) {
  if (value === null || typeof value !== "object") return value;
  try {
    return JSON.parse(JSON.stringify(value));
  } catch {
    return {};
  }
}
