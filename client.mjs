import { createOvHttp } from "./shared/ov-http.mjs";

export class OpenVikingClient {
  constructor(config) {
    this.config = config;
    this.connected = false;
    this.fetchJSON = createOvHttp(config, {
      defaultTimeoutMs: config.requestTimeoutMs,
      resolveActorPeerId: () => this.config.peerId,
    });
  }

  async healthResult() {
    const response = await this.fetchJSON("/health", {}, { timeoutMs: 5000 });
    this.connected = response.ok;
    return response;
  }

  async ensureSessionResult(sessionId, actorPeerId, memoryPolicy = null) {
    const body = { session_id: sessionId };
    if (memoryPolicy !== null && typeof memoryPolicy === "object") body.memory_policy = memoryPolicy;
    const response = await this.fetchJSON("/api/v1/sessions", {
      method: "POST",
      body: JSON.stringify(body),
    }, { actorPeerId });
    return response;
  }

  async getSession(sessionId, actorPeerId) {
    const response = await this.fetchJSON(
      `/api/v1/sessions/${encodeURIComponent(sessionId)}`,
      {},
      { timeoutMs: 5000, actorPeerId },
    );
    return response.ok ? response.result : null;
  }

  async addMessage(sessionId, payload, actorPeerId) {
    return this.fetchJSON(
      `/api/v1/sessions/${encodeURIComponent(sessionId)}/messages`,
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
      { actorPeerId },
    );
  }

  async commitSession(sessionId, actorPeerId, options = {}) {
    const body = { keep_recent_count: 0 };
    if (options.memoryPolicy !== null && typeof options.memoryPolicy === "object") body.memory_policy = options.memoryPolicy;
    // R4/R5 closeout (package B): the broker may attach a server-issued
    // permit header; forward it verbatim onto the wire init.
    const init = { method: "POST", body: JSON.stringify(body) };
    if (options.extraHeaders && typeof options.extraHeaders === "object") init.headers = options.extraHeaders;
    return this.fetchJSON(
      `/api/v1/sessions/${encodeURIComponent(sessionId)}/commit`,
      init,
      { timeoutMs: options.timeoutMs ?? 30000, actorPeerId },
    );
  }
}
