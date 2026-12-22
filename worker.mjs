// worker/config.ts
var DEFAULT_SERVER = "http://127.0.0.1:8010";
var LOCAL_SERVER = DEFAULT_SERVER;
var LOCAL_HOSTS = /* @__PURE__ */ new Set(["localhost", "127.0.0.1"]);
var LOCAL_DASHBOARD_HOSTS = /* @__PURE__ */ new Set(["localhost", "127.0.0.1", "[::1]"]);
function safeDashboardOrigin(raw) {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  try {
    const u = new URL(trimmed);
    if (u.username || u.password) return null;
    const host = u.hostname.toLowerCase();
    const ok = u.protocol === "https:" || u.protocol === "http:" && LOCAL_DASHBOARD_HOSTS.has(host);
    return ok && u.hostname ? u.origin : null;
  } catch {
    return null;
  }
}
function bad() {
  return Object.assign(new Error("invalid_server_url"), { code: "invalid_server_url" });
}
function validateServerUrl(input) {
  if (typeof input !== "string") throw bad();
  const trimmed = input.trim();
  if (!trimmed) throw bad();
  let u;
  try {
    u = new URL(trimmed);
  } catch {
    throw bad();
  }
  if (u.username || u.password) throw bad();
  if (u.search || u.hash) throw bad();
  if (u.protocol === "http:") {
    if (!LOCAL_HOSTS.has(u.hostname)) throw bad();
  } else if (u.protocol !== "https:") {
    throw bad();
  }
  if (!u.hostname) throw bad();
  return new URL(u.origin);
}
async function loadServerSetting(orca) {
  try {
    const r = await orca.host.call("settings.get", {});
    const v = r?.settings?.server;
    return typeof v === "string" && v.trim() ? v : DEFAULT_SERVER;
  } catch {
    return DEFAULT_SERVER;
  }
}
async function saveServerSetting(orca, url) {
  try {
    await orca.host.call("settings.set", { key: "server", value: url.origin });
    return true;
  } catch {
    orca.log("could not persist the server setting");
    return false;
  }
}
function isLocalServer(url) {
  return url.protocol === "http:" && LOCAL_HOSTS.has(url.hostname);
}
async function loadHostedSetting(orca) {
  try {
    const r = await orca.host.call("settings.get", {});
    const v = r?.settings?.hostedServer;
    if (typeof v !== "string" || !v.trim()) return null;
    const u = validateServerUrl(v);
    return isLocalServer(u) ? null : u.origin;
  } catch {
    return null;
  }
}
async function saveHostedSetting(orca, url) {
  if (isLocalServer(url)) return;
  try {
    await orca.host.call("settings.set", { key: "hostedServer", value: url.origin });
  } catch {
    orca.log("could not persist the hosted server setting");
  }
}

// worker/text.ts
var CONTROL = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]+/gu;
function cleanText(v, max) {
  if (typeof v !== "string") return "";
  const s = v.replace(/\s+/g, " ").replace(CONTROL, "").trim();
  return s.length <= max ? s : s.slice(0, max).trim();
}
function cleanOrNull(v, max) {
  const s = cleanText(v, max);
  return s === "" ? null : s;
}

// worker/upstream.ts
var UpstreamError = class extends Error {
  constructor(code, message, status = 0) {
    super(message);
    this.code = code;
    this.status = status;
    this.name = "UpstreamError";
  }
};
var REFRESH_KEY = "refresh_token";
var SKEW_MS = 3e4;
var TIMEOUT_MS = 15e3;
var SAFE_PATH = /^\/[A-Za-z0-9][A-Za-z0-9_\-/?=&.%:,]*$/;
var Upstream = class {
  server = null;
  refreshToken = null;
  access = null;
  persist = false;
  epoch = 0;
  // bumped whenever the session is cleared or replaced; stale async results are dropped
  refreshing = null;
  // Identical GETs issued while one is already in flight share its response. Keyed by session
  // epoch + origin + full path (workspace id is in the path), removed as soon as it settles, so a
  // failure is never replayed, nothing is cached for later, and a sign-out or server change starts
  // a new key. Writes are never coalesced.
  inflightGets = /* @__PURE__ */ new Map();
  fetchImpl;
  now;
  orca;
  constructor(deps) {
    this.orca = deps.orca;
    this.fetchImpl = deps.fetchImpl ?? ((...a) => globalThis.fetch(...a));
    this.now = deps.now ?? Date.now;
  }
  setServer(url) {
    if (this.server && this.server.origin !== url.origin) this.clearMemory();
    this.server = url;
  }
  serverUrl() {
    return this.server;
  }
  keyring() {
    return this.persist ? "os-keyring" : "memory-only";
  }
  hasSession() {
    return this.refreshToken !== null;
  }
  /** Detect keyring support and restore a stored refresh token. */
  async init() {
    try {
      const p = await this.orca.host.call("secrets.protection", {});
      this.persist = p?.status === "os-keyring";
    } catch {
      this.persist = false;
    }
    if (!this.persist) return;
    try {
      const r = await this.orca.host.call("secrets.get", { key: REFRESH_KEY });
      if (typeof r?.value !== "string" || !r.value) return;
      if (!this.server) return;
      let stored = null;
      try {
        stored = JSON.parse(r.value);
      } catch {
        stored = null;
      }
      if (stored && stored.origin === this.server.origin && typeof stored.token === "string" && stored.token) {
        this.refreshToken = stored.token;
      } else {
        await this.deleteSecret();
      }
    } catch {
      this.persist = false;
    }
  }
  /**
   * Signs in. With `server`, the login is tried against that server first and the current session and server
   * are replaced only if it succeeds.
   */
  async login(email, password, server) {
    const target = server ?? this.server;
    if (!target) throw new UpstreamError("no_server", "No server configured");
    const t = await this.raw("POST", "/auth/login", { email, password }, void 0, target);
    this.clearMemory();
    this.server = target;
    await this.adopt(t, this.epoch);
  }
  async previewInvite(token, server) {
    const target = server ?? this.server;
    if (!target) throw new UpstreamError("no_server", "No server configured");
    return this.raw("GET", `/invites/${encodeURIComponent(token)}`, void 0, void 0, target);
  }
  async signupWithInvite(body, server) {
    const target = server ?? this.server;
    if (!target) throw new UpstreamError("no_server", "No server configured");
    const res = await this.raw("POST", "/auth/signup", body, void 0, target);
    await this.login(body.email, body.password, target);
    return { workspace_id: typeof res?.workspace?.id === "string" ? res.workspace.id : void 0 };
  }
  /** Public sign-up rules of a server (pre-login, so it takes an explicit target like previewInvite). */
  async authConfig(server) {
    const target = server ?? this.server;
    if (!target) throw new UpstreamError("no_server", "No server configured");
    return this.raw("GET", "/auth/config", void 0, void 0, target);
  }
  /**
   * Creates an account and signs in with the same credentials. Neither the password nor the invite code is
   * kept: they live only in this call. A failure leaves any existing session and server untouched.
   */
  async signup(body, server) {
    const target = server ?? this.server;
    if (!target) throw new UpstreamError("no_server", "No server configured");
    await this.raw("POST", "/auth/signup", body, void 0, target);
    await this.login(body.email, body.password, target);
  }
  async logout() {
    const rt = this.refreshToken;
    this.clearMemory();
    if (rt && this.server) {
      try {
        await this.raw("POST", "/auth/logout", { refresh_token: rt });
      } catch {
      }
    }
    await this.deleteSecret();
  }
  async accessToken() {
    if (!this.refreshToken) throw new UpstreamError("signed_out", "Not signed in");
    if (this.access && this.access.expiresAt - SKEW_MS > this.now()) return this.access.token;
    await this.refresh();
    if (!this.access) throw new UpstreamError("signed_out", "Not signed in");
    return this.access.token;
  }
  me() {
    return this.get("/auth/me");
  }
  get(path) {
    const key = `${this.epoch}|${this.server?.origin ?? ""}|${path}`;
    const existing = this.inflightGets.get(key);
    if (existing) return existing;
    const p = this.authed("GET", path).finally(() => {
      if (this.inflightGets.get(key) === p) this.inflightGets.delete(key);
    });
    this.inflightGets.set(key, p);
    return p;
  }
  post(path, body) {
    if (path === "/auth/login" || path === "/auth/signup" || path === "/auth/refresh" || path === "/auth/logout") {
      return this.raw("POST", path, body);
    }
    if (path === "/auth/change-password" || path === "/auth/logout-all") return this.authedOnce(path, body);
    return this.authed("POST", path, body);
  }
  /**
   * Changes the password. The server revokes every session including this one's tokens and returns a fresh
   * pair, which replaces them here (memory and keyring) so this session stays signed in.
   */
  async changePassword(currentPassword, newPassword) {
    if (this.refreshing) await this.refreshing.catch(() => void 0);
    const epoch = this.epoch;
    const t = await this.authedOnce("/auth/change-password", { current_password: currentPassword, new_password: newPassword });
    await this.adopt(t, epoch);
  }
  /**
   * Signs every device out. The local session and keyring entry are cleared only once the server has done it
   * (or reports the session is already dead), so a network failure leaves the user able to retry.
   */
  async logoutAll() {
    try {
      await this.authedOnce("/auth/logout-all", {});
    } catch (e) {
      const dead = e instanceof UpstreamError && (e.code === "signed_out" || e.status === 401);
      if (!dead) throw e;
    }
    await this.clearSession();
  }
  patch(path, body) {
    return this.authed("PATCH", path, body);
  }
  delete(path) {
    return this.authed("DELETE", path);
  }
  del(path) {
    return this.delete(path);
  }
  // ---- internals ----
  async authed(method, path, body) {
    const first = await this.accessToken();
    try {
      return await this.raw(method, path, body, first);
    } catch (e) {
      if (!(e instanceof UpstreamError) || e.status !== 401) throw e;
      if (this.access && this.access.token === first) await this.refresh();
      const second = await this.accessToken();
      return this.raw(method, path, body, second);
    }
  }
  /** Authenticated POST without the refresh-and-retry of authed(): used where a replay would double-count (throttles) or re-run a destructive call. */
  async authedOnce(path, body) {
    const token = await this.accessToken();
    return this.raw("POST", path, body, token);
  }
  refresh() {
    if (!this.refreshing) {
      this.refreshing = this.doRefresh().finally(() => {
        this.refreshing = null;
      });
    }
    return this.refreshing;
  }
  async doRefresh() {
    const rt = this.refreshToken;
    if (!rt) throw new UpstreamError("signed_out", "Not signed in");
    const epoch = this.epoch;
    let t;
    try {
      t = await this.raw("POST", "/auth/refresh", { refresh_token: rt });
    } catch (e) {
      if (e instanceof UpstreamError && (e.status === 401 || e.status === 403)) {
        if (epoch !== this.epoch) return;
        await this.clearSession();
        throw new UpstreamError("signed_out", "Session expired. Sign in again.", e.status);
      }
      throw e;
    }
    if (epoch !== this.epoch) return;
    await this.adopt(t, epoch);
  }
  async adopt(t, epoch) {
    if (!t || typeof t.access_token !== "string" || typeof t.refresh_token !== "string") {
      throw new UpstreamError("bad_response", "Unexpected response from the server");
    }
    if (epoch !== this.epoch || !this.server) return;
    const origin = this.server.origin;
    this.access = { token: t.access_token, expiresAt: this.now() + Math.max(0, Number(t.expires_in) || 0) * 1e3 };
    this.refreshToken = t.refresh_token;
    if (this.persist) {
      try {
        await this.orca.host.call("secrets.set", { key: REFRESH_KEY, value: JSON.stringify({ origin, token: t.refresh_token }) });
        if (epoch !== this.epoch && !this.refreshToken) await this.deleteSecret();
      } catch {
        this.persist = false;
        this.orca.log("keyring unavailable; session kept in memory only");
      }
    }
  }
  clearMemory() {
    this.epoch++;
    this.refreshToken = null;
    this.access = null;
  }
  async clearSession() {
    this.clearMemory();
    await this.deleteSecret();
  }
  async deleteSecret() {
    try {
      await this.orca.host.call("secrets.delete", { key: REFRESH_KEY });
    } catch {
    }
  }
  async raw(method, path, body, token, target) {
    const server = target ?? this.server;
    if (!server) throw new UpstreamError("no_server", "No server configured");
    if (typeof path !== "string" || !SAFE_PATH.test(path)) throw new UpstreamError("invalid_path", "Refused an unexpected request path");
    const url = new URL(`/api/v1${path}`, server);
    if (url.origin !== server.origin) throw new UpstreamError("invalid_path", "Refused a request outside the configured server");
    const headers = { accept: "application/json" };
    if (body !== void 0) headers["content-type"] = "application/json";
    if (token) headers.authorization = `Bearer ${token}`;
    let res;
    try {
      res = await this.fetchImpl(url.toString(), {
        method,
        headers,
        body: body === void 0 ? void 0 : JSON.stringify(body),
        redirect: "manual",
        signal: AbortSignal.timeout(TIMEOUT_MS)
      });
    } catch {
      throw new UpstreamError("upstream_unreachable", "Cannot reach the ClaudeBridge server");
    }
    if (res.status >= 300 && res.status < 400 || res.type === "opaqueredirect") {
      throw new UpstreamError("redirect_refused", "The server tried to redirect; redirects are not followed", res.status);
    }
    if (res.status === 204) return void 0;
    let data = null;
    try {
      data = await res.json();
    } catch {
      data = null;
    }
    if (!res.ok) {
      const err = data?.error;
      if (res.status === 429) {
        const wait = Number(res.headers?.get?.("retry-after"));
        if (Number.isFinite(wait) && wait > 0) {
          const text = wait < 90 ? `${Math.ceil(wait)} seconds` : `${Math.ceil(wait / 60)} minutes`;
          throw new UpstreamError(typeof err?.code === "string" ? err.code : "rate_limited", `Too many attempts. Try again in ${text}.`, 429);
        }
      }
      throw new UpstreamError(typeof err?.code === "string" ? err.code : `http_${res.status}`, typeof err?.message === "string" ? err.message : `Request failed (${res.status})`, res.status);
    }
    return data;
  }
};

// worker/validate.ts
var HandlerError = class extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
    this.name = "HandlerError";
  }
};
var invalid = (message) => new HandlerError("invalid_params", message);
var UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
var MAX_TEXT = 2e3;
var isUuid = (v) => typeof v === "string" && UUID_RE.test(v);
function requireUuid(name, v) {
  if (typeof v !== "string" || !UUID_RE.test(v)) throw invalid(`${name} must be a UUID`);
  return v.toLowerCase();
}
function requireObject(v, allowed) {
  if (v === void 0 || v === null) v = {};
  if (typeof v !== "object" || Array.isArray(v)) throw invalid("input must be an object");
  for (const k of Object.keys(v)) if (!allowed.includes(k)) throw invalid(`unknown field ${k}`);
  return v;
}
function requireString(name, v, max, min = 1) {
  if (typeof v !== "string" || v.length < min || v.length > max) throw invalid(`${name} must be a string of ${min}-${max} characters`);
  return v;
}
function requireBool(name, v) {
  if (typeof v !== "boolean") throw invalid(`${name} must be a boolean`);
  return v;
}
function parseReviewInput(input) {
  const o = requireObject(input, ["taskId", "action", "reason", "override"]);
  const taskId = requireUuid("taskId", o.taskId);
  if (o.action !== "approve" && o.action !== "reject") throw invalid("action must be approve or reject");
  const reason = o.reason === void 0 || o.reason === null ? void 0 : requireString("reason", o.reason, MAX_TEXT, 0);
  const override = o.override === void 0 ? false : requireBool("override", o.override);
  return { taskId, action: o.action, reason, override };
}
var PRIORITIES = /* @__PURE__ */ new Set(["low", "normal", "high", "urgent"]);
function parseCreateTaskInput(input) {
  const o = requireObject(input, ["projectId", "title", "description", "priority", "assignedAgentId", "acceptanceCriteria"]);
  const project_id = requireUuid("projectId", o.projectId);
  const title = requireString("title", o.title, 300, 1).trim();
  if (!title) throw invalid("title cannot be blank");
  const description = o.description === void 0 || o.description === null ? "" : requireString("description", o.description, 1e4, 0);
  const priority = o.priority === void 0 || o.priority === null || o.priority === "" ? "normal" : requireString("priority", o.priority, 16, 1);
  if (!PRIORITIES.has(priority)) throw invalid("priority must be low, normal, high, or urgent");
  const assigned_agent_id = o.assignedAgentId === void 0 || o.assignedAgentId === null || o.assignedAgentId === "" ? void 0 : requireUuid("assignedAgentId", o.assignedAgentId);
  let acceptance_criteria = [];
  if (o.acceptanceCriteria !== void 0 && o.acceptanceCriteria !== null) {
    if (!Array.isArray(o.acceptanceCriteria) || o.acceptanceCriteria.length > 20) {
      throw invalid("acceptanceCriteria must be a list of at most 20 items");
    }
    acceptance_criteria = o.acceptanceCriteria.map((item, idx) => requireString(`acceptanceCriteria[${idx}]`, item, 500, 1).trim()).filter(Boolean);
  }
  return {
    project_id,
    title,
    description,
    priority,
    ...assigned_agent_id ? { assigned_agent_id } : {},
    acceptance_criteria
  };
}
var MAX_MESSAGE_TEXT = 4e3;
var MAX_CURSOR = 512;
var MAX_MEMBERS = 50;
var CHANNEL_NAME_RE = /^[a-z0-9][a-z0-9_-]{0,39}$/;
var IDEMPOTENCY_KEY_RE = /^[A-Za-z0-9_-]{8,128}$/;
function optionalString(name, v, max, min = 0) {
  return v === void 0 || v === null || v === "" ? void 0 : requireString(name, v, max, Math.max(min, 1));
}
function optionalUuid(name, v) {
  return v === void 0 || v === null || v === "" ? void 0 : requireUuid(name, v);
}
function uuidList(name, v) {
  if (v === void 0 || v === null) return [];
  if (!Array.isArray(v) || v.length > MAX_MEMBERS) throw invalid(`${name} must be a list of at most ${MAX_MEMBERS} ids`);
  return [...new Set(v.map((item, i) => requireUuid(`${name}[${i}]`, item)))];
}
function parseChannelMessagesInput(input) {
  const o = requireObject(input, ["channelId", "cursor"]);
  return { channelId: requireUuid("channelId", o.channelId), cursor: optionalString("cursor", o.cursor, MAX_CURSOR) };
}
function parseCreateChannelInput(input) {
  const o = requireObject(input, ["name", "kind", "description", "projectId", "memberUserIds", "memberAgentIds"]);
  const name = requireString("name", o.name, 40);
  if (!CHANNEL_NAME_RE.test(name)) throw invalid("name must be lower-case letters, digits, - or _ (1-40 characters, starting with a letter or digit)");
  if (o.kind !== "channel" && o.kind !== "group") throw invalid("kind must be channel or group");
  const description = optionalString("description", o.description, 500)?.trim();
  const project_id = o.projectId === void 0 || o.projectId === null || o.projectId === "" ? void 0 : requireUuid("projectId", o.projectId);
  return {
    name,
    kind: o.kind,
    ...description ? { description } : {},
    ...project_id ? { project_id } : {},
    member_user_ids: uuidList("memberUserIds", o.memberUserIds),
    member_agent_ids: uuidList("memberAgentIds", o.memberAgentIds)
  };
}
function parseOpenDmInput(input) {
  const o = requireObject(input, ["userId", "agentId"]);
  const hasUser = o.userId !== void 0 && o.userId !== null && o.userId !== "";
  const hasAgent = o.agentId !== void 0 && o.agentId !== null && o.agentId !== "";
  if (hasUser === hasAgent) throw invalid("give exactly one of userId or agentId");
  return hasUser ? { user_id: requireUuid("userId", o.userId) } : { agent_id: requireUuid("agentId", o.agentId) };
}
var MAX_SNIPPET_CODE = 8e3;
var MAX_FILE_PATH = 500;
var LANGUAGE_RE = /^[A-Za-z0-9_+#.-]{1,32}$/;
var MAX_LINE = 1e7;
function lineNumber(name, v) {
  if (typeof v !== "number" || !Number.isInteger(v) || v < 1 || v > MAX_LINE) throw invalid(`${name} must be a whole number of 1 or more`);
  return v;
}
function parseSnippet(v) {
  if (v === void 0 || v === null) return void 0;
  const o = requireObject(v, ["file_path", "start_line", "end_line", "language", "code"]);
  const file_path = requireString("snippet.file_path", o.file_path, MAX_FILE_PATH, 1);
  if (/[\u0000-\u001f\u007f]/.test(file_path)) throw invalid("snippet.file_path contains control characters");
  const code = requireString("snippet.code", o.code, MAX_SNIPPET_CODE, 1);
  const out = { file_path, code };
  if (o.start_line !== void 0 && o.start_line !== null) out.start_line = lineNumber("snippet.start_line", o.start_line);
  if (o.end_line !== void 0 && o.end_line !== null) {
    out.end_line = lineNumber("snippet.end_line", o.end_line);
    if (out.start_line === void 0) throw invalid("snippet.end_line needs snippet.start_line");
    if (out.end_line < out.start_line) throw invalid("snippet.end_line cannot be before snippet.start_line");
  }
  if (o.language !== void 0 && o.language !== null && o.language !== "") {
    if (typeof o.language !== "string" || !LANGUAGE_RE.test(o.language)) throw invalid("snippet.language is not valid");
    out.language = o.language;
  }
  return out;
}
function parseSendChannelMessageInput(input) {
  const o = requireObject(input, ["channelId", "text", "snippet", "inReplyToId", "idempotencyKey"]);
  const channelId = requireUuid("channelId", o.channelId);
  const snippet = parseSnippet(o.snippet);
  const text = snippet && o.text === "" ? "" : requireString("text", o.text, MAX_MESSAGE_TEXT, 1);
  if (!snippet && !text.trim()) throw invalid("text cannot be blank");
  const in_reply_to_id = o.inReplyToId === void 0 || o.inReplyToId === null || o.inReplyToId === "" ? void 0 : requireUuid("inReplyToId", o.inReplyToId);
  if (typeof o.idempotencyKey !== "string" || !IDEMPOTENCY_KEY_RE.test(o.idempotencyKey)) {
    throw invalid("idempotencyKey must be 8-128 characters of letters, digits, - or _");
  }
  return { channelId, text, ...snippet ? { snippet } : {}, ...in_reply_to_id ? { in_reply_to_id } : {}, idempotency_key: o.idempotencyKey };
}
function parseMarkChannelReadInput(input) {
  const o = requireObject(input, ["channelId"]);
  return { channelId: requireUuid("channelId", o.channelId) };
}
var TYPING_STATES = ["typing", "processing", "stopped"];
var REMINDER_TYPES = ["channel_message", "task", "approval"];
var REMINDER_STATUSES = ["pending", "fired", "dismissed", "active"];
var MAX_NOTE = 200;
var MAX_AHEAD_MS = 366 * 24 * 3600 * 1e3;
var ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d{1,6})?)?(Z|[+-]\d{2}:\d{2})$/;
function requireFutureTime(name, v, now = Date.now()) {
  if (typeof v !== "string" || v.length > 40 || !ISO_RE.test(v)) throw invalid(`${name} must be an ISO date-time with a time zone`);
  const ms = Date.parse(v);
  if (!Number.isFinite(ms)) throw invalid(`${name} is not a valid date`);
  if (ms <= now - 3e4) throw invalid(`${name} must be in the future`);
  if (ms > now + MAX_AHEAD_MS) throw invalid(`${name} must be within a year`);
  return new Date(ms).toISOString();
}
function parseSetTypingInput(input) {
  const o = requireObject(input, ["channelId", "state"]);
  if (typeof o.state !== "string" || !TYPING_STATES.includes(o.state)) throw invalid("state must be typing, processing or stopped");
  return { channelId: requireUuid("channelId", o.channelId), state: o.state };
}
var VIEWING_STATES = ["viewing", "left"];
function parseSetViewingInput(input) {
  const o = requireObject(input, ["channelId", "state"]);
  if (typeof o.state !== "string" || !VIEWING_STATES.includes(o.state)) throw invalid("state must be viewing or left");
  return { channelId: requireUuid("channelId", o.channelId), state: o.state };
}
function parseCreateReminderInput(input, now) {
  const o = requireObject(input, ["resourceType", "resourceId", "channelId", "note", "remindAt"]);
  if (typeof o.resourceType !== "string" || !REMINDER_TYPES.includes(o.resourceType)) {
    throw invalid("resourceType must be channel_message, task or approval");
  }
  const resource_type = o.resourceType;
  const hasChannel = o.channelId !== void 0 && o.channelId !== null && o.channelId !== "";
  if (resource_type === "channel_message" && !hasChannel) throw invalid("channelId is required for a message reminder");
  const note = optionalString("note", o.note, MAX_NOTE)?.trim();
  return {
    resource_type,
    resource_id: requireUuid("resourceId", o.resourceId),
    ...hasChannel ? { channel_id: requireUuid("channelId", o.channelId) } : {},
    ...note ? { note } : {},
    remind_at: requireFutureTime("remindAt", o.remindAt, now)
  };
}
function parseRemindersInput(input) {
  const o = requireObject(input, ["status"]);
  if (o.status === void 0 || o.status === null || o.status === "") return { status: "active" };
  if (typeof o.status !== "string" || !REMINDER_STATUSES.includes(o.status)) throw invalid("status is not valid");
  return { status: o.status };
}
var MAX_EMOJI_CHARS = 16;
var NOT_EMOJI_RE = /[A-Za-z0-9\s\u0000-\u001f\u007f-\u009f]/;
function parseReactInput(input) {
  const o = requireObject(input, ["channelId", "messageId", "emoji", "on"]);
  const channelId = requireUuid("channelId", o.channelId);
  const messageId = requireUuid("messageId", o.messageId);
  if (typeof o.emoji !== "string" || o.emoji.length === 0 || o.emoji.length > 64) throw invalid("emoji must be a single emoji");
  const points = Array.from(o.emoji);
  if (points.length > MAX_EMOJI_CHARS) throw invalid(`emoji can be at most ${MAX_EMOJI_CHARS} characters`);
  if (NOT_EMOJI_RE.test(o.emoji)) throw invalid("emoji cannot contain letters, digits, spaces or control characters");
  if (!points.some((c) => (c.codePointAt(0) ?? 0) > 127)) throw invalid("emoji must be an emoji");
  return { channelId, messageId, emoji: o.emoji, on: requireBool("on", o.on) };
}
function parseEditMessageInput(input) {
  const o = requireObject(input, ["channelId", "messageId", "text"]);
  const text = requireString("text", o.text, MAX_MESSAGE_TEXT, 0);
  return { channelId: requireUuid("channelId", o.channelId), messageId: requireUuid("messageId", o.messageId), text };
}
function parseMessageRefInput(input) {
  const o = requireObject(input, ["channelId", "messageId"]);
  return { channelId: requireUuid("channelId", o.channelId), messageId: requireUuid("messageId", o.messageId) };
}
function parsePinMessageInput(input) {
  const o = requireObject(input, ["channelId", "messageId", "on"]);
  return { channelId: requireUuid("channelId", o.channelId), messageId: requireUuid("messageId", o.messageId), on: requireBool("on", o.on) };
}
function parseIdInput(input) {
  const o = requireObject(input, ["id"]);
  return { id: requireUuid("id", o.id) };
}
function parseScheduleMessageInput(input, now) {
  const o = requireObject(input, ["channelId", "text", "snippet", "inReplyToId", "sendAt"]);
  const channelId = requireUuid("channelId", o.channelId);
  const snippet = parseSnippet(o.snippet);
  const text = snippet && o.text === "" ? "" : requireString("text", o.text, MAX_MESSAGE_TEXT, 1);
  if (!snippet && !text.trim()) throw invalid("text cannot be blank");
  const in_reply_to_id = o.inReplyToId === void 0 || o.inReplyToId === null || o.inReplyToId === "" ? void 0 : requireUuid("inReplyToId", o.inReplyToId);
  return {
    channelId,
    body: { text, ...snippet ? { snippet } : {}, ...in_reply_to_id ? { in_reply_to_id } : {}, send_at: requireFutureTime("sendAt", o.sendAt, now) }
  };
}
function parseChannelIdInput(input) {
  const o = requireObject(input, ["channelId"]);
  return { channelId: requireUuid("channelId", o.channelId) };
}
function parseRelativePath(v) {
  const raw = requireString("path", v, MAX_FILE_PATH, 1);
  if (/[\u0000-\u001f\u007f]/.test(raw)) throw invalid("path contains control characters");
  const p = raw.replace(/\\/g, "/");
  if (p.startsWith("/") || p.startsWith("~") || /^[A-Za-z]:/.test(p)) throw invalid("path must be relative to the workspace");
  const segs = p.split("/");
  if (segs.some((seg) => seg === "..")) throw invalid("path cannot contain ..");
  const clean = segs.filter((seg) => seg !== "" && seg !== ".");
  if (clean.length === 0) throw invalid("path is empty");
  return clean.join("/");
}
function parseOpenFileInput(input) {
  const o = requireObject(input, ["path", "line"]);
  const path = parseRelativePath(o.path);
  return o.line === void 0 || o.line === null ? { path } : { path, line: lineNumber("line", o.line) };
}
var EXECUTORS = /* @__PURE__ */ new Set(["claude", "codex", "agy"]);
function parseCreateProjectInput(input) {
  const o = requireObject(input, ["name", "description", "repositoryUrl", "orchestratorAgentId"]);
  const name = requireString("name", o.name, 160, 1).trim();
  if (!name) throw invalid("name cannot be blank");
  const description = o.description === void 0 || o.description === null || o.description === "" ? void 0 : requireString("description", o.description, 5e3, 0).trim() || void 0;
  const repository_url = o.repositoryUrl === void 0 || o.repositoryUrl === null || o.repositoryUrl === "" ? void 0 : requireString("repositoryUrl", o.repositoryUrl, 500, 1).trim();
  const orchestrator_agent_id = o.orchestratorAgentId === void 0 || o.orchestratorAgentId === null || o.orchestratorAgentId === "" ? void 0 : requireUuid("orchestratorAgentId", o.orchestratorAgentId);
  return {
    name,
    ...description ? { description } : {},
    ...repository_url ? { repository_url } : {},
    ...orchestrator_agent_id ? { orchestrator_agent_id } : {}
  };
}
function parseProvisionAgentsInput(input) {
  const o = requireObject(input, ["projectId", "orchestratorAgentId", "specs"]);
  const projectId = requireUuid("projectId", o.projectId);
  const orchestrator_agent_id = requireUuid("orchestratorAgentId", o.orchestratorAgentId);
  if (!Array.isArray(o.specs) || o.specs.length > 10) {
    throw invalid("specs must be a list of at most 10 items");
  }
  const specs = o.specs.map((item, idx) => {
    const s = requireObject(item, ["executor", "count", "role", "name_prefix"]);
    const executor = requireString(`specs[${idx}].executor`, s.executor, 16, 1);
    if (!EXECUTORS.has(executor)) throw invalid(`specs[${idx}].executor must be claude, codex, or agy`);
    const count = s.count === void 0 ? 1 : Number(s.count);
    if (!Number.isInteger(count) || count < 1 || count > 10) {
      throw invalid(`specs[${idx}].count must be an integer between 1 and 10`);
    }
    const role = s.role === void 0 || s.role === null || s.role === "" ? "developer" : requireString(`specs[${idx}].role`, s.role, 120, 1).trim();
    if (!role) throw invalid(`specs[${idx}].role cannot be blank`);
    const prefix = s.name_prefix === void 0 || s.name_prefix === null || s.name_prefix === "" ? void 0 : requireString(`specs[${idx}].name_prefix`, s.name_prefix, 80, 1).trim();
    return {
      executor,
      count,
      role,
      ...prefix ? { name_prefix: prefix } : {}
    };
  });
  return { projectId, orchestrator_agent_id, specs };
}
var INVITE_ROLES = /* @__PURE__ */ new Set(["admin", "member", "viewer"]);
var INVITE_TOKEN_RE = /^[A-Za-z0-9._-]{8,256}$/;
function extractInviteToken(v) {
  const raw = requireString("token", v, 1024, 1).trim();
  let candidate = raw;
  const match = /\/invite\/([A-Za-z0-9._-]+)(?:[?#].*)?$/i.exec(raw);
  if (match) candidate = match[1];
  if (!INVITE_TOKEN_RE.test(candidate)) throw invalid("Enter a valid invite link or token");
  return candidate;
}
function parseCreateInviteInput(input) {
  const o = requireObject(input, ["role", "expiresInHours", "maxUses", "label", "allowedDomain"]);
  const role = o.role === void 0 || o.role === null || o.role === "" ? "member" : requireString("role", o.role, 16, 1);
  if (!INVITE_ROLES.has(role)) throw invalid("role must be admin, member, or viewer");
  const expires_in_hours = o.expiresInHours === void 0 || o.expiresInHours === null ? 168 : Number(o.expiresInHours);
  if (!Number.isInteger(expires_in_hours) || expires_in_hours < 1 || expires_in_hours > 2160) {
    throw invalid("expiresInHours must be an integer between 1 and 2160");
  }
  let max_uses = null;
  if (o.maxUses !== void 0 && o.maxUses !== null && o.maxUses !== "") {
    const n = Number(o.maxUses);
    if (!Number.isInteger(n) || n < 1 || n > 1e3) throw invalid("maxUses must be an integer between 1 and 1000");
    max_uses = n;
  }
  const label = optionalString("label", o.label, 80);
  const allowed_domain = optionalString("allowedDomain", o.allowedDomain, 253);
  return {
    role,
    expires_in_hours,
    max_uses,
    ...label ? { label: label.trim() } : {},
    ...allowed_domain ? { allowed_domain: allowed_domain.trim() } : {}
  };
}
function parsePreviewInviteInput(input) {
  const o = requireObject(input, ["token", "serverUrl"]);
  const token = extractInviteToken(o.token);
  const serverUrl = optionalString("serverUrl", o.serverUrl, 2048);
  return { token, ...serverUrl ? { serverUrl } : {} };
}
function parseJoinInviteInput(input) {
  const o = requireObject(input, ["token", "mode", "serverUrl", "email", "password", "displayName"]);
  const token = extractInviteToken(o.token);
  const mode = o.mode === void 0 ? "accept" : o.mode;
  if (mode !== "signup" && mode !== "login" && mode !== "accept") {
    throw invalid("mode must be signup, login, or accept");
  }
  const serverUrl = optionalString("serverUrl", o.serverUrl, 2048);
  const email = optionalString("email", o.email, 320);
  const password = optionalString("password", o.password, 1024);
  const displayName = optionalString("displayName", o.displayName, 120);
  if (mode !== "accept" && (!email || !password)) throw invalid("email and password are required");
  if (mode === "signup" && (!displayName || !displayName.trim())) throw invalid("displayName is required");
  return {
    token,
    mode,
    ...serverUrl ? { serverUrl } : {},
    ...email ? { email: email.trim() } : {},
    ...password ? { password } : {},
    ...displayName ? { displayName: displayName.trim() } : {}
  };
}
function parseSignupInput(input) {
  const o = requireObject(input, ["email", "password", "displayName", "inviteCode", "serverUrl"]);
  const email = requireString("email", o.email, 320).trim();
  const password = requireString("password", o.password, 128);
  if (password.length < 12) throw invalid("password must be at least 12 characters");
  const displayName = requireString("displayName", o.displayName, 120).trim();
  if (!displayName) throw invalid("displayName is required");
  const inviteCode = optionalString("inviteCode", o.inviteCode, 200)?.trim();
  const serverUrl = optionalString("serverUrl", o.serverUrl, 2048);
  return {
    email,
    password,
    displayName,
    ...inviteCode ? { inviteCode } : {},
    ...serverUrl ? { serverUrl } : {}
  };
}
function parseAuthConfigInput(input) {
  const o = requireObject(input ?? {}, ["serverUrl"]);
  const serverUrl = optionalString("serverUrl", o.serverUrl, 2048);
  return serverUrl ? { serverUrl } : {};
}
var MEMORY_CATEGORIES = /* @__PURE__ */ new Set(["project_context", "architecture", "discovery", "task_finding", "lesson_learned"]);
function parseMemorySearchInput(input) {
  const o = requireObject(input, ["q", "projectId", "category", "limit"]);
  const q = optionalString("q", o.q, 200);
  const projectId = optionalUuid("projectId", o.projectId);
  const category = optionalString("category", o.category, 32);
  if (category && !MEMORY_CATEGORIES.has(category)) throw invalid("invalid memory category");
  const limit = o.limit === void 0 || o.limit === null ? 20 : Number(o.limit);
  if (!Number.isInteger(limit) || limit < 1 || limit > 50) throw invalid("limit must be 1-50");
  return { ...q ? { q } : {}, ...projectId ? { projectId } : {}, ...category ? { category } : {}, limit };
}
function parseCreateMemoryInput(input) {
  const o = requireObject(input, ["projectId", "category", "title", "content"]);
  const project_id = requireUuid("projectId", o.projectId);
  const category = requireString("category", o.category, 32, 1);
  if (!MEMORY_CATEGORIES.has(category)) throw invalid("invalid memory category");
  const title = requireString("title", o.title, 300, 1).trim();
  const content = requireString("content", o.content, 5e4, 1).trim();
  if (!title || !content) throw invalid("title and content cannot be blank");
  return { project_id, category, title, content };
}
function parseProjectIdInput(input) {
  const o = requireObject(input, ["projectId"]);
  return { projectId: requireUuid("projectId", o.projectId) };
}
function parseDecideDecisionInput(input) {
  const o = requireObject(input, ["decisionId", "decision"]);
  const decisionId = requireUuid("decisionId", o.decisionId);
  if (o.decision !== "approve" && o.decision !== "reject") throw invalid("decision must be approve or reject");
  return { decisionId, decision: o.decision };
}
function parseActivityInput(input) {
  const o = requireObject(input, ["resourceType", "actionPrefix", "cursor", "limit"]);
  const resourceType = optionalString("resourceType", o.resourceType, 40);
  const actionPrefix = optionalString("actionPrefix", o.actionPrefix, 50);
  const cursor = optionalString("cursor", o.cursor, MAX_CURSOR);
  const limit = o.limit === void 0 || o.limit === null ? 30 : Number(o.limit);
  if (!Number.isInteger(limit) || limit < 1 || limit > 100) throw invalid("limit must be 1-100");
  return {
    ...resourceType ? { resourceType } : {},
    ...actionPrefix ? { actionPrefix } : {},
    ...cursor ? { cursor } : {},
    limit
  };
}
var MIN_PASSWORD = 12;
var MAX_PASSWORD = 128;
function parseChangePasswordInput(input) {
  const o = requireObject(input, ["currentPassword", "newPassword"]);
  const currentPassword = requireString("currentPassword", o.currentPassword, MAX_PASSWORD);
  const newPassword = requireString("newPassword", o.newPassword, MAX_PASSWORD, MIN_PASSWORD);
  if (newPassword === currentPassword) throw invalid("newPassword must differ from the current password");
  return { currentPassword, newPassword };
}
function parseRegisterAgentInput(input) {
  const o = requireObject(input, ["name", "role", "description", "commanderId"]);
  const name = requireString("name", o.name, 120, 1).trim();
  const role = o.role === void 0 || o.role === null || o.role === "" ? "developer" : requireString("role", o.role, 120, 1).trim();
  if (!name) throw invalid("name cannot be blank");
  if (!role) throw invalid("role cannot be blank");
  const description = optionalString("description", o.description, 2e3)?.trim();
  const commander_id = optionalUuid("commanderId", o.commanderId);
  return {
    name,
    role,
    ...description ? { description } : {},
    ...commander_id ? { commander_id } : {}
  };
}
var HERO_AVATAR_RE = /^hero:[a-z0-9-]{2,40}$/;
function parseUpdateProfileInput(input) {
  const o = requireObject(input, ["avatar", "displayName"]);
  const out = {};
  if ("avatar" in o) {
    if (o.avatar === null || o.avatar === "") {
      out.avatar = null;
    } else {
      const av = requireString("avatar", o.avatar, 64, 1).trim();
      if (!HERO_AVATAR_RE.test(av)) throw invalid("avatar must be a built-in hero preset or null");
      out.avatar = av;
    }
  }
  if ("displayName" in o && o.displayName !== void 0 && o.displayName !== null) {
    const dn = requireString("displayName", o.displayName, 120, 1).trim();
    if (!dn) throw invalid("displayName cannot be blank");
    out.display_name = dn;
  }
  if (Object.keys(out).length === 0) throw invalid("Provide avatar or displayName");
  return out;
}

// worker/handlers.ts
var ROLES = ["owner", "admin", "member", "viewer"];
var WRITE_ROLES = ["owner", "admin", "member"];
var NAME_MAX = 120;
var PROJECTS_TTL_MS = 6e4;
var DIRECTORY_TTL_MS = 6e4;
var EMPTY_DIRECTORY = { users: [], agents: [] };
function repoName(raw) {
  const s = cleanText(raw, 2e3);
  if (!s) return null;
  const segs = (p) => p.split(/[\\/]/).filter(Boolean);
  const last = (p, n) => segs(p).slice(-n);
  let tail = null;
  if (/^file:/i.test(s)) {
    tail = last(s.replace(/^file:/i, ""), 1);
  } else if (s.includes("://")) {
    try {
      tail = last(new URL(s).pathname, 2);
    } catch {
      return null;
    }
  } else {
    const scp = /^[^\s/\\@]+@[^:\s/\\]+:(.+)$/.exec(s);
    if (scp) tail = last(scp[1], /^[A-Za-z]:|\\/.test(scp[1]) ? 1 : 2);
    else if (/[\\/]/.test(s)) tail = last(s, 1);
  }
  const name = (tail ? tail.join("/") : s).replace(/\.git$/i, "");
  return cleanOrNull(name, NAME_MAX);
}
function createHandlers(deps) {
  const { orca, upstream, realtime } = deps;
  const messages = deps.messages;
  let initPromise = null;
  let workspaces = null;
  let workspaceId = null;
  let previewManager = false;
  let hostedServer = null;
  let streamingFor = null;
  let projectNames = null;
  let me = null;
  let dashboardUrl = null;
  let directory = null;
  async function storageGet(key) {
    try {
      return (await orca.host.call("storage.get", { key }))?.value ?? null;
    } catch {
      return null;
    }
  }
  async function storageSet(key, value) {
    try {
      await orca.host.call("storage.set", { key, value });
    } catch {
      orca.log(`could not persist ${key}`);
    }
  }
  function init() {
    initPromise ??= (async () => {
      try {
        upstream.setServer(validateServerUrl(await loadServerSetting(orca)));
      } catch {
      }
      await upstream.init();
      hostedServer = await loadHostedSetting(orca);
      try {
        const v = (await orca.host.call("storage.get", { key: "previewManager" }))?.value;
        previewManager = v === true || v !== null && v !== void 0 && v !== false;
      } catch {
        previewManager = true;
      }
    })().catch((e) => {
      initPromise = null;
      throw e;
    });
    return initPromise;
  }
  function currentRole() {
    const w = workspaces?.find((x) => x.id === workspaceId);
    return w && ROLES.includes(w.role) ? w.role : null;
  }
  function signedOutSession() {
    return { signedIn: false, me: null, role: null, workspaces: [], workspaceId: null, previewManager, keyring: upstream.keyring(), dashboardUrl: null, servers: serverChoices() };
  }
  function serverChoices() {
    return { local: LOCAL_SERVER, hosted: hostedServer, current: upstream.serverUrl()?.origin ?? null };
  }
  function resetState() {
    workspaces = null;
    workspaceId = null;
    streamingFor = null;
    projectNames = null;
    me = null;
    dashboardUrl = null;
    directory = null;
    messages?.reset(null);
  }
  async function projectNameMap(ws) {
    if (projectNames && projectNames.ws === ws && Date.now() - projectNames.at < PROJECTS_TTL_MS) return projectNames.map;
    const map = /* @__PURE__ */ new Map();
    try {
      const rows = await upstream.get(`/projects?workspace_id=${ws}`);
      if (Array.isArray(rows)) {
        for (const r of rows) {
          const name = cleanOrNull(r?.name, NAME_MAX);
          if (r && isUuid(r.id) && name) map.set(r.id.toLowerCase(), name);
        }
      }
    } catch {
      return map;
    }
    projectNames = { ws, at: Date.now(), map };
    return map;
  }
  async function loadDirectory(ws, strict) {
    if (directory && directory.ws === ws && Date.now() - directory.at < DIRECTORY_TTL_MS) return directory.data;
    try {
      const data = await upstream.get(`/channels/directory?workspace_id=${ws}`);
      directory = { ws, at: Date.now(), data };
      return data;
    } catch (e) {
      if (strict) throw e;
      return EMPTY_DIRECTORY;
    }
  }
  async function loadSession() {
    if (!upstream.hasSession()) return signedOutSession();
    let meBody;
    try {
      meBody = await upstream.me();
    } catch (e) {
      if (e instanceof UpstreamError && e.code === "signed_out") {
        realtime.stop();
        resetState();
        return signedOutSession();
      }
      throw e;
    }
    const u = meBody?.user;
    const avatar = u && typeof u.avatar === "string" ? cleanOrNull(u.avatar, 64) : null;
    me = u && isUuid(u.id) ? { id: u.id.toLowerCase(), displayName: cleanText(u.display_name, NAME_MAX), ...avatar ? { avatar } : {} } : null;
    dashboardUrl = safeDashboardOrigin(meBody?.dashboard_url);
    workspaces = Array.isArray(meBody.workspaces) ? meBody.workspaces.filter((w) => w && isUuid(w.id) && typeof w.name === "string" && typeof w.role === "string") : [];
    const stored = await storageGet("workspaceId");
    const keep = workspaceId ?? (typeof stored === "string" ? stored : null);
    if (keep && workspaces.some((w) => w.id === keep)) workspaceId = keep;
    else workspaceId = workspaces.length === 1 ? workspaces[0].id : null;
    syncRealtime();
    return buildSession();
  }
  function buildSession() {
    return { signedIn: true, me, role: currentRole(), workspaces: workspaces ?? [], workspaceId, previewManager, keyring: upstream.keyring(), dashboardUrl, servers: serverChoices() };
  }
  function syncRealtime() {
    if (workspaceId && (streamingFor !== workspaceId || realtime.isActive?.() === false)) {
      if (streamingFor !== workspaceId) messages?.reset(workspaceId);
      streamingFor = workspaceId;
      realtime.start(workspaceId);
    } else if (!workspaceId && streamingFor) {
      streamingFor = null;
      messages?.reset(null);
      realtime.stop();
    }
  }
  async function ensureSession() {
    await init();
    if (!upstream.hasSession()) throw new HandlerError("not_signed_in", "Sign in first");
    if (workspaces === null) {
      const s = await loadSession();
      if (!s.signedIn) throw new HandlerError("not_signed_in", "Sign in first");
    }
  }
  async function needWorkspace() {
    await ensureSession();
    if (!workspaceId) throw new HandlerError("no_workspace", "Choose a workspace first");
    return workspaceId;
  }
  async function assertWritable(verb) {
    const ws = await needWorkspace();
    const role = currentRole();
    if (!role || !WRITE_ROLES.includes(role)) throw new HandlerError("forbidden", `Your role cannot ${verb}`);
    if (previewManager) throw new HandlerError("preview_active", `Turn off Preview as Manager to ${verb}`);
    return ws;
  }
  async function assertAdmin(verb) {
    const ws = await needWorkspace();
    const role = currentRole();
    if (role !== "owner" && role !== "admin") throw new HandlerError("forbidden", `Only owners and admins can ${verb}`);
    if (previewManager) throw new HandlerError("preview_active", `Turn off Preview as Manager to ${verb}`);
    return ws;
  }
  function resolveOptionalServer(raw) {
    if (raw === void 0 || raw === "") return null;
    try {
      return validateServerUrl(raw);
    } catch (e) {
      if (e instanceof HandlerError) throw e;
      throw invalid("serverUrl must be https://, or http:// for localhost only");
    }
  }
  async function persistServer(url) {
    if (!url) return;
    if (!await saveServerSetting(orca, url)) {
      await upstream.logout();
      throw new HandlerError("settings_failed", "Could not save the server setting");
    }
    await saveHostedSetting(orca, url);
    hostedServer = await loadHostedSetting(orca);
  }
  const handlers = {
    "cb.ping": async () => {
      await init();
      return { ok: true, signedIn: upstream.hasSession() };
    },
    "cb.session": async () => {
      await init();
      return loadSession();
    },
    "cb.login": async (input) => {
      const o = requireObject(input, ["email", "password", "serverUrl"]);
      const email = requireString("email", o.email, 320);
      const password = requireString("password", o.password, 1024);
      await init();
      const rawUrl = o.serverUrl === void 0 || o.serverUrl === null || o.serverUrl === "" ? void 0 : requireString("serverUrl", o.serverUrl, 2048);
      const url = resolveOptionalServer(rawUrl);
      if (!url && !upstream.serverUrl()) throw invalid("serverUrl is required");
      await upstream.login(email, password, url ?? void 0);
      realtime.stop();
      resetState();
      await persistServer(url);
      return loadSession();
    },
    // Public sign-up rules, so the form can show the right fields. Any failure answers with permissive
    // defaults flagged `unknown`: the server stays the authority and the form still works offline-ish.
    "cb.authConfig": async (input) => {
      const r = parseAuthConfigInput(input);
      await init();
      const url = resolveOptionalServer(r.serverUrl);
      if (!url && !upstream.serverUrl()) throw invalid("serverUrl is required");
      try {
        const c = await upstream.authConfig(url ?? void 0);
        return { signup_enabled: c?.signup_enabled !== false, invite_code_required: c?.invite_code_required === true, unknown: false };
      } catch {
        return { signup_enabled: true, invite_code_required: false, unknown: true };
      }
    },
    "cb.signup": async (input) => {
      const r = parseSignupInput(input);
      await init();
      const url = resolveOptionalServer(r.serverUrl);
      if (!url && !upstream.serverUrl()) throw invalid("serverUrl is required");
      await upstream.signup(
        { email: r.email, password: r.password, display_name: r.displayName, ...r.inviteCode ? { invite_code: r.inviteCode } : {} },
        url ?? void 0
      );
      realtime.stop();
      resetState();
      await persistServer(url);
      return loadSession();
    },
    "cb.previewInvite": async (input) => {
      const r = parsePreviewInviteInput(input);
      await init();
      const url = resolveOptionalServer(r.serverUrl);
      if (!url && !upstream.serverUrl()) throw invalid("serverUrl is required");
      return upstream.previewInvite(r.token, url ?? void 0);
    },
    "cb.joinInvite": async (input) => {
      const r = parseJoinInviteInput(input);
      await init();
      let joinedWsId = null;
      if (r.mode === "accept") {
        await ensureSession();
        const ws = await upstream.post(`/invites/${encodeURIComponent(r.token)}/accept`, {});
        joinedWsId = typeof ws?.id === "string" ? ws.id : null;
      } else {
        const url = resolveOptionalServer(r.serverUrl);
        if (!url && !upstream.serverUrl()) throw invalid("serverUrl is required");
        if (r.mode === "signup") {
          const out = await upstream.signupWithInvite(
            {
              email: r.email,
              password: r.password,
              display_name: r.displayName,
              workspace_invite_token: r.token
            },
            url ?? void 0
          );
          joinedWsId = out.workspace_id ?? null;
        } else {
          await upstream.login(r.email, r.password, url ?? void 0);
          const ws = await upstream.post(`/invites/${encodeURIComponent(r.token)}/accept`, {});
          joinedWsId = typeof ws?.id === "string" ? ws.id : null;
        }
        realtime.stop();
        resetState();
        await persistServer(url);
      }
      if (joinedWsId) {
        workspaceId = joinedWsId;
        await storageSet("workspaceId", joinedWsId);
      }
      workspaces = null;
      return loadSession();
    },
    "cb.logout": async () => {
      await init();
      realtime.stop();
      await upstream.logout();
      resetState();
      return signedOutSession();
    },
    // Both act on the caller's own account, so any signed-in role may use them (viewers included);
    // Preview as Manager is read-only, so it blocks them like every other write.
    "cb.changePassword": async (input) => {
      const r = parseChangePasswordInput(input);
      await ensureSession();
      if (previewManager) throw new HandlerError("preview_active", "Turn off Preview as Manager to change your password");
      await upstream.changePassword(r.currentPassword, r.newPassword);
      return { ok: true };
    },
    "cb.updateProfile": async (input) => {
      const body = parseUpdateProfileInput(input);
      await ensureSession();
      if (previewManager) throw new HandlerError("preview_active", "Turn off Preview as Manager to update your profile");
      const updated = await upstream.patch("/auth/profile", body);
      directory = null;
      if (me) {
        const nextAvatar = updated && typeof updated.avatar === "string" ? cleanOrNull(updated.avatar, 64) : null;
        me = {
          id: me.id,
          displayName: updated && typeof updated.display_name === "string" ? cleanText(updated.display_name, NAME_MAX) : me.displayName,
          ...nextAvatar ? { avatar: nextAvatar } : {}
        };
      }
      return buildSession();
    },
    "cb.logoutAll": async (input) => {
      requireObject(input ?? {}, []);
      await ensureSession();
      if (previewManager) throw new HandlerError("preview_active", "Turn off Preview as Manager to sign out all devices");
      await upstream.logoutAll();
      realtime.stop();
      resetState();
      return signedOutSession();
    },
    "cb.setWorkspace": async (input) => {
      const o = requireObject(input, ["workspaceId"]);
      const id = requireUuid("workspaceId", o.workspaceId);
      await ensureSession();
      const match = workspaces?.find((w) => w.id.toLowerCase() === id);
      if (!match) throw invalid("workspaceId is not one of your workspaces");
      workspaceId = match.id;
      await storageSet("workspaceId", match.id);
      syncRealtime();
      return buildSession();
    },
    "cb.queue": async () => {
      const ws = await needWorkspace();
      const [page, names] = await Promise.all([upstream.get(`/tasks?workspace_id=${ws}&status=submitted&status=reviewing&limit=50`), projectNameMap(ws)]);
      if (!page || typeof page !== "object" || !Array.isArray(page.items)) return page;
      const items = page.items.map((t) => ({
        ...t,
        project_name: t && typeof t.project_id === "string" ? names.get(t.project_id.toLowerCase()) ?? null : null
      }));
      return { ...page, items };
    },
    "cb.context": async (input) => {
      requireObject(input, []);
      const none = { repo: null, branch: null };
      if (typeof orca.host.has !== "function" || !orca.host.has("workspace.readContext")) return none;
      try {
        const c = await orca.host.call("workspace.readContext", {});
        if (!c || typeof c !== "object") return none;
        return { repo: repoName(c.displayName), branch: cleanOrNull(c.branch, NAME_MAX) };
      } catch {
        return none;
      }
    },
    "cb.agents": async () => {
      const ws = await needWorkspace();
      return upstream.get(`/agents?workspace_id=${ws}`);
    },
    "cb.pulse": async () => {
      const ws = await needWorkspace();
      return upstream.get(`/overview?workspace_id=${ws}`);
    },
    "cb.decisions": async () => {
      const ws = await needWorkspace();
      return upstream.get(`/memory/search?workspace_id=${ws}&category=technical_decision&limit=10`);
    },
    "cb.memorySearch": async (input) => {
      const r = parseMemorySearchInput(input);
      const ws = await needWorkspace();
      const qs = new URLSearchParams({ workspace_id: ws, limit: String(r.limit) });
      if (r.q) qs.set("q", r.q);
      if (r.projectId) qs.set("project_id", r.projectId);
      if (r.category) qs.set("category", r.category);
      return upstream.get(`/memory/search?${qs}`);
    },
    "cb.createMemory": async (input) => {
      const body = parseCreateMemoryInput(input);
      await assertWritable("save project memory");
      return upstream.post("/memory", body);
    },
    "cb.projectContext": async (input) => {
      const r = parseProjectIdInput(input);
      await needWorkspace();
      return upstream.get(`/projects/${r.projectId}/context`);
    },
    "cb.projectDecisions": async (input) => {
      const r = parseProjectIdInput(input);
      await needWorkspace();
      return upstream.get(`/projects/${r.projectId}/decisions`);
    },
    "cb.decideDecision": async (input) => {
      const r = parseDecideDecisionInput(input);
      await assertWritable("decide technical decisions");
      return upstream.post(`/decisions/${r.decisionId}/${r.decision}`, {});
    },
    "cb.activity": async (input) => {
      const r = parseActivityInput(input);
      const ws = await needWorkspace();
      const qs = new URLSearchParams({ workspace_id: ws, limit: String(r.limit) });
      if (r.resourceType) qs.set("resource_type", r.resourceType);
      if (r.actionPrefix) qs.set("action_prefix", r.actionPrefix);
      if (r.cursor) qs.set("cursor", r.cursor);
      return upstream.get(`/activity?${qs}`);
    },
    "cb.messages": async (input) => {
      const o = requireObject(input, ["agentId"]);
      const ws = await needWorkspace();
      const agentId = o.agentId !== void 0 && o.agentId !== null && o.agentId !== "" ? requireUuid("agentId", o.agentId) : null;
      const qs = new URLSearchParams({ workspace_id: ws, limit: "30" });
      if (agentId) qs.set("agent_id", agentId);
      return upstream.get(`/messages?${qs}`);
    },
    "cb.tasks": async (input) => {
      const o = requireObject(input, ["projectId"]);
      const ws = await needWorkspace();
      const projectId = o.projectId !== void 0 && o.projectId !== null && o.projectId !== "" ? requireUuid("projectId", o.projectId) : null;
      const qs = new URLSearchParams({ workspace_id: ws, limit: "100" });
      if (projectId) qs.set("project_id", projectId);
      const [page, names] = await Promise.all([upstream.get(`/tasks?${qs}`), projectNameMap(ws)]);
      if (!page || typeof page !== "object" || !Array.isArray(page.items)) return page;
      const items = page.items.map((t) => ({
        ...t,
        project_name: t && typeof t.project_id === "string" ? names.get(t.project_id.toLowerCase()) ?? null : null
      }));
      return { ...page, items };
    },
    "cb.task": async (input) => {
      const o = requireObject(input, ["taskId"]);
      const taskId = requireUuid("taskId", o.taskId);
      await needWorkspace();
      return upstream.get(`/tasks/${taskId}`);
    },
    "cb.projects": async () => {
      const ws = await needWorkspace();
      return upstream.get(`/projects?workspace_id=${ws}`);
    },
    "cb.hosts": async () => {
      const ws = await needWorkspace();
      return upstream.get(`/hosts?workspace_id=${ws}`);
    },
    "cb.registerHost": async (input) => {
      const o = requireObject(input, ["name"]);
      const name = requireString("name", o.name, 120, 1).trim();
      if (!name) throw invalid("name cannot be blank");
      const ws = await assertWritable("register host runners");
      return upstream.post("/hosts/register", { workspace_id: ws, name });
    },
    "cb.registerAgent": async (input) => {
      const body = parseRegisterAgentInput(input);
      const ws = await assertWritable("register agents");
      return upstream.post("/agents/register", { workspace_id: ws, ...body });
    },
    "cb.revokeHost": async (input) => {
      const o = requireObject(input, ["hostId"]);
      const hostId = requireUuid("hostId", o.hostId);
      await assertWritable("revoke host runners");
      return upstream.del(`/hosts/${hostId}`);
    },
    "cb.invites": async () => {
      const ws = await assertAdmin("view invite links");
      return upstream.get(`/workspaces/${ws}/invites`);
    },
    "cb.createInvite": async (input) => {
      const body = parseCreateInviteInput(input);
      const ws = await assertAdmin("create invite links");
      return upstream.post(`/workspaces/${ws}/invites`, body);
    },
    "cb.revokeInvite": async (input) => {
      const r = parseIdInput(input);
      const ws = await assertAdmin("revoke invite links");
      return upstream.delete(`/workspaces/${ws}/invites/${r.id}`);
    },
    "cb.createProject": async (input) => {
      const parsed = parseCreateProjectInput(input);
      const ws = await assertWritable("create projects");
      projectNames = null;
      return upstream.post("/projects", { workspace_id: ws, ...parsed });
    },
    "cb.provisionProjectAgents": async (input) => {
      const parsed = parseProvisionAgentsInput(input);
      await assertWritable("provision sub-agents");
      return upstream.post(`/projects/${parsed.projectId}/provision-agents`, {
        orchestrator_agent_id: parsed.orchestrator_agent_id,
        specs: parsed.specs
      });
    },
    "cb.approvals": async () => {
      const ws = await needWorkspace();
      return upstream.get(`/approvals?workspace_id=${ws}&status=pending&limit=50`);
    },
    "cb.createTask": async (input) => {
      const body = parseCreateTaskInput(input);
      await assertWritable("create tasks");
      return upstream.post("/tasks", body);
    },
    "cb.retryTask": async (input) => {
      const o = requireObject(input, ["taskId"]);
      const taskId = requireUuid("taskId", o.taskId);
      await assertWritable("retry tasks");
      return upstream.post(`/tasks/${taskId}/retry`, {});
    },
    "cb.decideApproval": async (input) => {
      const o = requireObject(input, ["approvalId", "decision"]);
      const approvalId = requireUuid("approvalId", o.approvalId);
      if (o.decision !== "approve" && o.decision !== "reject") throw invalid("decision must be approve or reject");
      await assertWritable("decide approvals");
      return upstream.post(`/approvals/${approvalId}/${o.decision}`, {});
    },
    "cb.review": async (input) => {
      const r = parseReviewInput(input);
      await assertWritable("review tasks");
      return upstream.post(`/tasks/${r.taskId}/review`, { action: r.action, reason: r.reason, override: r.override });
    },
    "cb.channels": async () => {
      const ws = await needWorkspace();
      return upstream.get(`/channels?workspace_id=${ws}`);
    },
    "cb.directory": async () => {
      const ws = await needWorkspace();
      return loadDirectory(ws, true);
    },
    "cb.channelMessages": async (input) => {
      const r = parseChannelMessagesInput(input);
      const ws = await needWorkspace();
      const qs = new URLSearchParams({ workspace_id: ws, limit: "50" });
      if (r.cursor) qs.set("cursor", r.cursor);
      const [page, dir] = await Promise.all([upstream.get(`/channels/${r.channelId}/messages?${qs}`), loadDirectory(ws, false)]);
      const items = page && typeof page === "object" && Array.isArray(page.items) ? page.items : [];
      const next = page && typeof page === "object" && typeof page.next_cursor === "string" ? page.next_cursor : null;
      const readers = page && typeof page === "object" && Array.isArray(page.readers) ? page.readers.slice(0, 100) : [];
      return { items, next_cursor: next, readers, directory: dir };
    },
    "cb.createChannel": async (input) => {
      const body = parseCreateChannelInput(input);
      const ws = await assertWritable("create channels");
      return upstream.post("/channels", { ...body, workspace_id: ws });
    },
    "cb.openDm": async (input) => {
      const body = parseOpenDmInput(input);
      const ws = await assertWritable("start direct messages");
      return upstream.post("/channels/dm", { ...body, workspace_id: ws });
    },
    "cb.sendChannelMessage": async (input) => {
      const r = parseSendChannelMessageInput(input);
      await assertWritable("send messages");
      messages?.markViewing(r.channelId);
      return upstream.post(`/channels/${r.channelId}/messages`, {
        text: r.text,
        ...r.snippet ? { snippet: r.snippet } : {},
        idempotency_key: r.idempotency_key,
        ...r.in_reply_to_id ? { in_reply_to_id: r.in_reply_to_id } : {}
      });
    },
    "cb.reactToMessage": async (input) => {
      const r = parseReactInput(input);
      await assertWritable("react to messages");
      return upstream.post(`/channels/${r.channelId}/messages/${r.messageId}/react`, { emoji: r.emoji, on: r.on });
    },
    // The server only lets the author edit/delete; the worker enforces the writer role and preview here.
    "cb.editMessage": async (input) => {
      const r = parseEditMessageInput(input);
      await assertWritable("edit messages");
      return upstream.patch(`/channels/${r.channelId}/messages/${r.messageId}`, { text: r.text });
    },
    "cb.deleteMessage": async (input) => {
      const r = parseMessageRefInput(input);
      await assertWritable("delete messages");
      await upstream.delete(`/channels/${r.channelId}/messages/${r.messageId}`);
      return { ok: true };
    },
    "cb.pinMessage": async (input) => {
      const r = parsePinMessageInput(input);
      await assertWritable("pin messages");
      return upstream.post(`/channels/${r.channelId}/messages/${r.messageId}/pin`, { on: r.on });
    },
    "cb.pinnedMessages": async (input) => {
      const r = parseChannelIdInput(input);
      await needWorkspace();
      const pins = await upstream.get(`/channels/${r.channelId}/pins`);
      return Array.isArray(pins) ? pins.slice(0, 50) : [];
    },
    // Best effort: a lost typing signal is harmless, so ClaudeBridge errors are swallowed.
    "cb.setTyping": async (input) => {
      const r = parseSetTypingInput(input);
      await assertWritable("send messages");
      try {
        await upstream.post(`/channels/${r.channelId}/typing`, { state: r.state });
        return { ok: true };
      } catch {
        return { ok: false };
      }
    },
    // Read-level and best effort: viewers and manager preview send it too; errors are swallowed.
    "cb.setViewing": async (input) => {
      const r = parseSetViewingInput(input);
      await needWorkspace();
      try {
        await upstream.post(`/channels/${r.channelId}/viewing`, { state: r.state });
        return { ok: true };
      } catch {
        return { ok: false };
      }
    },
    // Reminders are personal, so a viewer may set them; manager preview is read-only, so it may not.
    "cb.createReminder": async (input) => {
      const body = parseCreateReminderInput(input);
      const ws = await needWorkspace();
      if (previewManager) throw new HandlerError("preview_active", "Turn off Preview as Manager to set reminders");
      return upstream.post("/reminders", { ...body, workspace_id: ws });
    },
    "cb.reminders": async (input) => {
      const r = parseRemindersInput(input);
      const ws = await needWorkspace();
      return upstream.get(`/reminders?workspace_id=${ws}&status=${r.status}`);
    },
    "cb.dismissReminder": async (input) => {
      const r = parseIdInput(input);
      await needWorkspace();
      if (previewManager) throw new HandlerError("preview_active", "Turn off Preview as Manager to dismiss reminders");
      return upstream.post(`/reminders/${r.id}/dismiss`, {});
    },
    "cb.scheduleMessage": async (input) => {
      const r = parseScheduleMessageInput(input);
      await assertWritable("schedule messages");
      return upstream.post(`/channels/${r.channelId}/schedule`, r.body);
    },
    "cb.scheduledMessages": async (input) => {
      const r = parseChannelIdInput(input);
      const ws = await needWorkspace();
      return upstream.get(`/channels/${r.channelId}/scheduled?workspace_id=${ws}`);
    },
    "cb.cancelScheduledMessage": async (input) => {
      const r = parseIdInput(input);
      await assertWritable("cancel scheduled messages");
      return upstream.delete(`/scheduled-messages/${r.id}`);
    },
    // Local only: opens a file of the focused (or only) ORCA workspace; never touches ClaudeBridge.
    "cb.openFile": async (input) => {
      const r = parseOpenFileInput(input);
      if (typeof orca.host.has === "function" && !orca.host.has("editor.open")) return { opened: false, reason: "unavailable" };
      try {
        let id = null;
        const ctx = await orca.host.call("workspace.readContext", {});
        if (ctx && typeof ctx.workspaceId === "string" && ctx.workspaceId) id = ctx.workspaceId;
        if (!id) {
          const list = await orca.host.call("workspace.list", {});
          const rows = Array.isArray(list?.workspaces) ? list.workspaces : [];
          if (rows.length === 1 && typeof rows[0]?.id === "string") id = rows[0].id;
        }
        if (!id) return { opened: false, reason: "no_workspace" };
        await orca.host.call("editor.open", { workspaceId: id, path: r.path });
        return { opened: true };
      } catch {
        return { opened: false, reason: "unavailable" };
      }
    },
    // Moves only the caller's own read cursor, so it is allowed for viewers and in manager preview.
    "cb.markChannelRead": async (input) => {
      const r = parseMarkChannelReadInput(input);
      await needWorkspace();
      messages?.markViewing(r.channelId);
      return upstream.post(`/channels/${r.channelId}/read`, {});
    },
    "cb.setPreview": async (input) => {
      const o = requireObject(input, ["on"]);
      const on = requireBool("on", o.on);
      await ensureSession();
      if (!on && currentRole() === "viewer") throw new HandlerError("forbidden", "A viewer always sees the manager view");
      previewManager = on;
      await storageSet("previewManager", on);
      return buildSession();
    }
  };
  const wrapped = {};
  for (const [name, fn] of Object.entries(handlers)) {
    wrapped[name] = async (input, ctx) => {
      try {
        return await fn(input, ctx);
      } catch (e) {
        if (e instanceof HandlerError || e instanceof UpstreamError) throw e;
        const code = e?.code;
        if (code === "invalid_server_url") throw invalid("serverUrl must be https://, or http:// for localhost only");
        orca.log(`${name} failed: ${e instanceof Error ? e.message : "unknown error"}`);
        throw new HandlerError("internal", "Unexpected error in the ClaudeBridge worker");
      }
    };
  }
  return { handlers: wrapped, init, notifyState: () => ({ role: currentRole(), previewManager, workspaceId, userId: me?.id ?? null }) };
}

// worker/notify.ts
var DEDUPE_MS = 5 * 6e4;
var FETCH_THROTTLE_MS = 5e3;
var RATE_MS = 1e4;
var BODY_MAX = 80;
var MAX_IN_FLIGHT = 2;
var MAX_ENTRIES = 500;
var FALLBACK_BODY = "A task needs your review";
var NOTIFY_ROLES = ["owner", "admin", "member"];
function prune(map, now, ttl) {
  for (const [k, at] of map) {
    if (now - at >= ttl) map.delete(k);
    else break;
  }
  while (map.size > MAX_ENTRIES) map.delete(map.keys().next().value);
}
function createReviewNotifier(deps) {
  const { orca, upstream } = deps;
  const now = deps.now ?? Date.now;
  const seen = /* @__PURE__ */ new Map();
  const fetched = /* @__PURE__ */ new Map();
  let lastShown = -Infinity;
  let inFlight = 0;
  function taskIdFrom(event) {
    const e = event;
    if (!e || typeof e !== "object" || e.kind !== "task.event" || e.resource_type !== "task") return null;
    if (!e.data || typeof e.data !== "object" || e.data.event_type !== "status_changed") return null;
    return isUuid(e.resource_id) ? e.resource_id.toLowerCase() : null;
  }
  function allowed(st, workspaceId) {
    return !!st.role && NOTIFY_ROLES.includes(st.role) && !st.previewManager && st.workspaceId === workspaceId;
  }
  async function enabled() {
    try {
      const v = (await orca.host.call("settings.get", {}))?.settings?.notifyOnReview;
      return v !== false;
    } catch {
      return true;
    }
  }
  async function handle(event) {
    let counted = false;
    try {
      const id = taskIdFrom(event);
      if (!id) return;
      const st0 = deps.state();
      const ws = st0.workspaceId;
      if (!ws || !allowed(st0, ws)) return;
      if (typeof orca.host.has !== "function" || !orca.host.has("notifications.show")) return;
      const t = now();
      prune(seen, t, DEDUPE_MS);
      prune(fetched, t, FETCH_THROTTLE_MS);
      if (t - lastShown < RATE_MS || seen.has(id) || fetched.has(id) || inFlight >= MAX_IN_FLIGHT) return;
      fetched.set(id, t);
      inFlight++;
      counted = true;
      if (!await enabled()) return;
      let task;
      try {
        task = await upstream.get(`/tasks/${id}`);
      } catch {
        return;
      }
      if (task?.status !== "submitted" && task?.status !== "reviewing") return;
      const t2 = now();
      if (!allowed(deps.state(), ws) || t2 - lastShown < RATE_MS || seen.has(id)) return;
      seen.set(id, t2);
      lastShown = t2;
      await orca.host.call("notifications.show", { title: "Needs review", body: cleanText(task.title, BODY_MAX) || FALLBACK_BODY });
    } catch {
      orca.log("review notification skipped");
    } finally {
      if (counted) inFlight--;
    }
  }
  return { handle, sizes: () => ({ seen: seen.size, fetched: fetched.size }) };
}
var CHANNEL_FETCH_GAP_MS = 2e3;
var CHANNEL_RATE_MS = 1e4;
var GROUP_RATE_MS = 3e4;
var VIEWING_MS = 6e4;
var TITLE_NAME_MAX = 40;
var TITLE_MAX = 80;
var FALLBACK_MESSAGE_BODY = "Open ClaudeBridge to read it";
var toCount = (v) => typeof v === "number" && Number.isFinite(v) && v > 0 ? Math.floor(v) : 0;
function summarize(raw) {
  const c = raw;
  if (!c || typeof c !== "object" || !isUuid(c.id)) return null;
  const last = c.last_message && typeof c.last_message === "object" ? c.last_message : null;
  return {
    id: c.id.toLowerCase(),
    kind: typeof c.kind === "string" ? c.kind : "channel",
    name: typeof c.name === "string" ? c.name : null,
    unread_count: toCount(c.unread_count),
    unread_mentions: toCount(c.unread_mentions),
    lastId: last && typeof last.id === "string" ? last.id : null,
    peer: c.dm_peer && typeof c.dm_peer === "object" && typeof c.dm_peer.name === "string" ? c.dm_peer.name : null,
    preview: last && typeof last.preview === "string" ? last.preview : "",
    lastSenderUserId: last && last.sender && typeof last.sender === "object" && last.sender.kind === "user" && typeof last.sender.id === "string" ? last.sender.id.toLowerCase() : null,
    lastSenderName: last && last.sender && typeof last.sender === "object" && typeof last.sender.name === "string" ? last.sender.name : null
  };
}
function createMessageNotifier(deps) {
  const { orca, upstream } = deps;
  const now = deps.now ?? Date.now;
  let snapshot = null;
  let snapshotWs = null;
  let priming = null;
  const notified = /* @__PURE__ */ new Map();
  let viewing = null;
  let lastShown = -Infinity;
  let lastShownGroup = -Infinity;
  let lastFetch = -Infinity;
  let inFlight = false;
  let trailing = null;
  let generation = 0;
  function eventIsMessage(event) {
    const e = event;
    return !!e && typeof e === "object" && e.kind === "channel.message_posted" && e.resource_type === "channel";
  }
  async function fetchList() {
    const ws = deps.state().workspaceId;
    if (!ws) return null;
    try {
      const rows = await upstream.get(`/channels?workspace_id=${ws}`);
      if (!Array.isArray(rows)) return null;
      const map = /* @__PURE__ */ new Map();
      for (const r of rows) {
        const s = summarize(r);
        if (s) map.set(s.id, s);
      }
      return map;
    } catch {
      return null;
    }
  }
  async function prefs() {
    try {
      const st = (await orca.host.call("settings.get", {}))?.settings;
      return { messages: st?.notifyOnMessages !== false, channels: st?.notifyOnChannelMessages !== false };
    } catch {
      return { messages: true, channels: true };
    }
  }
  function reset(workspaceId = null) {
    generation++;
    snapshot = null;
    snapshotWs = null;
    priming = null;
    notified.clear();
    viewing = null;
    inFlight = false;
    if (trailing) clearTimeout(trailing);
    trailing = null;
    if (!workspaceId) return;
    const gen = generation;
    priming = (async () => {
      const map = await fetchList();
      if (gen !== generation || !map) return;
      snapshot = map;
      snapshotWs = workspaceId;
      lastFetch = now();
    })().catch(() => {
    }).finally(() => {
      if (gen === generation) priming = null;
    });
  }
  function markViewing(channelId) {
    if (!isUuid(channelId)) return;
    const id = channelId.toLowerCase();
    viewing = { id, until: now() + VIEWING_MS };
    const s = snapshot?.get(id);
    if (s) {
      s.unread_count = 0;
      s.unread_mentions = 0;
    }
  }
  async function refetchAndDiff() {
    const gen = generation;
    const ws = deps.state().workspaceId;
    if (!ws) return;
    inFlight = true;
    lastFetch = now();
    let next;
    try {
      next = await fetchList();
    } finally {
      inFlight = false;
    }
    if (gen !== generation || !next || deps.state().workspaceId !== ws) return;
    if (snapshot === null || snapshotWs !== ws) {
      snapshot = next;
      snapshotWs = ws;
      return;
    }
    const t = now();
    const uid = deps.state().userId;
    const candidates = [];
    const merged = /* @__PURE__ */ new Map();
    for (const [id, cur2] of next) {
      const prev = snapshot.get(id);
      const anyUp = cur2.unread_count > (prev?.unread_count ?? 0);
      const mentionUp = cur2.unread_mentions > (prev?.unread_mentions ?? 0);
      const direct = cur2.kind === "dm" && anyUp || mentionUp;
      const isViewing = viewing !== null && viewing.id === id && t < viewing.until;
      const fresh = cur2.lastId !== null && notified.get(id) !== cur2.lastId;
      const mine = !!uid && cur2.lastSenderUserId === uid.toLowerCase();
      merged.set(id, cur2);
      if ((anyUp || mentionUp) && !isViewing && fresh && !mine) {
        candidates.push({ s: cur2, direct });
        if (prev) merged.set(id, { ...cur2, unread_count: prev.unread_count, unread_mentions: prev.unread_mentions });
        else merged.set(id, { ...cur2, unread_count: 0, unread_mentions: 0 });
      }
    }
    snapshot = merged;
    if (candidates.length === 0) return;
    if (typeof orca.host.has !== "function" || !orca.host.has("notifications.show")) return;
    const p = await prefs();
    if (gen !== generation) return;
    const wanted = p.messages ? candidates.filter((c) => c.direct || p.channels) : [];
    for (const { s } of candidates) if (!wanted.some((w) => w.s.id === s.id)) snapshot.set(s.id, s);
    if (wanted.length === 0) return;
    const t2 = now();
    const directOpen = t2 - lastShown >= CHANNEL_RATE_MS;
    const groupOpen = t2 - lastShownGroup >= GROUP_RATE_MS;
    const ordered = [...wanted.filter((c) => c.direct), ...wanted.filter((c) => !c.direct)];
    const pick = ordered.find((c) => c.direct ? directOpen : groupOpen);
    if (!pick) return;
    const cur = pick.s;
    const who = cleanText(cur.peer, TITLE_NAME_MAX) || cleanText(cur.lastSenderName, TITLE_NAME_MAX) || "a teammate";
    const sender = cleanText(cur.lastSenderName, TITLE_NAME_MAX) || "a teammate";
    const where = cleanText(cur.name, TITLE_NAME_MAX) || "a channel";
    const label = cur.kind === "channel" ? `#${where}` : where;
    const mention = cur.kind !== "dm" && pick.direct;
    const title = cleanText(cur.kind === "dm" ? who : mention ? `${sender} mentioned you in ${label}` : `${sender} in ${label}`, TITLE_MAX);
    const body = cleanText(cur.preview, BODY_MAX) || FALLBACK_MESSAGE_BODY;
    if (pick.direct) lastShown = t2;
    else lastShownGroup = t2;
    if (cur.lastId) notified.set(cur.id, cur.lastId);
    snapshot.set(cur.id, cur);
    for (const c of ordered) if (c !== pick && !(c.direct && !directOpen)) snapshot.set(c.s.id, c.s);
    await orca.host.call("notifications.show", { title, body });
  }
  function schedule() {
    if (trailing) return;
    const wait = Math.max(0, CHANNEL_FETCH_GAP_MS - (now() - lastFetch));
    trailing = setTimeout(() => {
      trailing = null;
      void run();
    }, wait);
  }
  async function run() {
    try {
      if (inFlight) return schedule();
      if (now() - lastFetch < CHANNEL_FETCH_GAP_MS) return schedule();
      await refetchAndDiff();
    } catch {
      orca.log("message notification skipped");
    }
  }
  async function handle(event) {
    try {
      if (!eventIsMessage(event)) return;
      if (!deps.state().workspaceId) return;
      if (priming) await priming;
      await run();
    } catch {
      orca.log("message notification skipped");
    }
  }
  return { handle, reset, markViewing, sizes: () => ({ channels: snapshot?.size ?? 0, notified: notified.size }) };
}
var APPROVAL_TITLE = "Approval needed";
var APPROVAL_FALLBACK = "An agent is waiting for a decision";
function createApprovalNotifier(deps) {
  const { orca, upstream } = deps;
  const now = deps.now ?? Date.now;
  const seen = /* @__PURE__ */ new Map();
  const fetched = /* @__PURE__ */ new Map();
  let lastShown = -Infinity;
  let inFlight = 0;
  async function enabled() {
    try {
      return (await orca.host.call("settings.get", {}))?.settings?.notifyOnApprovals !== false;
    } catch {
      return true;
    }
  }
  const allowed = (st, ws) => !!st.role && NOTIFY_ROLES.includes(st.role) && !st.previewManager && st.workspaceId === ws;
  async function handle(event) {
    let counted = false;
    try {
      const e = event;
      if (!e || typeof e !== "object" || e.kind !== "approval.requested" || e.resource_type !== "approval" || !isUuid(e.resource_id)) return;
      const id = e.resource_id.toLowerCase();
      const ws = deps.state().workspaceId;
      if (!ws || !allowed(deps.state(), ws)) return;
      if (typeof orca.host.has !== "function" || !orca.host.has("notifications.show")) return;
      const t = now();
      prune(seen, t, DEDUPE_MS);
      prune(fetched, t, FETCH_THROTTLE_MS);
      if (seen.has(id) || fetched.has(id) || t - lastShown < RATE_MS || inFlight >= MAX_IN_FLIGHT) return;
      fetched.set(id, t);
      inFlight++;
      counted = true;
      if (!await enabled()) return;
      let rows;
      try {
        rows = await upstream.get(`/approvals?workspace_id=${ws}&status=pending&limit=50`);
      } catch {
        return;
      }
      const list = Array.isArray(rows) ? rows : Array.isArray(rows?.items) ? rows.items : [];
      const a = list.find((x) => x && typeof x.id === "string" && x.id.toLowerCase() === id && x.status === "pending");
      if (!a) return;
      const t2 = now();
      if (!allowed(deps.state(), ws) || seen.has(id) || t2 - lastShown < RATE_MS) return;
      seen.set(id, t2);
      lastShown = t2;
      const risk = typeof a.risk_level === "string" ? cleanText(a.risk_level, 12) : "";
      const what = cleanText(a.action_type, BODY_MAX);
      await orca.host.call("notifications.show", {
        title: APPROVAL_TITLE,
        body: what ? (risk ? `${risk} risk: ${what}` : what).slice(0, BODY_MAX) : APPROVAL_FALLBACK
      });
    } catch {
      orca.log("approval notification skipped");
    } finally {
      if (counted) inFlight--;
    }
  }
  return { handle, sizes: () => ({ seen: seen.size, fetched: fetched.size }) };
}
var REMINDER_FALLBACK = "A reminder is due";
function createReminderNotifier(deps) {
  const { orca, upstream } = deps;
  const now = deps.now ?? Date.now;
  const seen = /* @__PURE__ */ new Map();
  let inFlight = 0;
  async function enabled() {
    try {
      return (await orca.host.call("settings.get", {}))?.settings?.notifyOnReminders !== false;
    } catch {
      return true;
    }
  }
  async function handle(event) {
    let counted = false;
    try {
      const e = event;
      if (!e || typeof e !== "object" || e.kind !== "reminder.due" || e.resource_type !== "reminder" || !isUuid(e.resource_id)) return;
      const id = e.resource_id.toLowerCase();
      const ws = deps.state().workspaceId;
      if (!ws) return;
      if (typeof orca.host.has !== "function" || !orca.host.has("notifications.show")) return;
      prune(seen, now(), DEDUPE_MS);
      if (seen.has(id) || inFlight >= MAX_IN_FLIGHT) return;
      seen.set(id, now());
      inFlight++;
      counted = true;
      if (!await enabled()) return;
      let rows;
      try {
        rows = await upstream.get(`/reminders?workspace_id=${ws}&status=fired`);
      } catch {
        seen.delete(id);
        return;
      }
      const list = Array.isArray(rows) ? rows : [];
      const r = list.find((x) => x && typeof x.id === "string" && x.id.toLowerCase() === id && x.status === "fired");
      if (!r || deps.state().workspaceId !== ws) return;
      await orca.host.call("notifications.show", { title: "Reminder", body: cleanText(r.note, BODY_MAX) || REMINDER_FALLBACK });
    } catch {
      orca.log("reminder notification skipped");
    } finally {
      if (counted) inFlight--;
    }
  }
  return { handle, sizes: () => ({ seen: seen.size }) };
}

// worker/realtime.ts
var MIN_DELAY = 1e3;
var MAX_DELAY = 3e4;
var READY_TIMEOUT = 15e3;
var STABLE_AFTER = 3e4;
var MIN_RESYNC_GAP = 5e3;
var AUTH_COOLDOWN = 3e4;
var PING_MS = 3e4;
var Realtime = class {
  constructor(deps) {
    this.deps = deps;
  }
  workspaceId = null;
  socket = null;
  timer = null;
  watchdog = null;
  attempts = 0;
  generation = 0;
  connections = 0;
  live = false;
  stableTimer = null;
  resyncTimer = null;
  pinger = null;
  lastResync = -Infinity;
  blocked = null;
  isActive() {
    return this.workspaceId !== null;
  }
  start(workspaceId) {
    if (this.blocked && this.blocked.workspaceId === workspaceId && Date.now() < this.blocked.until) return;
    this.stop();
    this.workspaceId = workspaceId;
    this.connections = 0;
    this.attempts = 0;
    void this.connect(this.generation);
  }
  stop() {
    this.generation++;
    this.workspaceId = null;
    for (const t of [this.timer, this.watchdog, this.stableTimer, this.resyncTimer]) if (t) clearTimeout(t);
    this.timer = this.watchdog = this.stableTimer = this.resyncTimer = null;
    this.stopPing();
    const s = this.socket;
    this.socket = null;
    if (s) {
      s.onclose = null;
      s.onmessage = null;
      s.onopen = null;
      s.onerror = null;
      try {
        s.close();
      } catch {
      }
    }
  }
  async connect(gen) {
    const workspaceId = this.workspaceId;
    if (gen !== this.generation || !workspaceId) return;
    let token;
    try {
      token = await this.deps.upstream.accessToken();
    } catch (e) {
      if (gen !== this.generation) return;
      if (e?.code === "signed_out" || e?.code === "no_server") return;
      this.schedule(gen);
      return;
    }
    if (gen !== this.generation) return;
    const server = this.deps.upstream.serverUrl();
    if (!server) return;
    const url = new URL("/api/v1/ws", server);
    url.protocol = server.protocol === "https:" ? "wss:" : "ws:";
    const Impl = this.deps.webSocketImpl ?? globalThis.WebSocket;
    let ws;
    try {
      ws = new Impl(url.toString());
    } catch {
      this.schedule(gen);
      return;
    }
    this.socket = ws;
    this.live = false;
    const isReconnect = this.connections++ > 0;
    ws.onopen = () => ws.send(JSON.stringify({ type: "auth", token, workspace_id: workspaceId }));
    ws.onmessage = (e) => this.onFrame(gen, e.data, isReconnect);
    ws.onerror = () => {
    };
    ws.onclose = (e) => {
      if (gen !== this.generation) return;
      if (this.watchdog) clearTimeout(this.watchdog);
      if (this.stableTimer) clearTimeout(this.stableTimer);
      this.watchdog = this.stableTimer = null;
      this.stopPing();
      this.socket = null;
      this.live = false;
      if (e?.code === 4401 || e?.code === 4403) {
        this.blocked = { workspaceId, until: Date.now() + AUTH_COOLDOWN };
        this.stop();
        this.deps.orca.panels.post("cb.resync", {});
        return;
      }
      this.schedule(gen);
    };
    this.watchdog = setTimeout(() => {
      if (gen === this.generation && this.socket === ws) ws.close();
    }, READY_TIMEOUT);
  }
  onFrame(gen, data, isReconnect) {
    if (gen !== this.generation) return;
    let msg;
    try {
      msg = JSON.parse(String(data));
    } catch {
      return;
    }
    switch (msg?.type) {
      case "ready":
        this.live = true;
        if (this.watchdog) clearTimeout(this.watchdog);
        this.watchdog = null;
        if (this.stableTimer) clearTimeout(this.stableTimer);
        this.stableTimer = setTimeout(() => {
          this.stableTimer = null;
          if (gen === this.generation) this.attempts = 0;
        }, STABLE_AFTER);
        this.startPing(gen);
        if (isReconnect) this.postResync();
        break;
      case "resync":
        this.postResync();
        break;
      case "event":
        this.deps.orca.panels.post("cb.event", msg.event ?? {});
        if (!this.live) break;
        try {
          Promise.resolve(this.deps.onEvent?.(msg.event)).catch(() => {
          });
        } catch {
        }
        break;
      default:
        break;
    }
  }
  startPing(gen) {
    this.stopPing();
    this.pinger = setInterval(() => {
      const ws = this.socket;
      if (gen !== this.generation || !ws || !this.live) return;
      try {
        ws.send("ping");
      } catch {
      }
    }, PING_MS);
  }
  stopPing() {
    if (this.pinger) clearInterval(this.pinger);
    this.pinger = null;
  }
  /** At most one cb.resync per MIN_RESYNC_GAP; extra requests collapse into one trailing post. */
  postResync() {
    const wait = this.lastResync + MIN_RESYNC_GAP - Date.now();
    if (wait <= 0) {
      this.lastResync = Date.now();
      this.deps.orca.panels.post("cb.resync", {});
    } else if (!this.resyncTimer) {
      this.resyncTimer = setTimeout(() => {
        this.resyncTimer = null;
        this.lastResync = Date.now();
        this.deps.orca.panels.post("cb.resync", {});
      }, wait);
    }
  }
  schedule(gen) {
    if (gen !== this.generation) return;
    const base = Math.min(MAX_DELAY, MIN_DELAY * 2 ** this.attempts);
    this.attempts++;
    const rnd = (this.deps.random ?? Math.random)();
    const delay = Math.min(MAX_DELAY, Math.max(MIN_DELAY, Math.round(base * (0.8 + 0.4 * rnd))));
    this.timer = setTimeout(() => {
      this.timer = null;
      void this.connect(gen);
    }, delay);
  }
};

// worker/main.ts
async function activate(orca) {
  const upstream = new Upstream({ orca });
  let notifier = null;
  let messageNotifier = null;
  let approvalNotifier = null;
  let reminderNotifier = null;
  const realtime = new Realtime({
    orca,
    upstream,
    onEvent: (e) => {
      void notifier?.handle(e);
      void messageNotifier?.handle(e);
      void approvalNotifier?.handle(e);
      void reminderNotifier?.handle(e);
    }
  });
  const { handlers, init, notifyState } = createHandlers({
    orca,
    upstream,
    realtime,
    messages: {
      reset: (ws) => messageNotifier?.reset(ws),
      markViewing: (id) => messageNotifier?.markViewing(id)
    }
  });
  notifier = createReviewNotifier({ orca, upstream, state: notifyState });
  messageNotifier = createMessageNotifier({ orca, upstream, state: notifyState });
  approvalNotifier = createApprovalNotifier({ orca, upstream, state: notifyState });
  reminderNotifier = createReminderNotifier({ orca, upstream, state: notifyState });
  for (const [name, fn] of Object.entries(handlers)) orca.panels.handle(name, fn);
  void init().catch(() => orca.log("startup failed; will retry on the first request"));
  orca.log("claudebridge worker started");
}
async function deactivate() {
}
export {
  deactivate,
  activate as default
};
