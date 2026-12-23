import { buildPluginConfig, loadPluginSettings } from "./shared/plugin-config.mjs";
import { loadCredentialFiles } from "./shared/credentials.mjs";
import { KNOBS, resolveKnobs } from "./shared/config-schema.mjs";

export const PLUGIN_VERSION = "0.5.24";

/**
 * Namespace for the bridged OpenViking MCP tools. DSH publishes every MCP tool
 * as `mcp__<serverName>__<rawName>`, so this string is part of the
 * model-facing contract: changing it renames all of them.
 */
export const MCP_SERVER_NAME = "openviking";

/**
 * Resolve the plugin's configuration.
 *
 * `input` is what the cordis host hands the plugin — this harness has no config
 * file of its own. Every knob is declared in `shared/config-schema.mjs`, and
 * `ovcli.conf`'s `plugin` section outranks the host's input so one file
 * configures every harness and `ov config switch` moves them together.
 * Connection fields are the exception: an endpoint, key, identity or auth mode
 * named by the host is the more specific answer and stays ahead of the
 * credential chain.
 *
 * The layered priority for every visible knob is
 * `OPENVIKING_* env > ovcli.conf > cordis input / cordis.patch.yml > ov.conf > default`.
 * `effectiveConfig` records the winner's source plus the lower-priority
 * sources it actually overrode, so the control console can explain a value
 * without ever exposing a credential. `apiKey` is deliberately absent from
 * that diagnostic view.
 */
export function resolveConfig(input = {}, env = process.env, cwd = process.cwd()) {
  // ov.conf's `dsh` section is the legacy layer here as everywhere else, but
  // the cordis patch shares that slot; the host named this process's settings,
  // so it wins the overlap.
  const files = loadCredentialFiles(env);
  const ovSection = isPlainObject(files.ovFile.dsh) ? files.ovFile.dsh : {};
  const workspaceCwd = typeof cwd === "string" && cwd.trim() ? cwd.trim() : process.cwd();
  const config = buildPluginConfig("dsh", {
    env,
    cwd: workspaceCwd,
    legacy: { ...ovSection, ...input },
    version: PLUGIN_VERSION,
    hostInput: {
      peerId: input.peerId,
      account: input.account,
      user: input.user,
      apiKey: input.apiKey,
      baseUrl: input.endpoint,
      // The legacy knob layer this used to ride accepted both spellings.
      authMode: input.authMode || input.auth_mode,
    },
    deriveEffectivePeer: true,
  });

  const resolved = { ...config, peerId: config.effectivePeer.peerId };
  resolved.effectiveConfig = buildEffectiveConfig({
    config: resolved,
    input,
    env,
    cwd: workspaceCwd,
    cliFile: files.cliFile,
    ovFile: files.ovFile,
  });
  resolved.overrideConflicts = overrideConflictsOf(resolved.effectiveConfig);
  return resolved;
}

/**
 * Build the strictly publishable view of every visible knob.
 *
 * Values come from the fully resolved configuration (so a derived or
 * normalized value is what the UI shows), while the source labels come from a
 * fresh pass over the same layers in the documented order. That pass is also
 * where override conflicts are detected: a lower layer's value only counts as
 * "overridden" when a higher layer actually changed it.
 */
function buildEffectiveConfig({ config, input, env, cwd, cliFile, ovFile }) {
  const plugin = loadPluginSettings("dsh", env, {
    cwd,
    cliFile,
    clientVersion: PLUGIN_VERSION,
  });
  const { settings, provenance } = resolveKnobs({
    harness: "dsh",
    layers: [
      { name: "ov.conf", data: isPlainObject(ovFile.dsh) ? ovFile.dsh : {} },
      { name: "cordis.patch.yml", data: isPlainObject(input) ? input : {} },
      { name: "ovcli.conf", data: plugin },
    ],
    env,
  });

  const effectiveConfig = {};
  for (const knob of KNOBS) {
    // Credentials are never part of a diagnostic surface. The control
    // snapshot's contract is stricter than "not usually logged": omit the key
    // entirely rather than emitting an empty placeholder.
    if (knob.name === "apiKey") continue;
    const origin = provenance[knob.name] ?? { source: "default", overridden: [], conflict: false };
    const value = Object.hasOwn(config, knob.name) ? config[knob.name] : settings[knob.name];
    effectiveConfig[knob.name] = {
      value: sanitizeDiagnosticValue(knob.name, value),
      source: origin.source,
      overridden: [...origin.overridden],
      conflict: origin.conflict === true,
    };
  }
  return effectiveConfig;
}

/** Key shapes whose values can carry credentials inside a URL. */
const URL_LIKE_KEY = /baseurl|url|endpoint/i;
/** Key shapes that point at a filesystem location. */
const PATH_LIKE_KEY = /dir|path/i;
/** Query parameters that hold credentials rather than routing information. */
const CREDENTIAL_QUERY_KEY = /key|token|secret|password|passwd/i;
/** Absolute POSIX path or drive-qualified Windows path. */
const ABSOLUTE_PATH = /^(?:\/|[A-Za-z]:[\\/])/;

/**
 * Sanitize one diagnostic value before it is published by the control console.
 *
 * URL-shaped knobs lose their userinfo and any credential-looking query
 * parameter; path-shaped knobs report an absolute location as a placeholder so
 * the console never leaks the operator's filesystem layout. Arrays of URLs are
 * sanitized item by item; everything else is returned unchanged.
 */
export function sanitizeDiagnosticValue(key, value) {
  const name = typeof key === "string" ? key : "";
  if (Array.isArray(value)) {
    if (!URL_LIKE_KEY.test(name)) return value;
    return value.map(item => (typeof item === "string" ? sanitizeDiagnosticUrl(item) : item));
  }
  if (typeof value !== "string") return value;
  if (URL_LIKE_KEY.test(name)) return sanitizeDiagnosticUrl(value);
  if (PATH_LIKE_KEY.test(name) && ABSOLUTE_PATH.test(value)) return "<redacted-path>";
  return value;
}

function sanitizeDiagnosticUrl(raw) {
  try {
    const url = new URL(raw);
    url.username = "";
    url.password = "";
    for (const key of [...url.searchParams.keys()]) {
      if (CREDENTIAL_QUERY_KEY.test(key)) url.searchParams.delete(key);
    }
    return url.toString();
  } catch {
    // Unparseable strings still must not smuggle `//user:pass@` through.
    return raw.replace(/\/\/[^/@]*@/u, "//");
  }
}

/** Flat summary of every knob a higher-priority layer changed. */
export function overrideConflictsOf(effectiveConfig) {
  if (!effectiveConfig || typeof effectiveConfig !== "object") return [];
  return Object.entries(effectiveConfig)
    .filter(([, entry]) => entry?.conflict === true)
    .map(([knob, entry]) => ({
      knob,
      source: entry.source,
      overridden: [...(entry.overridden ?? [])],
    }));
}

function isPlainObject(value) {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}
