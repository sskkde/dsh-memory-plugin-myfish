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
    effectiveConfig[knob.name] = {
      value: Object.hasOwn(config, knob.name) ? config[knob.name] : settings[knob.name],
      source: origin.source,
      overridden: [...origin.overridden],
      conflict: origin.conflict === true,
    };
  }
  return effectiveConfig;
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
