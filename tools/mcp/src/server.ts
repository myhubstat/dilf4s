/**
 * The MCP server: the tools of `tools.ts` behind the SDK's protocol layer. It holds no state but its gas cap, and its
 * handlers are the pure tool functions, so a call's result depends on its arguments alone.
 *
 * It is built on the SDK's low-level `Server`, which the SDK keeps for advanced use, rather than `McpServer`: the
 * tools read and refuse their own arguments as structured results, where `McpServer` validates them first and refuses
 * with unstructured text. A handler never throws; if the SDK's own code did, its protocol layer answers that request
 * with a JSON-RPC error, and the server goes on.
 */
import { err, ok, type Result, type Thrown } from "@kd5ujc/dilf4s-core";
import { isArrayGuarded, isRevokedProxy, readGuarded, REVOKED } from "@kd5ujc/dilf4s-core/internal";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import type { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import { CallToolRequestSchema, ListToolsRequestSchema, type CallToolResult } from "@modelcontextprotocol/sdk/types.js";

import { isRawJsonValue, jsonData, jsonText, type NoJsonText } from "./boundary.js";
import { DEFAULT_GAS_CAP, GAS_CAP_CEILING } from "./limits.js";
import { TOOLS } from "./schemas.js";
import { callTool, type ToolResult } from "./tools.js";

/** The server's name and version, as `initialize` reports them. */
export const SERVER_INFO = { name: "dilf4s-jlvm", version: "0.1.0" } as const;

const INSTRUCTIONS =
  "Tools for the dilf4s JLVM, a strict, deterministic, gas-metered JSON expression language for ledger contracts (language 1, gas schedule 2). Call jlvm_ops for the operations and their argument kinds, jlvm_check to parse and compile a program, and jlvm_evaluate to run it on data and host bindings within a gas limit. Programs and values are JSON surface text: \"0x\" + lowercase hex strings are bytes. Results are deterministic and bounded.";

/** How a server is made. */
export interface ServerOptions {
  /** The highest gas limit a call may ask for: a whole number from 0 to {@link GAS_CAP_CEILING}; {@link DEFAULT_GAS_CAP} unless given. */
  readonly gasCap?: number;
}

/** Why no server was made: a gas cap that is not a whole number from 0 to `max` ({@link GAS_CAP_CEILING}). */
export interface GasCapRange {
  readonly kind: "GasCapRange";
  readonly max: number;
}

/**
 * Why no server was made: options that are no object (or a Proxy caller code revoked, or one whose prototypes reach
 * one, read through core's guard), or a gas cap out of its range.
 */
export type ServerRefusal = { readonly kind: "NotOptions" } | GasCapRange;

/** A JLVM MCP server, ready to connect to one transport. */
export interface JlvmServer {
  /** Its gas cap. */
  readonly gasCap: number;
  /** Starts serving over `transport`. */
  connect(transport: Transport): Promise<void>;
  /** Stops serving. */
  close(): Promise<void>;
}

/**
 * Why a tool result has no MCP form: it is no tool result (not an object holding an object `structured` whose JSON is an
 * object, and a boolean `isError`, or one caller code revoked while it was read); its structured content has no JSON
 * text (a bigint, a cycle, a `toJSON` of its own); or `JSON.parse` threw on that text, what it threw kept (no engine is
 * known to, on `JSON.stringify`'s own text). No tool gives such a result: each is built of JSON's own values.
 */
export type NoCallToolResult =
  | { readonly kind: "NotAToolResult" }
  | { readonly kind: "NoJsonText"; readonly reason: NoJsonText }
  | { readonly kind: "NotReparsed"; readonly cause: Thrown<"jsonParse"> };

const NOT_A_TOOL_RESULT: NoCallToolResult = Object.freeze({ kind: "NotAToolResult" });

/**
 * A tool result as MCP's `CallToolResult`: the structured content, and the same as JSON text, as the spec asks; or why
 * it has none. Each of the result's two fields is read once, guarded, and `structured` is serialized once: the text is
 * that serialization, and the structured content is the text read back as plain data, each number kept as its own
 * digits (`boundary.ts`), so the two are one snapshot and the reply writes the same JSON in both, whatever getters or
 * `toJSON` the caller's object has.
 */
export function toCallToolResult(r: ToolResult): Result<CallToolResult, NoCallToolResult> {
  const given: unknown = r;
  if (typeof given !== "object" || given === null || isRevokedProxy(given)) return err(NOT_A_TOOL_RESULT);
  const structured: unknown = readGuarded(given, "structured");
  const isError: unknown = readGuarded(given, "isError");
  if (typeof structured !== "object" || structured === null || isArrayGuarded(structured) || typeof isError !== "boolean") return err(NOT_A_TOOL_RESULT);
  const text = jsonText(structured);
  if (!text.ok) return err({ kind: "NoJsonText", reason: text.error });
  const content = jsonData(text.value);
  if (!content.ok) return err({ kind: "NotReparsed", cause: content.error });
  // a `toJSON` may give what is no object (a number, kept as its digits, is a raw JSON value): then there is no
  // structured content
  const data = content.value;
  if (typeof data !== "object" || data === null || Array.isArray(data) || isRawJsonValue(data)) return err(NOT_A_TOOL_RESULT);
  return ok({ content: [{ type: "text", text: text.value }], structuredContent: data as Readonly<Record<string, unknown>>, ...(isError ? { isError: true } : {}) });
}

/**
 * The answer to a call whose result has no MCP form, the wire's presentation of {@link NoCallToolResult}: no tool gives
 * such a result, so this is the boundary's answer, should one ever be made.
 */
const noCallToolResult = (): CallToolResult => ({ content: [{ type: "text", text: "the tool's result has no MCP form" }], isError: true });

/**
 * A server with these options; options that are no object, and a gas cap that is not a whole number from 0 to
 * {@link GAS_CAP_CEILING}, are refused ({@link ServerRefusal}).
 */
export function createServer(options: ServerOptions = {}): { readonly ok: true; readonly value: JlvmServer } | { readonly ok: false; readonly error: ServerRefusal } {
  const given: unknown = options;
  const read: unknown = typeof given === "object" && given !== null ? readGuarded(given, "gasCap") : REVOKED;
  if (read === REVOKED) return { ok: false, error: { kind: "NotOptions" } };
  // the default only where no cap is given: `null` is a cap given, and no whole number
  const cap: unknown = read === undefined ? DEFAULT_GAS_CAP : read;
  if (typeof cap !== "number" || !Number.isSafeInteger(cap) || cap < 0 || cap > GAS_CAP_CEILING) return { ok: false, error: { kind: "GasCapRange", max: GAS_CAP_CEILING } };
  // eslint-disable-next-line @typescript-eslint/no-deprecated -- the low-level Server: see the module's header
  const server = new Server(SERVER_INFO, { capabilities: { tools: {} }, instructions: INSTRUCTIONS });
  server.setRequestHandler(ListToolsRequestSchema, () => ({ tools: TOOLS.map((t) => ({ ...t })) }));
  server.setRequestHandler(CallToolRequestSchema, (request) => {
    const answer = toCallToolResult(callTool(request.params.name, request.params.arguments, cap));
    return answer.ok ? answer.value : noCallToolResult();
  });
  return {
    ok: true,
    value: Object.freeze({
      gasCap: cap,
      connect: (transport: Transport) => server.connect(transport),
      close: () => server.close(),
    }),
  };
}
