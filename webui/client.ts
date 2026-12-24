import { pretty, resources, type Command, type Detail, type Route } from "./schema.ts";

export type Row = Record<string, unknown>;
export type OverviewData = Row & {
  ready: boolean; version?: string; swarms: number; peers: number; seeds: number; leechers: number; accounting: Row;
  announce_urls?: string[];
};
export type Result =
  | {kind: "overview"; data: OverviewData}
  | {kind: "text"; text: string}
  | {kind: "object"; data: Row}
  | {kind: "page"; rows: Row[]; next: string | null};
export type Change = Readonly<{command: Command; key: string; body: string}>;
export type Mutation = {kind: "saved"} | {kind: "issued"; passkey: string} | {kind: "replayed"};

export function prepare(command: Command, body: string, prior?: Change | null): Change {
  if (prior?.command === command && prior.body === body) return prior;
  return {command, body, key: crypto.randomUUID()};
}

function invalid(): never { throw new Error("Unexpected tracker response"); }
function object(value: unknown): Row {
  if (!value || typeof value !== "object" || Array.isArray(value)) invalid();
  return value as Row;
}

// Preserve large byte counters when the runtime supports JSON source text.
// A rounded accounting value should never be presented as an exact integer.
function parse(text: string): Row {
  return object(JSON.parse(text, (_key, value: unknown, context?: {source: string}) => {
    if (typeof value === "number" && Number.isInteger(value) && !Number.isSafeInteger(value)) {
      if (!context?.source) throw new Error("This browser cannot display large counters exactly.");
      return context.source;
    }
    return value;
  }));
}

function overview(row: Row): OverviewData {
  if (typeof row.ready !== "boolean") invalid();
  if (row.version !== undefined && typeof row.version !== "string") invalid();
  for (const key of ["swarms", "peers", "seeds", "leechers"]) {
    const count = row[key];
    if (typeof count !== "number" || !Number.isSafeInteger(count) || count < 0) invalid();
  }
  object(row.accounting);
  const urls = row.announce_urls;
  if (urls !== undefined && !(Array.isArray(urls) && urls.every(url => typeof url === "string"))) invalid();
  return row as OverviewData;
}

function page(data: Row, field: string): Result {
  const rows = data[field], next = data.next_cursor;
  if (!Array.isArray(rows) || rows.length > 100) invalid();
  if (next !== null && (typeof next !== "string" || !next || next.length > 64 || !rows.length)) invalid();
  return {kind: "page", rows: rows.map(object), next};
}

export function session(token: string, expired: () => void, send: typeof fetch = fetch) {
  const controller = new AbortController();
  const signal = controller.signal;

  async function request(path: string, change?: Change, cancel?: AbortSignal) {
    const headers = new Headers({Authorization: "Bearer " + token});
    if (change) {
      headers.set("Content-Type", "application/json");
      headers.set("Idempotency-Key", change.key);
    }
    const active = cancel ? AbortSignal.any([cancel, signal]) : signal;
    active.throwIfAborted();
    const response = await send("/admin/v1/" + path, {
      method: change ? "POST" : "GET", headers, body: change?.body,
      cache: "no-store", credentials: "omit", redirect: "error", mode: "same-origin", signal: active
    });
    active.throwIfAborted();
    if (response.status === 401) {
      controller.abort();
      expired();
      throw new Error("Token rejected. Connect with a valid administrator token.");
    }
    const text = await response.text();
    active.throwIfAborted();
    if (!response.ok) {
      let code: unknown, field: unknown;
      try { ({code, field} = object(parse(text).error)); } catch { /* use the HTTP status */ }
      throw new Error(typeof code === "string" ? pretty(code) + (field ? ": " + field : "") : "Request failed (" + response.status + ")");
    }
    return text;
  }

  async function json(path: string, change?: Change, cancel?: AbortSignal) {
    const row = parse(await request(path, change, cancel));
    if (row.ok !== true) invalid();
    return row;
  }

  async function identify(): Promise<string> {
    const {name} = object((await json("whoami")).admin);
    if (typeof name !== "string" || !name) invalid();
    return name;
  }

  async function read(route: Route, cursor?: string, cancel?: AbortSignal): Promise<Result> {
    const spec = resources[route];
    if (cursor && spec.kind !== "page") throw new Error("Unexpected cursor");
    if (spec.kind === "text") return {kind: "text", text: await request(route, undefined, cancel)};
    const query = spec.kind === "page" ? "?limit=25" + (cursor ? "&cursor=" + encodeURIComponent(cursor) : "") : "";
    const data = await json(route + query, undefined, cancel);
    if (spec.kind === "page") return page(data, spec.field);
    if (spec.kind === "overview") return {kind: "overview", data: overview(data)};
    return {kind: "object", data};
  }

  async function detail(link: Detail, id: unknown, cancel?: AbortSignal) {
    if (typeof id !== "number" || !Number.isSafeInteger(id) || id <= 0) throw new Error("Invalid record ID");
    return json(link.path + "/" + id, undefined, cancel);
  }

  async function mutate(change: Change): Promise<Mutation> {
    const data = await json(change.command, change);
    if (change.command === "user-passkeys" || change.command === "user-passkey-rotate") {
      if (typeof data.passkey === "string" && /^[0-9a-f]{64}$/.test(data.passkey))
        return {kind: "issued", passkey: data.passkey};
      // The v1 server deliberately omits the secret in its stored result.
      if (data.passkey === undefined && object(data.credential).id != null) return {kind: "replayed"};
      invalid();
    }
    return {kind: "saved"};
  }

  return {identify, read, detail, mutate, close: () => controller.abort(), signal};
}
export type Session = ReturnType<typeof session>;
