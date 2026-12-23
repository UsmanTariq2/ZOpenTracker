import assert from "node:assert/strict";
import { test } from "node:test";
import { prepare, session } from "./client.ts";
import { detailLinks, resources, serialize, type Route } from "./schema.ts";

const reply = (data: unknown) => session("test", () => {}, async () => Response.json(data));

test("each list requires its declared array and nullable cursor", async () => {
  for (const route of Object.keys(resources) as Route[]) {
    const spec = resources[route];
    if (spec.kind !== "page") continue;
    const empty = {ok: true, [spec.field]: [], next_cursor: null};
    assert.deepEqual(await reply(empty).read(route), {kind: "page", rows: [], next: null});
    await assert.rejects(reply({ok: true, other: [], next_cursor: null}).read(route), /Unexpected/);
    await assert.rejects(reply({...empty, next_cursor: 1}).read(route), /Unexpected/);
    await assert.rejects(reply({...empty, [spec.field]: [null]}).read(route), /Unexpected/);
  }
});

test("opaque cursor, header authentication, and precise large counters", async () => {
  const client = session("test", () => {}, async (url, init) => {
    assert.equal(url, "/admin/v1/accounting/sessions?limit=25&cursor=9223372036854775807");
    assert.equal(new Headers(init?.headers).get("Authorization"), "Bearer test");
    assert.equal(init?.redirect, "error");
    assert.equal(init?.mode, "same-origin");
    assert.equal(init?.credentials, "omit");
    return new Response('{"ok":true,"sessions":[{"bytes":9007199254740993}],"next_cursor":null}');
  });
  const result = await client.read("accounting/sessions", "9223372036854775807");
  assert.deepEqual(result, {kind: "page", rows: [{bytes: "9007199254740993"}], next: null});
});

test("invalid identity, overview and detail IDs fail closed", async () => {
  const client = reply({ok: true, admin: {}, ready: "false"});
  await assert.rejects(client.identify(), /Unexpected/);
  await assert.rejects(client.read("status"), /Unexpected/);
  await assert.rejects(client.detail(detailLinks("users")[0], "../groups"), /Invalid record/);
  await assert.rejects(client.read("metrics", "23"), /Unexpected cursor/);
});

test("unauthorized response expires the session once and prevents further sends", async () => {
  let calls = 0, expirations = 0;
  const client = session("test", () => expirations++, async () => {
    calls++;
    return new Response("", {status: 401});
  });
  await assert.rejects(client.identify(), /rejected/);
  await assert.rejects(client.read("users"), {name: "AbortError"});
  assert.equal(calls, 1);
  assert.equal(expirations, 1);
});

test("a cancelled page cannot deliver a late response", async () => {
  const request = new AbortController();
  const client = session("test", () => {}, async () => {
    request.abort();
    return Response.json({ok: true, users: [], next_cursor: null});
  });
  await assert.rejects(client.read("users", "", request.signal), {name: "AbortError"});
  assert.equal(client.signal.aborted, false);
});

test("retry preserves request bytes and key only for the same operation", async () => {
  const change = prepare("users", '{"name":"alice"}');
  assert.equal(prepare("users", change.body, change), change);
  assert.notEqual(prepare("groups", change.body, change).key, change.key);
  assert.notEqual(prepare("users", '{"name":"bob"}', change).key, change.key);
  const client = session("test", () => {}, async (url, init) => {
    assert.equal(url, "/admin/v1/users");
    assert.equal(init?.body, change.body);
    assert.equal(new Headers(init?.headers).get("Idempotency-Key"), change.key);
    return Response.json({ok: false, error: {code: "idempotency_conflict"}}, {status: 409});
  });
  await assert.rejects(client.mutate(change), /idempotency conflict/);
});

test("a sanitized passkey retry is distinct from initial issuance", async () => {
  const change = prepare("user-passkeys", '{"user":"alice","channel":"http"}');
  const stored = {ok: true, credential: {id: 6}, secret_replay: false};
  const passkey = "0".repeat(64);
  assert.deepEqual(await reply({...stored, passkey}).mutate(change), {kind: "issued", passkey});
  assert.deepEqual(await reply(stored).mutate(change), {kind: "replayed"});
  await assert.rejects(reply({ok: true}).mutate(change), /Unexpected/);
});

test("integer ranges and choices are checked at the form boundary", () => {
  const values = new FormData();
  values.set("credential_id", "9007199254740993");
  assert.throws(() => serialize("user-passkey-revoke", values), /credential id/);
  values.set("user", "alice");
  values.set("channel", "http");
  values.set("grace_seconds", "0");
  assert.deepEqual(JSON.parse(serialize("user-passkey-rotate", values)),
    {user: "alice", channel: "http", grace_seconds: 0});
  values.set("channel", "other");
  assert.throws(() => serialize("user-passkey-rotate", values), /channel/);
});

test("announce URLs are optional, and must be text", async () => {
  const status = {ok: true, ready: true, swarms: 0, peers: 0, seeds: 0, leechers: 0, accounting: {}};
  for (const extra of [{}, {announce_urls: []}, {announce_urls: ["http://zopentracker.local:6969/announce"]}])
    assert.equal((await reply({...status, ...extra}).read("status")).kind, "overview");
  for (const announce_urls of [null, "x", [1]])
    await assert.rejects(reply({...status, announce_urls}).read("status"), /Unexpected/);
});
