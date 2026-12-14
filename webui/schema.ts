// Route and response names are part of the v1 wire contract. Keep page keys
// explicit because several resources do not use their route name in JSON.
export const resources = {
  status: {group: "Tracker", label: "Overview", kind: "overview"},
  metrics: {group: "Tracker", label: "Metrics", kind: "text"},
  "tls-status": {group: "Tracker", label: "TLS", kind: "object"},
  users: {group: "Directory", label: "Users", kind: "page", field: "users"},
  groups: {group: "Directory", label: "Groups", kind: "page", field: "groups"},
  torrents: {group: "Directory", label: "Torrents", kind: "page", field: "torrents"},
  "user-passkeys": {group: "Directory", label: "Passkeys", kind: "page", field: "credentials"},
  "accounting/sessions": {group: "Accounting", label: "Sessions", kind: "page", field: "sessions"},
  "accounting/snatches": {group: "Accounting", label: "Completions", kind: "page", field: "snatches"},
  "held-credits": {group: "Accounting", label: "Held credits", kind: "page", field: "held_credits"},
  "ratio-policy": {group: "Accounting", label: "Ratio policy", kind: "object"},
  "bonus-policy": {group: "Accounting", label: "Bonus policy", kind: "object"},
  bans: {group: "Moderation", label: "Bans", kind: "page", field: "bans"},
  "client-rules": {group: "Moderation", label: "Client rules", kind: "page", field: "client_rules"},
  anomalies: {group: "Moderation", label: "Anomalies", kind: "page", field: "anomalies"},
  "user-limits": {group: "Moderation", label: "User limits", kind: "object"},
  "anomaly-policy": {group: "Moderation", label: "Anomaly policy", kind: "object"},
  "heuristic-policy": {group: "Moderation", label: "Heuristics", kind: "object"},
  admins: {group: "Administration", label: "Administrators", kind: "page", field: "admins"},
  "admin-tokens": {group: "Administration", label: "Admin tokens", kind: "page", field: "tokens"},
  settings: {group: "Administration", label: "Settings", kind: "page", field: "settings"},
  audit: {group: "Administration", label: "Audit log", kind: "page", field: "events"},
} as const;

export type Route = keyof typeof resources;
export const navigation = new Map<string, Route[]>();
for (const path of Object.keys(resources) as Route[]) {
  const {group} = resources[path];
  if (!navigation.has(group)) navigation.set(group, []);
  navigation.get(group)!.push(path);
}

export const details = {
  users: [
    {path: "accounting/users", label: "Totals"},
    {path: "ratio-policy/users", label: "Ratio"},
    {path: "bonus/users", label: "Bonus"},
    {path: "user-limits/users", label: "Limits"},
  ],
  torrents: [{path: "torrents", label: "Details"}, {path: "accounting/torrents", label: "Totals"}],
  anomalies: [{path: "anomalies", label: "Evidence"}],
} as const satisfies Partial<Record<Route, readonly {path: string; label: string}[]>>;
export type Detail = typeof details[keyof typeof details][number];
export function detailLinks(route: Route): readonly Detail[] {
  return route in details ? details[route as keyof typeof details] : [];
}

const access = ["private", "public", "denied"] as const;
const action = ["add", "remove"] as const;
const channel = ["http", "udp"] as const;
export type Input = "text" | "hash" | "positive" | "nonnegative" | readonly string[];
const operations = {
  users: {title: "Create user", inputs: {name: "text"}},
  "user-state": {title: "Change user state", inputs: {user: "text", state: ["enabled", "disabled"]}},
  "user-groups": {title: "Edit membership", inputs: {user: "text", group: "text", action}},
  groups: {title: "Create group", inputs: {name: "text"}},
  torrents: {title: "Register torrent", inputs: {info_hash: "hash", size_bytes: "positive", access}},
  "torrent-access": {title: "Change access", inputs: {info_hash: "hash", access}},
  "torrent-groups": {title: "Edit torrent group", inputs: {info_hash: "hash", group: "text", action}},
  settings: {title: "Set value", inputs: {key: "text", value: "text"}},
  "user-passkeys": {title: "Issue passkey", inputs: {user: "text", channel}},
  "user-passkey-rotate": {title: "Rotate passkey", inputs: {user: "text", channel, grace_seconds: "nonnegative"}},
  "user-passkey-expire": {title: "Set expiration", inputs: {credential_id: "positive", expires_in_seconds: "positive"}},
  "user-passkey-revoke": {title: "Revoke passkey", inputs: {credential_id: "positive"}},
} as const satisfies Record<string, {title: string; inputs: Record<string, Input>}>;

export type Command = keyof typeof operations;
export const commands: Partial<Record<Route, readonly Command[]>> = {
  users: ["users", "user-state", "user-groups"],
  groups: ["groups"],
  torrents: ["torrents", "torrent-access", "torrent-groups"],
  settings: ["settings"],
  "user-passkeys": ["user-passkeys", "user-passkey-rotate", "user-passkey-expire", "user-passkey-revoke"],
};
export function operation(command: Command): {title: string; inputs: Record<string, Input>} {
  return operations[command];
}

export function serialize(command: Command, form: FormData): string {
  const values: Record<string, string | number> = {};
  for (const [field, kind] of Object.entries(operation(command).inputs)) {
    const value = form.get(field);
    const invalid = new Error("Check " + pretty(field) + ".");
    if (typeof value !== "string" || !value) throw invalid;
    if (kind === "positive" || kind === "nonnegative") {
      if (!/^\d+$/.test(value) || !Number.isSafeInteger(Number(value)) ||
          (kind === "positive" && Number(value) === 0)) throw invalid;
      values[field] = Number(value);
    } else {
      if (kind === "hash" && !/^[0-9a-fA-F]{40}$/.test(value)) throw invalid;
      if (typeof kind !== "string" && !kind.includes(value)) throw invalid;
      values[field] = value;
    }
  }
  return JSON.stringify(values);
}

export const pretty = (name: string) => name.replaceAll("_", " ");
export const message = (error: unknown) => error instanceof Error ? error.message : "Request failed";
