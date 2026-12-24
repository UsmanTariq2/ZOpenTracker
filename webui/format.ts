// Shows a value of the API in units for people. The name of its field decides.
export type Shown = {text: string; exact?: string};

const time = /_at$|^not_before$|^grace_(until|deadline)$/;
const dates = new Intl.DateTimeFormat(undefined, {year: "numeric", month: "short", day: "numeric",
  hour: "2-digit", minute: "2-digit", second: "2-digit", timeZoneName: "short"});

export const label = (name: string) =>
  name.replace("micropoints", "points").replace(/_bp$/, "").replace("tls", "TLS").replaceAll("_", " ");

export const nested = (value: unknown): value is object => value !== null && typeof value === "object";

// Works on digits, because large counters arrive as text and must not be rounded.
function decimal(units: bigint, places: number): string {
  const digits = String(units < 0n ? -units : units).padStart(places + 1, "0");
  const fraction = digits.slice(-places).replace(/0+$/, "");
  return (units < 0n ? "-" : "") + digits.slice(0, -places) + (fraction && "." + fraction);
}

// Null when the value has fields of its own to show.
export function show(name: string, value: unknown): Shown | null {
  if (value == null) return {text: "—"};
  if (nested(value)) {
    if (Array.isArray(value)) {
      const items = value.map(item => show(name, item)?.text);
      return items.includes(undefined) ? null : {text: items.join(", ") || "—"};
    }
    const {id, name: called, unlimited, numerator, denominator, ...rest} = value as Record<string, unknown>;
    if (!Object.keys(value).length) return {text: "—"};
    if (Object.keys(rest).length) return null;
    if (typeof called === "string" && id !== undefined) return {text: called + " (#" + id + ")"};
    if (typeof unlimited !== "boolean" || !unlimited && !(Number(denominator) > 0)) return null;
    const exact = numerator + " / " + denominator;
    return {exact, text: unlimited ? "unlimited"
      : decimal(BigInt(String(numerator)) * 1000n / BigInt(String(denominator)), 3)};
  }
  const text = String(value);
  if (!/^-?\d+$/.test(text)) return {text};
  if (time.test(name)) {
    const date = new Date(Number(text) * 1000);
    if (text === "0" || isNaN(+date)) return {text: text === "0" ? "—" : text, exact: text};
    return {text: dates.format(date), exact: text + " = " + date.toISOString()};
  }
  if (name.includes("micropoints")) return {text: decimal(BigInt(text), 6), exact: text + " micropoints"};
  if (name.endsWith("_bp")) return {text: decimal(BigInt(text), 4), exact: text + " basis points"};
  if (/^max(imum)?_(?!.*bytes)/.test(name) && text === "4294967295" ||
      /^request(s_per_second|_burst)$/.test(name) && text === "0") return {text: "No limit", exact: text};
  return {text};
}
