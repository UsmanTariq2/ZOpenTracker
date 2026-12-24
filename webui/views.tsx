import { useEffect, useRef, useState } from "preact/hooks";
import type { OverviewData, Row, Session } from "./client.ts";
import { label, nested, show } from "./format.ts";
import { message, type Detail } from "./schema.ts";

function Value({name, value}: {name: string; value: unknown}) {
  const shown = show(name, value);
  if (shown) return <span title={shown.exact}>{shown.text}</span>;
  if (Array.isArray(value)) return <>{value.map((item, i) => <Value key={i} name={name} value={item}/>)}</>;
  return <dl>{Object.entries(value as object).map(([field, item]) =>
    <div key={field}><dt>{label(field)}</dt><dd><Value name={field} value={item}/></dd></div>)}</dl>;
}

export type Selection = {link: Detail; id: unknown};
export function Table({rows, links = [], select}: {
  rows: Row[]; links?: readonly Detail[]; select?: (item: Selection) => void;
}) {
  if (!rows.length) return <p>No records on this page.</p>;
  const columns = [...new Set(rows.flatMap(row => Object.keys(row)))];
  return <div class="panel"><table>
    <thead><tr>{links.length > 0 && <th scope="col">Inspect</th>}
      {columns.map(column => <th key={column} scope="col">{label(column)}</th>)}</tr></thead>
    <tbody>{rows.map((row, i) => <tr key={i}>
      {links.length > 0 && <td>{links.map(link =>
        <button key={link.path} onClick={() => select?.({link, id: row.id})}>{link.label}</button>)}</td>}
      {columns.map(column => <td key={column}><Value name={column} value={row[column]}/></td>)}</tr>)}</tbody>
  </table></div>;
}

// Plain values share one table. A value with fields of its own gets a section.
export function Fields({data}: {data: object}) {
  const entries = Object.entries(data).filter(([key]) => key !== "ok");
  const plain = entries.filter(([key, value]) => show(key, value));
  return <>
    {plain.length > 0 && <div class="panel"><table class="fields"><tbody>{plain.map(([key, value]) =>
      <tr key={key}><td>{label(key)}</td><td><Value name={key} value={value}/></td></tr>)}</tbody></table></div>}
    {entries.filter(([key, value]) => !show(key, value)).map(([key, value]) => <section key={key}>
      <h3>{label(key)}</h3>
      {Array.isArray(value) && value.every(nested) ? <Table rows={value as Row[]}/> : <Fields data={value}/>}
    </section>)}
  </>;
}

export function Overview({data}: {data: OverviewData}) {
  const {ready, version, swarms, peers, seeds, leechers, accounting,
    announce_urls: urls, ...details} = data;
  const cards = {State: ready ? "Ready" : "Offline", Version: version ?? "—",
    Swarms: swarms, Peers: peers, Seeds: seeds, Leechers: leechers};
  return <>
    <div class="cards">{Object.entries(cards).map(([label, value]) =>
      <div key={label} class="card"><small>{label}</small>
        <b>{typeof value === "number" ? value.toLocaleString() : String(value)}</b></div>)}</div>
    {urls && <div class="details"><section><h2>Announce URLs</h2>
      {urls.length ? urls.map(url => <p key={url}><code>{url}</code></p>)
        : <p>No address that other machines can use.</p>}</section></div>}
    <div class="details"><section><h2>Tracker</h2><Fields data={details}/></section>
      <section><h2>Accounting</h2><Fields data={accounting}/></section></div>
  </>;
}

export function Inspector({selection, client, close}: {
  selection: Selection; client: Session; close: () => void;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [data, setData] = useState<Row>();
  const [error, setError] = useState("");
  const {link, id} = selection;
  useEffect(() => {
    dialog.current?.showModal();
    const request = new AbortController();
    client.detail(link, id, request.signal).then(setData).catch(e => {
      if (!request.signal.aborted) setError(message(e));
    });
    return () => request.abort();
  }, [client, link, id]);
  return <dialog class="inspector" ref={dialog} aria-labelledby="detail-title" onCancel={close}>
    <div class="row"><h2 id="detail-title">{link.label} · #{String(id)}</h2>
      <button onClick={close}>Close</button></div>
    {error ? <p role="alert">{error}</p> : !data ? <p>Loading…</p> :
      <Fields data={data}/>}
  </dialog>;
}
