import { useEffect, useRef, useState } from "preact/hooks";
import type { OverviewData, Row, Session } from "./client.ts";
import { message, pretty, type Detail } from "./schema.ts";

export type Selection = {link: Detail; id: unknown};
export function Table({rows, links = [], select}: {
  rows: Row[]; links?: readonly Detail[]; select?: (item: Selection) => void;
}) {
  if (!rows.length) return <p>No records on this page.</p>;
  const columns = [...new Set(rows.flatMap(row => Object.keys(row)))];
  return <div class="panel"><table>
    <thead><tr>{links.length > 0 && <th scope="col">Inspect</th>}
      {columns.map(column => <th key={column} scope="col">{pretty(column)}</th>)}</tr></thead>
    <tbody>{rows.map((row, i) => <tr key={i}>
      {links.length > 0 && <td>{links.map(link =>
        <button key={link.path} onClick={() => select?.({link, id: row.id})}>{link.label}</button>)}</td>}
      {columns.map(column => {
        const value = row[column];
        return <td key={column}>{value == null ? "—" : typeof value === "object"
          ? JSON.stringify(value) : String(value)}</td>;
      })}</tr>)}</tbody>
  </table></div>;
}

export const fields = (data: object) => Object.entries(data).filter(([key]) => key !== "ok")
  .map(([field, value]) => ({field: pretty(field), value}));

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
    <div class="details"><section><h2>Tracker</h2><Table rows={fields(details)}/></section>
      <section><h2>Accounting</h2><Table rows={fields(accounting)}/></section></div>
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
      fields(data).map(({field, value}) => <section key={field}>
        <h3>{field}</h3>
        {value && typeof value === "object" && !Array.isArray(value)
          ? <Table rows={fields(value)}/>
          : <p>{JSON.stringify(value)}</p>}
      </section>)}
  </dialog>;
}
