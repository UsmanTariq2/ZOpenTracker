import { useEffect, useState } from "preact/hooks";
import type { Result, Session } from "./client.ts";
import { commands, detailLinks, message, operation, resources, type Command, type Route } from "./schema.ts";
import { Editor } from "./editor.tsx";
import { fields, Inspector, Overview, Table, type Selection } from "./views.tsx";

export function Resource({route, client}: {route: Route; client: Session}) {
  const [stack, setStack] = useState([""]);
  const [command, edit] = useState<Command | null>(null);
  const [selection, inspect] = useState<Selection | null>(null);
  const [data, setData] = useState<Result | null>(null);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  useEffect(() => {
    const current = new AbortController();
    setData(null);
    setError("");
    client.read(route, stack.at(-1), current.signal).then(result => {
      if (!current.signal.aborted) setData(result);
    }).catch(e => {if (!current.signal.aborted) setError(message(e));});
    return () => current.abort();
  }, [client, stack, route]);
  const next = data?.kind === "page" ? data.next : null;
  return <article>
    <div class="row"><h1>{resources[route].label}</h1>
      <button onClick={() => {setStack([...stack]); setNotice("");}}>Refresh</button></div>
    <div id="actions">{commands[route]?.map(cmd =>
      <button key={cmd} onClick={() => {edit(cmd); setNotice("");}}>{operation(cmd).title}</button>)}</div>
    {notice && <p role="status">{notice}</p>}
    <div id="view" aria-live="polite">{error ? <p role="alert">{error}</p> :
      data === null ? "Loading…" :
      data.kind === "text" ? <div class="panel"><pre>{data.text}</pre></div> :
      data.kind === "overview" ? <Overview data={data.data}/> :
      data.kind === "page" ? <Table rows={data.rows} links={detailLinks(route)} select={inspect}/> :
      <Table rows={fields(data.data)}/>}
    </div>
    {(stack.length > 1 || next) && <div class="row" id="pages">
      <button disabled={stack.length === 1} onClick={() => setStack(stack.slice(0,-1))}>Previous</button>
      <span>Page {stack.length}</span><button disabled={!next}
        onClick={() => {if (next) setStack([...stack, next]);}}>Next</button>
    </div>}
    {selection && <Inspector selection={selection} client={client} close={() => inspect(null)}/>}
    {command && <Editor command={command} client={client} close={() => edit(null)}
      saved={() => {setStack([""]); setNotice("Change saved.");}}/>}
  </article>;
}
