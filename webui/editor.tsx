import { useEffect, useRef, useState } from "preact/hooks";
import { prepare, type Change, type Session } from "./client.ts";
import { message, operation, pretty, serialize, type Command, type Input } from "./schema.ts";

function Field({name, kind}: {name: string; kind: Input}) {
  if (typeof kind !== "string") return <select name={name} required>
    {kind.map(value => <option key={value}>{value}</option>)}
  </select>;
  if (kind === "positive" || kind === "nonnegative")
    return <input name={name} required type="number" min={kind === "positive" ? 1 : 0}
      max={Number.MAX_SAFE_INTEGER}/>;
  return <input name={name} required type="text" pattern={kind === "hash" ? "[0-9a-fA-F]{40}" : undefined}
    placeholder={kind === "hash" ? "40 hexadecimal characters" : undefined}/>;
}

export function Editor({command, client, close, saved}: {
  command: Command; client: Session; close: () => void; saved: () => void;
}) {
  const {title, inputs} = operation(command);
  const dialog = useRef<HTMLDialogElement>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [secret, setSecret] = useState("");
  const pending = useRef<Change | null>(null);
  useEffect(() => { dialog.current?.showModal(); }, []);
  async function submit(form: HTMLFormElement) {
    if (busy || secret) return;
    let body: string;
    try { body = serialize(command, new FormData(form)); }
    catch (e) { setError(message(e)); return; }
    if (!confirm(title + "?\n\n" + JSON.stringify(JSON.parse(body), null, 2))) return;
    setBusy(true);
    setError("");
    try {
      pending.current = prepare(command, body, pending.current);
      const result = await client.mutate(pending.current);
      saved();
      if (result.kind === "issued") setSecret(result.passkey);
      else if (result.kind === "replayed") setSecret("Previously issued. The original passkey is no longer available.");
      else close();
    } catch (e) {
      if (!client.signal.aborted) setError(message(e) + ". Check the audit log if the outcome is unclear.");
    } finally { setBusy(false); }
  }
  return <dialog ref={dialog} aria-labelledby="editor-title" onCancel={e => {e.preventDefault(); if (!busy) close();}}>
    <form autoComplete="off" onSubmit={e => {e.preventDefault(); void submit(e.currentTarget);}}>
      <h2 id="editor-title">{title}</h2>
      {secret ? <><p>One-time result</p><p class="secret">{secret}</p></> :
        Object.entries(inputs).map(([name, kind]) => <label key={name}>{pretty(name)}
          <Field name={name} kind={kind}/>
        </label>)}
      <p role="alert">{error}</p>
      <div class="row"><button type="button" disabled={busy} onClick={close}>{secret ? "Done" : "Cancel"}</button>
        {!secret && <button class="primary" disabled={busy}>{busy ? "Saving…" : "Review change"}</button>}</div>
    </form>
  </dialog>;
}
