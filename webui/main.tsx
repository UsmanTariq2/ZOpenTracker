import { render } from "preact";
import { useEffect, useRef, useState } from "preact/hooks";
import { session, type Session } from "./client.ts";
import { message, navigation, resources, type Route } from "./schema.ts";
import { Resource } from "./resource.tsx";

function App() {
  const [name, setName] = useState("");
  const [route, select] = useState<Route>("status");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const client = useRef<Session | null>(null);
  function logout(reason = "") {
    client.current?.close();
    client.current = null;
    setName("");
    select("status");
    setBusy(false);
    setError(reason);
  }
  useEffect(() => {
    const clear = () => logout();
    addEventListener("pagehide", clear);
    return () => {removeEventListener("pagehide", clear); client.current?.close();};
  }, []);
  async function connect(form: HTMLFormElement) {
    if (busy) return;
    const token = String(new FormData(form).get("token"));
    form.reset();
    setBusy(true);
    setError("");
    const active = session(token, () => logout("Token rejected. Connect with a valid administrator token."));
    client.current = active;
    try {
      const user = await active.identify();
      if (!active.signal.aborted) setName(user);
    } catch (e) {
      if (!active.signal.aborted) logout(message(e));
    } finally { if (!active.signal.aborted) setBusy(false); }
  }
  return <>
    <header><strong><span aria-hidden="true">Z</span> ZOpenTracker</strong>
      {name && <div id="session">{name}<button onClick={() => logout()}>Sign out</button></div>}</header>
    <main>{name && client.current ? <section id="workspace">
      <nav aria-label="Resources">{[...navigation].map(([section, links]) =>
        <div key={section}><small>{section}</small>
          {links.map(path => <button key={path}
            aria-current={route === path ? "page" : undefined} onClick={() => select(path)}>{resources[path].label}</button>)}
        </div>)}</nav>
      <Resource route={route} key={route} client={client.current}/>
    </section> : <form id="login" autoComplete="off" onSubmit={e => {e.preventDefault(); void connect(e.currentTarget);}}>
      <small>Tracker administration</small><h1>Connect to your tracker</h1>
      <p>{location.origin}</p>
      <label>Administrator token<input type="password" name="token" autoComplete="off" required
        maxLength={64} pattern="[0-9a-f]{64}" placeholder="64 lowercase hexadecimal characters"/></label>
      <p>The token stays in this tab until you sign out or reload.</p>
      {error && <p role="alert">{error}</p>}
      <button class="primary" disabled={busy}>{busy ? "Connecting…" : "Connect"}</button>
    </form>}</main>
  </>;
}
render(<App/>, document.getElementById("app")!);
