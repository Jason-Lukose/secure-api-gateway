"use client";
import Link from "next/link";
import { usePathname, useSearchParams } from "next/navigation";
import { createContext, type ReactNode, useCallback, useContext, useEffect, useRef, useState } from "react";
import { api, FORBIDDEN_EVENT } from "@/lib/api";
import type { Me } from "@/lib/types";
import { useApi } from "./hooks";
import { ErrorNote, Loading } from "./ui";

interface Session { me: Me; canEdit: boolean; notify: (text: string) => void }
const SessionContext = createContext<Session | null>(null);

export function useSession(): Session {
  const s = useContext(SessionContext);
  if (!s) throw new Error("useSession needs the shell");
  return s;
}

const pages = [
  ["/", "Overview"], ["/routes", "Routes"], ["/clients", "Clients"],
  ["/webhooks", "Webhooks"], ["/audit", "Audit log"], ["/people", "People"],
] as const;

export function Shell({ children }: { children: ReactNode }) {
  const path = usePathname().replace(/(.)\/$/, "$1");
  const search = useSearchParams().toString();
  const { data: me, error, reload } = useApi((s) => api.me(s), []);
  const [open, setOpen] = useState(false);
  const [flash, setFlash] = useState<string | null>(null);
  const flashAt = useRef(0);
  const [signOutFailed, setSignOutFailed] = useState(false);

  // A refused change can mean that this person is no longer an admin.
  useEffect(() => {
    window.addEventListener(FORBIDDEN_EVENT, reload);
    return () => window.removeEventListener(FORBIDDEN_EVENT, reload);
  }, [reload]);

  // Keep a message that was set together with the move to this page.
  useEffect(() => {
    setOpen(false);
    if (Date.now() - flashAt.current > 1000) setFlash(null);
  }, [path, search]);

  const notify = useCallback((text: string) => {
    flashAt.current = Date.now();
    setFlash(text);
    window.scrollTo({ top: 0 });
  }, []);

  async function signOut() {
    setSignOutFailed(false);
    try {
      const res = await fetch("/auth/logout", { method: "POST", credentials: "same-origin", redirect: "manual" });
      // A redirect or 401 also means that the session is gone.
      if (res.type !== "opaqueredirect" && !res.ok && res.status !== 401) throw new Error("refused");
      window.location.assign("/signin");
    } catch {
      setSignOutFailed(true);
    }
  }

  return (
    <div className="frame">
      <a className="skip" href="#main">Skip to content</a>
      <header className="rail">
        <div className="rail-bar">
          <div className="rail-name"><strong>{me?.tenant ?? "\u00a0"}</strong><span>API gateway console</span></div>
          <button type="button" className="btn rail-toggle" aria-expanded={open} aria-controls="rail-body" onClick={() => setOpen(!open)}>Menu</button>
        </div>
        <div className="rail-body" id="rail-body" data-open={open}>
          <nav aria-label="Main">
            <ul>
              {pages.map(([href, name]) => (
                <li key={href}><Link href={href} aria-current={path === href ? "page" : undefined}>{name}</Link></li>
              ))}
            </ul>
          </nav>
          <div className="rail-foot">
            {me && <p>{me.email}<br />{me.role === "admin" ? "Admin" : "Viewer: can look, not change"}</p>}
            <button type="button" className="btn small" onClick={signOut}>Sign out</button>
            {signOutFailed && <p role="alert">Sign-out did not work. You are still signed in. Try again.</p>}
          </div>
        </div>
      </header>
      <main id="main" tabIndex={-1}>
        <div role="status">
          {flash && (
            <div className="note good flash"><span>{flash}</span>
              <button type="button" className="btn small" onClick={() => setFlash(null)}>Dismiss</button></div>
          )}
        </div>
        {me ? (
          <SessionContext value={{ me, canEdit: me.role === "admin", notify }}>{children}</SessionContext>
        ) : error ? <ErrorNote error={error} retry={reload} /> : <Loading />}
      </main>
    </div>
  );
}
