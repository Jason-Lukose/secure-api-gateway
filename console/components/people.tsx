"use client";
import { api } from "@/lib/api";
import { fmtDate } from "@/lib/format";
import { useApi } from "./hooks";
import { useSession } from "./shell";
import { Empty, ErrorNote, Loading, PageHead, State, Table } from "./ui";

export function People() {
  const { me } = useSession();
  const users = useApi((s) => api.users(s), []);
  return (
    <>
      <PageHead title="People">
        <p>Who can open this console. The gateway&apos;s operator invites people, removes them, and sets their role. Ask the operator when something here should change.</p>
      </PageHead>
      {users.error && <ErrorNote error={users.error} retry={users.reload} />}
      {!users.data ? (!users.error && <Loading />) : users.data.items.length === 0 ? (
        <Empty title="Nobody is listed"><p>Ask the gateway&apos;s operator who has access.</p></Empty>
      ) : (
        <Table caption="People with access" rows={users.data.items} rowKey={(u) => u.id} columns={[
          { head: "Email", cell: (u) => <>{u.email}{u.email === me.email && <span className="quiet"> (you)</span>}</> },
          { head: "Role", cell: (u) => (u.role === "admin" ? <>Admin<span className="sub">Sees and changes everything</span></> : <>Viewer<span className="sub">Sees everything, changes nothing</span></>) },
          { head: "Sign-in", cell: (u) => (u.signed_in ? <State kind="ok">Has signed in</State> : <State kind="wait">Not yet</State>) },
          { head: "Invited", cell: (u) => <span className="nowrap">{fmtDate(u.created_at)}</span> },
        ]} />
      )}
    </>
  );
}
