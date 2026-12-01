import { useEffect, useState } from "react";
import { api, ApiError, signInUrl, type Me } from "./api";
import { href, NO_FILTERS, useRoute } from "./router";
import { SceneDetail } from "./SceneDetail";
import { EntityDetail } from "./EntityDetail";
import { EvidenceDetail } from "./EvidenceDetail";
import { RelationshipDetail, RelationshipList } from "./Relationships";
import { SceneList } from "./SceneList";
import { TenantAdmin } from "./TenantAdmin";
import { TenantNav } from "./TenantNav";

const PROJECTION_VERSION = "1";

type Status = { kind: "loading" } | { kind: "signed-out" } | { kind: "error"; message: string } | { kind: "ready"; me: Me };

export function App() {
  const route = useRoute();
  const [status, setStatus] = useState<Status>({ kind: "loading" });

  useEffect(() => {
    (async () => {
      try {
        await api.session();
        setStatus({ kind: "ready", me: await api.me() });
      } catch (err) {
        if (err instanceof ApiError && err.status === 401) setStatus({ kind: "signed-out" });
        else setStatus({ kind: "error", message: err instanceof Error ? err.message : "Unexpected error." });
      }
    })();
  }, []);

  const signOut = async () => {
    try {
      await api.logout();
    } finally {
      setStatus({ kind: "signed-out" });
    }
  };

  if (status.kind === "loading") return <p className="muted center">Loading…</p>;
  if (status.kind === "error") return <p role="alert" className="error center">{status.message}</p>;
  if (status.kind === "signed-out") {
    return (
      <main className="center">
        <h1>Correlis</h1>
        <p>See the attack as a system.</p>
        <a className="button" href={signInUrl(`/app/${window.location.hash}`)}>
          Sign in
        </a>
      </main>
    );
  }

  const { me } = status;
  const role = (tenant: string) => me.tenants.find((t) => t.tenant_id === tenant)?.role;
  let content;
  if (route.name === "scene") {
    content = <SceneDetail tenant={route.tenant} version={PROJECTION_VERSION} sceneId={route.sceneId} role={role(route.tenant)} />;
  } else if (route.name === "scenes") {
    content = <SceneList tenant={route.tenant} version={PROJECTION_VERSION} filters={route.filters ?? NO_FILTERS} />;
  } else if (route.name === "relationships") {
    content = <RelationshipList tenant={route.tenant} version={PROJECTION_VERSION} />;
  } else if (route.name === "relationship") {
    content = (
      <RelationshipDetail
        tenant={route.tenant}
        version={PROJECTION_VERSION}
        relationshipId={route.relationshipId}
        role={role(route.tenant)}
      />
    );
  } else if (route.name === "admin") {
    content =
      role(route.tenant) === "admin" ? (
        <TenantAdmin tenant={route.tenant} currentOperatorId={me.operator_id} />
      ) : (
        <p role="alert" className="error">
          Administration requires the admin role for this tenant.
        </p>
      );
  } else if (route.name === "evidence") {
    content = <EvidenceDetail tenant={route.tenant} evidenceId={route.evidenceId} />;
  } else if (route.name === "entity") {
    content = <EntityDetail tenant={route.tenant} version={PROJECTION_VERSION} entityId={route.entityId} />;
  } else if (me.tenants.length === 0) {
    content = <p className="muted">You have no tenant access yet. Ask an administrator for a grant.</p>;
  } else {
    content = (
      <section>
        <h2>Tenants</h2>
        <ul>
          {me.tenants.map((t) => (
            <li key={t.tenant_id}>
              <a href={href({ name: "scenes", tenant: t.tenant_id })}>{t.tenant_id}</a> <span className="muted">({t.role})</span>
            </li>
          ))}
        </ul>
      </section>
    );
  }

  return (
    <>
      <header>
        <a href={href({ name: "home" })} className="brand">
          Correlis
        </a>
        <span className="muted">{me.display_name}</span>
        <button type="button" onClick={() => void signOut()}>
          Sign out
        </button>
      </header>
      <main>
        {route.name !== "home" && <TenantNav tenant={route.tenant} active={route.name} isAdmin={role(route.tenant) === "admin"} />}
        {content}
      </main>
    </>
  );
}
