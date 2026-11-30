import { href, type Route } from "./router";

export function TenantNav({ tenant, active }: { tenant: string; active: Route["name"] }) {
  const tabs = [
    { label: "Attack Scenes", route: { name: "scenes", tenant } as const, match: ["scenes", "scene"] },
    { label: "Relationships", route: { name: "relationships", tenant } as const, match: ["relationships", "relationship"] },
  ];
  return (
    <nav className="tabs" aria-label="Tenant sections">
      <span className="muted">{tenant}</span>
      {tabs.map((tab) => (
        <a key={tab.label} href={href(tab.route)} aria-current={tab.match.includes(active) ? "page" : undefined}>
          {tab.label}
        </a>
      ))}
    </nav>
  );
}
