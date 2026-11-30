import { type ReactNode, useEffect, useState } from "react";
import { api, ApiError, evidenceContentUrl, type EvidenceDetail as Evidence } from "./api";
import { formatTime, label } from "./format";

function formatBytes(size: number): string {
  if (size < 1024) return `${size} B`;
  if (size < 1024 * 1024) return `${(size / 1024).toFixed(1)} KiB`;
  return `${(size / (1024 * 1024)).toFixed(1)} MiB`;
}

export function EvidenceDetail({ tenant, evidenceId }: { tenant: string; evidenceId: string }) {
  const [evidence, setEvidence] = useState<Evidence | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    setEvidence(null);
    setError(null);
    api.evidence(tenant, evidenceId).then(
      (e) => !cancelled && setEvidence(e),
      (err) =>
        !cancelled &&
        setError(err instanceof ApiError && err.status === 404 ? "Evidence not found." : "Could not load the evidence."),
    );
    return () => {
      cancelled = true;
    };
  }, [tenant, evidenceId]);

  if (error) return <p role="alert" className="error">{error}</p>;
  if (!evidence) return <p className="muted">Loading…</p>;
  const { content } = evidence;
  const fields: [string, ReactNode][] = [
    ["Type", label(evidence.type)],
    ["Source", evidence.source],
    ["Locator", <code>{evidence.locator}</code>],
    ["Collected", formatTime(evidence.collected_at)],
    ["SHA-256", <code className="hash">{evidence.sha256}</code>],
  ];

  return (
    <section>
      <h2>
        Evidence <code>{evidence.evidence_id}</code>
      </h2>
      <div className="panel">
        <dl>
          {fields.map(([name, value]) => (
            <div key={name}>
              <dt>{name}</dt>
              <dd>{value}</dd>
            </div>
          ))}
        </dl>
      </div>
      <div className="panel">
        <h3>Raw content</h3>
        {content.available && content.size_bytes !== null ? (
          <>
            <p>
              {formatBytes(content.size_bytes)} · {content.media_type}
              {content.stored_at && <span className="muted"> · stored {formatTime(content.stored_at)}</span>}
            </p>
            <a className="button" href={evidenceContentUrl(tenant, evidence.evidence_id)} download>
              Download raw evidence
            </a>
            <p className="muted">
              Raw evidence is untrusted. It downloads as a file, is verified against its SHA-256 before it is sent, and
              each download is recorded.
            </p>
          </>
        ) : (
          <p className="muted">The collector has not uploaded the raw content for this evidence.</p>
        )}
      </div>
    </section>
  );
}
