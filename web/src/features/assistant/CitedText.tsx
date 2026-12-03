import { Tooltip } from "@mantine/core";
import { Fragment } from "react";
import { Link } from "react-router";
import { citationHref, parseCitations, type CitationRef } from "./citations";
import classes from "./Assistant.module.css";

export interface CitationCheck {
  type: string;
  id: string | number;
  valid: boolean;
  /** False when the record exists but the assistant never read it while answering. Absent on older messages. */
  retrieved?: boolean;
}

const LABEL: Record<string, string> = { finding: "Finding", alert: "Alert", scan: "Scan", event: "Event", vuln: "Vulnerability", detection: "Detection" };

/**
 * Renders model or rule-built text as plain text (React escapes it), turning citations into links.
 * A citation the server could not find in the database is shown as unverified and is not linked. One that exists
 * but that the assistant did not read while answering stays a link (so it can be checked) and is marked.
 */
export function CitedText({ text, checks }: { text: string; checks?: CitationCheck[] }) {
  const invalid = new Set((checks ?? []).filter((c) => !c.valid).map((c) => `${c.type}:${c.id}`));
  const unread = new Set((checks ?? []).filter((c) => c.valid && c.retrieved === false).map((c) => `${c.type}:${c.id}`));
  const segments = parseCitations(text);
  return (
    <div className={classes.cited}>
      {segments.map((s, i) =>
        s.kind === "text" ? (
          <Fragment key={i}>{s.text}</Fragment>
        ) : (
          <span key={i} className={classes.citeGroup}>
            {s.refs.map((r) => (
              <CitationChip
                key={`${r.type}:${r.id}`}
                r={r}
                unverified={invalid.has(`${r.type}:${r.id}`)}
                unread={unread.has(`${r.type}:${r.id}`)}
              />
            ))}
          </span>
        ),
      )}
    </div>
  );
}

function CitationChip({ r, unverified, unread }: { r: CitationRef; unverified: boolean; unread: boolean }) {
  const label = `${LABEL[r.type] ?? r.type} ${r.id}`;
  const href = citationHref(r);
  if (unverified || !href) {
    return (
      <Tooltip label={unverified ? "Not found in Sentinel's database. Treat this claim with care." : "No page for this reference"}>
        <span className={classes.chip} data-unverified={unverified || undefined} tabIndex={0}>
          {label}
          {unverified ? " (unverified)" : ""}
        </span>
      </Tooltip>
    );
  }
  if (unread) {
    return (
      <Tooltip label="This record exists, but the assistant did not read it for this answer. Open it and check the claim yourself.">
        <Link to={href} className={classes.chip} data-unverified>
          {label} (not read)
        </Link>
      </Tooltip>
    );
  }
  return (
    <Link to={href} className={classes.chip}>
      {label}
    </Link>
  );
}
