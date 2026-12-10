import { Tooltip } from "@mantine/core";
import type { ReactNode } from "react";
import { GLOSSARY, type GlossaryKey } from "../lib/glossary";

/**
 * A word with its plain-language meaning on hover or keyboard focus. Use it the first time a page shows a term
 * a newcomer may not know. The dotted underline is the visible hint that there is an explanation.
 */
export function Term({ k, children }: { k: GlossaryKey; children?: ReactNode }) {
  const entry = GLOSSARY[k];
  return (
    <Tooltip label={entry.meaning} multiline w={320} withArrow events={{ hover: true, focus: true, touch: true }}>
      <span
        tabIndex={0}
        style={{ textDecoration: "underline dotted", textUnderlineOffset: 3, cursor: "help" }}
        aria-label={`${typeof children === "string" ? children : entry.term}: ${entry.meaning}`}
      >
        {children ?? entry.term}
      </span>
    </Tooltip>
  );
}
