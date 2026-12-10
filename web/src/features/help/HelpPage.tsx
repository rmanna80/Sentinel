import { TextInput } from "@mantine/core";
import {
  IconArrowRight,
  IconCloudDownload,
  IconDeviceDesktop,
  IconLayoutDashboard,
  IconListCheck,
  IconRefresh,
  IconSearch,
  IconShieldLock,
} from "@tabler/icons-react";
import { useState } from "react";
import { PageHeader, Panel } from "../../components/Page";
import { SeverityBadge } from "../../components/Severity";
import { GLOSSARY } from "../../lib/glossary";
import classes from "./Help.module.css";

const LEVELS: { severity: string; text: string }[] = [
  { severity: "critical", text: "Fix today. Someone could take over the computer or your data with little effort." },
  { severity: "high", text: "Fix this week. A real weakness that is worth an attacker's time." },
  { severity: "medium", text: "Fix when convenient. It makes an attack easier but is not enough alone." },
  { severity: "low", text: "Tidy up when you can. Small improvements." },
  { severity: "info", text: "Nothing to fix. Useful to know about this computer." },
];

/** Sentinel explained to someone who has not used a security tool before: one picture, then the words. */
export function HelpPage() {
  const [query, setQuery] = useState("");
  const needle = query.trim().toLowerCase();
  const entries = Object.values(GLOSSARY)
    .filter((e) => !needle || e.term.toLowerCase().includes(needle) || e.meaning.toLowerCase().includes(needle))
    .sort((a, b) => a.term.localeCompare(b.term));

  return (
    <>
      <PageHeader
        title="Help and glossary"
        docTitle="Help"
        description="What Sentinel does, how to read it, and what its words mean. No security background needed."
      />
      <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
        <Panel title="How Sentinel works" description="Three parts, all on your own computer. Nothing leaves it unless you switch that on.">
          <div className={classes.flow} role="img" aria-label="Diagram: the agent reads your computer, Sentinel stores and explains what it found, and you read it in the dashboard.">
            <div className={classes.node}>
              <IconDeviceDesktop className={classes.nodeIcon} size={26} stroke={1.7} aria-hidden />
              <span className={classes.nodeTitle}>1. Your computer</span>
              <span className={classes.nodeText}>
                A small program, the agent, reads security settings, the list of installed programs and recent log entries. It only reads. It
                cannot change, delete or install anything.
              </span>
            </div>
            <div className={classes.arrow} aria-hidden>
              <IconArrowRight size={22} />
              what it read
            </div>
            <div className={classes.node} data-kind="core">
              <IconShieldLock className={classes.nodeIcon} size={26} stroke={1.7} aria-hidden />
              <span className={classes.nodeTitle}>2. Sentinel</span>
              <span className={classes.nodeText}>
                Compares what it was told with what a safe computer looks like, keeps the evidence for every problem, and works out a score.
                It runs on this computer and listens to this computer only.
              </span>
            </div>
            <div className={classes.arrow} aria-hidden>
              <IconArrowRight size={22} />
              problems and fixes
            </div>
            <div className={classes.node}>
              <IconLayoutDashboard className={classes.nodeIcon} size={26} stroke={1.7} aria-hidden />
              <span className={classes.nodeTitle}>3. You</span>
              <span className={classes.nodeText}>
                This dashboard shows what was found, most important first, with plain instructions. You decide what to fix; Sentinel never
                fixes things behind your back.
              </span>
            </div>
          </div>
          <div className={classes.outside}>
            <IconCloudDownload size={26} stroke={1.7} aria-hidden style={{ color: "var(--sn-text-3)" }} />
            <span className={classes.outsideText}>
              <strong>Optional, and off until you turn it on:</strong> Sentinel can ask public vulnerability databases whether the program
              versions you have installed have known flaws. Only names and versions are sent, and every request is listed under
              Integrations.
            </span>
          </div>
        </Panel>

        <Panel
          title="How Sentinel stays up to date"
          description="A new security flaw is published most days. This is how Sentinel keeps up without you doing anything."
        >
          <div className={classes.fresh}>
            <div className={classes.freshCard}>
              <div className={classes.freshTitle}>
                <IconRefresh size={20} stroke={1.8} aria-hidden style={{ color: "var(--sn-accent)" }} />
                Vulnerability data: refreshed every day
              </div>
              With lookups on, Sentinel downloads the latest published flaws daily, including the list of ones attackers are actively using,
              and compares them with the programs it already knows you have. A flaw announced this morning shows up here without a new scan,
              and you get a notice if it affects you.
            </div>
            <div className={classes.freshCard}>
              <div className={classes.freshTitle}>
                <IconListCheck size={20} stroke={1.8} aria-hidden style={{ color: "var(--sn-accent)" }} />
                Checks: updated with Sentinel itself
              </div>
              The checks that read your settings are part of the program and change only when you update Sentinel. That is deliberate: a
              security tool that downloaded and ran new instructions from the internet by itself would be an easy way to attack you.
            </div>
          </div>
        </Panel>

        <div className={classes.twoCol}>
          <Panel title="What the levels mean" description="Every problem has one. Start at the top.">
            <ul className={classes.levels}>
              {LEVELS.map((l) => (
                <li key={l.severity} className={classes.level}>
                  <SeverityBadge severity={l.severity} />
                  <span>{l.text}</span>
                </li>
              ))}
            </ul>
          </Panel>
          <Panel title="What Sentinel will not do" description="These are limits built into it, not settings.">
            <ul className={classes.never}>
              <li>Change, delete or install anything on your computer.</li>
              <li>Send your data anywhere unless you switch a lookup on, and then only what that lookup needs.</li>
              <li>Accept connections from other computers.</li>
              <li>Scan a network or device you have not put on its list yourself.</li>
              <li>Call a computer safe. It reports what it checked and found, and says what it could not check.</li>
            </ul>
          </Panel>
        </div>

        <Panel title="Glossary" description="Hover over a dotted-underlined word anywhere in Sentinel to see its meaning there.">
          <TextInput
            aria-label="Search the glossary"
            placeholder="Search the glossary"
            leftSection={<IconSearch size={16} />}
            value={query}
            onChange={(e) => setQuery(e.currentTarget.value)}
            maw={360}
            mb="sm"
          />
          {entries.length === 0 ? (
            <p className="sn-dim">No entry matches "{query}".</p>
          ) : (
            <dl className={classes.glossary}>
              {entries.map((e) => (
                <div key={e.term} className={classes.entry}>
                  <dt>{e.term}</dt>
                  <dd>
                    {e.meaning}
                    {"example" in e && e.example ? <span className={classes.example}>Example: {e.example}</span> : null}
                  </dd>
                </div>
              ))}
            </dl>
          )}
        </Panel>
      </div>
    </>
  );
}
