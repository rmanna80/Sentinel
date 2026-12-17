import { Button, Group, Progress, Text, VisuallyHidden } from "@mantine/core";
import {
  IconAlertTriangle,
  IconArrowRight,
  IconCheck,
  IconCircleCheck,
  IconCircleMinus,
  IconHelpCircle,
  IconShieldCheck,
  IconShieldExclamation,
  IconShieldQuestion,
} from "@tabler/icons-react";
import { useState } from "react";
import { Link } from "react-router";
import type { Briefing as BriefingData, Essential, WhatsNew } from "../../api/types";
import { Panel } from "../../components/Page";
import { KevBadge, SeverityBadge } from "../../components/Severity";
import { Time } from "../../components/Time";
import classes from "./Briefing.module.css";

const HIDE_KEY = "sentinel.gettingStarted.hidden";

/**
 * The first thing a newcomer reads: am I OK, are the basics in place, what do I do next. Every sentence comes
 * from the server, built by fixed rules from stored records; nothing here is generated or estimated.
 */
export function Briefing({ data }: { data: BriefingData }) {
  return (
    <>
      <VerdictBanner verdict={data.verdict} />
      {!data.setup_complete ? <GettingStarted steps={data.getting_started} /> : null}
      {data.essentials.length > 0 ? <Essentials rows={data.essentials} /> : null}
      <WhatsNewPanel data={data.whats_new} />
    </>
  );
}

const VERDICT_ICON = { good: IconShieldCheck, attention: IconShieldExclamation, risk: IconAlertTriangle, unknown: IconShieldQuestion };

function VerdictBanner({ verdict }: { verdict: BriefingData["verdict"] }) {
  const Icon = VERDICT_ICON[verdict.level];
  return (
    <section className={classes.verdict} data-level={verdict.level} aria-label="Summary">
      <span className={classes.verdictIcon} aria-hidden>
        <Icon size={28} stroke={1.8} />
      </span>
      <div>
        <h2 className={classes.verdictHeadline}>{verdict.headline}</h2>
        <p className={classes.verdictDetail}>{verdict.detail}</p>
      </div>
      <Button
        component={Link}
        to={verdict.next_link}
        className={classes.verdictAction}
        variant={verdict.level === "good" ? "default" : "filled"}
        rightSection={<IconArrowRight size={16} />}
      >
        {verdict.next_step}
      </Button>
    </section>
  );
}

const STATE_WORD: Record<Essential["state"], string> = {
  ok: "Working",
  problem: "Needs attention",
  accepted: "Risk accepted",
  unknown: "Not checked",
};
const STATE_ICON = { ok: IconCircleCheck, problem: IconAlertTriangle, accepted: IconCircleMinus, unknown: IconHelpCircle };

function Essentials({ rows }: { rows: Essential[] }) {
  const ok = rows.filter((r) => r.state === "ok").length;
  return (
    <Panel
      title="The basics"
      description={`The protections every computer should have. ${ok} of ${rows.length} are working; "not checked" and "risk accepted" are never counted as working.`}
      padded={false}
    >
      <div className={classes.essentials}>
        {rows.map((row) => {
          const Icon = STATE_ICON[row.state];
          const body = (
            <>
              <Icon className={classes.essentialIcon} size={22} stroke={1.8} aria-hidden />
              <span className={classes.essentialLabel} title={row.what}>
                {row.label}
              </span>
              <span className={classes.essentialState}>{STATE_WORD[row.state]}</span>
              <span className={classes.essentialDetail}>{row.state === "ok" ? row.what : row.detail}</span>
            </>
          );
          return row.link ? (
            <Link key={row.key} to={row.link} className={classes.essential} data-state={row.state}>
              {body}
            </Link>
          ) : (
            <div key={row.key} className={classes.essential} data-state={row.state}>
              {body}
            </div>
          );
        })}
      </div>
    </Panel>
  );
}

function GettingStarted({ steps }: { steps: BriefingData["getting_started"] }) {
  const [hidden, setHidden] = useState(() => {
    try {
      return window.localStorage.getItem(HIDE_KEY) === "1";
    } catch {
      return false;
    }
  });
  if (hidden) return null;
  const done = steps.filter((s) => s.done).length;
  const hide = () => {
    try {
      window.localStorage.setItem(HIDE_KEY, "1");
    } catch {
      /* the choice just is not remembered */
    }
    setHidden(true);
  };
  return (
    <Panel
      title="Getting started"
      description={`${done} of ${steps.length} done. These five steps take Sentinel from installed to useful.`}
      actions={
        <Button variant="subtle" size="compact-xs" onClick={hide}>
          Hide
        </Button>
      }
      padded={false}
    >
      <Progress value={(done / steps.length) * 100} size="xs" radius={0} aria-label={`${done} of ${steps.length} steps done`} />
      <ol className={classes.steps}>
        {steps.map((step, i) => (
          <li key={step.key} className={classes.step} data-done={step.done}>
            <span className={classes.stepMark} aria-hidden>
              {step.done ? <IconCheck size={14} stroke={2.5} /> : i + 1}
            </span>
            <div>
              <div className={classes.stepLabel}>
                {step.label}
                {step.done ? <VisuallyHidden> (done)</VisuallyHidden> : null}
              </div>
              <div className={classes.stepWhy}>{step.why}</div>
            </div>
            {step.done ? null : (
              <Button component={Link} to={step.link} variant="default" size="xs">
                Do this
              </Button>
            )}
          </li>
        ))}
      </ol>
    </Panel>
  );
}

export function WhatsNewPanel({ data }: { data: WhatsNew }) {
  return (
    <Panel
      title="New security problems, checked daily"
      description={data.summary}
      actions={
        data.lookups_on ? (
          <Button component={Link} to="/vulnerabilities" variant="subtle" size="compact-xs">
            All vulnerabilities
          </Button>
        ) : (
          <Button component={Link} to="/integrations" size="xs">
            Turn on lookups
          </Button>
        )
      }
      padded={false}
    >
      {data.new_for_you.map((v) => (
        <Link key={v.finding_id} to={`/vulnerabilities/${v.finding_id}`} className={classes.newsRow}>
          <SeverityBadge severity={v.severity} />
          <div>
            <Text size="sm" fw={600} lineClamp={1}>
              {v.title}
            </Text>
            <Text size="xs" c="dimmed">
              {[v.software, v.device, v.cve_id].filter(Boolean).join(" · ")}
            </Text>
          </div>
          <Group gap={8} wrap="nowrap">
            {v.known_exploited ? <KevBadge /> : null}
            <Text size="xs" c="dimmed">
              <Time value={v.first_seen_at} mode="relative" />
            </Text>
          </Group>
        </Link>
      ))}
      {data.lookups_on ? (
        <div className={classes.newsFacts}>
          <span>
            Last checked: <Time value={data.last_checked_at} mode="relative" empty="not yet" />
          </span>
          <span>
            Programs checked: {data.programs_checked} of {data.programs_total}
          </span>
          {data.catalog_additions !== null && data.catalog_additions !== undefined ? (
            <span>
              Added to the list of actively exploited weaknesses in the last {data.days} days: {data.catalog_additions}
            </span>
          ) : null}
          <span>Sources on: {data.sources_on.length} of {data.sources_on.length + data.sources_off.length}</span>
        </div>
      ) : null}
    </Panel>
  );
}
