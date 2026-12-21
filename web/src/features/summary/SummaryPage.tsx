import { Button } from "@mantine/core";
import { IconPrinter } from "@tabler/icons-react";
import type { BaselineReport, Briefing, ImprovementPlan, Overview } from "../../api/types";
import { ErrorState, Loading, PageHeader } from "../../components/Page";
import { useDeviceScope } from "../../layout/DeviceScope";
import { useBaseline, useBriefing, useImprovements, useOverview } from "../overview/api";
import classes from "./Summary.module.css";

const WORD = { ok: "Working", problem: "Needs attention", accepted: "Risk accepted", unknown: "Not checked" } as const;

/**
 * One page for someone who will never open the dashboard: a chief, an owner, a board. Every sentence comes
 * from the same stored results as the rest of Sentinel; nothing is written by an AI model and nothing is
 * rounded up. Prints on one sheet.
 */
export function SummaryPage() {
  const { deviceId } = useDeviceScope();
  const overview = useOverview(deviceId, 30);
  const briefing = useBriefing(deviceId);
  const plan = useImprovements(deviceId);
  const baseline = useBaseline(deviceId);
  const failed = [overview, briefing, plan, baseline].find((q) => q.isError);
  const ready = overview.data && briefing.data && plan.data && baseline.data;
  return (
    <>
      <div className={classes.screenOnly}>
        <PageHeader
          title="One-page summary"
          docTitle="Summary"
          description="For someone who will not open Sentinel: where things stand, what to do next, and what was not checked. Built from stored results, not written by AI."
          actions={
            <Button leftSection={<IconPrinter size={16} />} onClick={() => window.print()} disabled={!ready}>
              Print or save as PDF
            </Button>
          }
        />
      </div>
      {!ready && !failed ? <Loading label="Building summary" /> : null}
      {failed ? <ErrorState error={failed.error} onRetry={() => void failed.refetch()} /> : null}
      {ready ? (
        <SummarySheet overview={overview.data} briefing={briefing.data} plan={plan.data} baseline={baseline.data} generatedAt={new Date()} />
      ) : null}
    </>
  );
}

export function SummarySheet({
  overview,
  briefing,
  plan,
  baseline,
  generatedAt,
}: {
  overview: Overview;
  briefing: Briefing;
  plan: ImprovementPlan;
  baseline: BaselineReport;
  generatedAt: Date;
}) {
  const names = overview.devices.map((d) => d.name);
  const todo = plan.actions.filter((a) => !a.accepted).slice(0, 3);
  const accepted = plan.actions.filter((a) => a.accepted).length;
  const working = briefing.essentials.filter((e) => e.state === "ok").length;
  const news = briefing.whats_new;
  const c = baseline.counts;
  return (
    <article className={classes.sheet} aria-label="Security summary">
      <header className={classes.head}>
        <div>
          <h1 className={classes.h1}>Security summary</h1>
          <p className={classes.meta}>
            {names.length === 0 ? "No computer connected" : names.length === 1 ? names[0] : `${names.length} computers: ${names.join(", ")}`}
            {" · "}
            {generatedAt.toLocaleDateString(undefined, { year: "numeric", month: "long", day: "numeric" })}
          </p>
        </div>
        <div className={classes.score}>
          <span className={classes.scoreValue}>{overview.score ?? "—"}</span>
          <span className={classes.scoreLabel}>{overview.score === null ? "Score withheld: not enough checked" : "Security score out of 100"}</span>
        </div>
      </header>

      <section className={classes.verdict} data-level={briefing.verdict.level}>
        <h2 className={classes.verdictHead}>{briefing.verdict.headline}</h2>
        <p>{briefing.verdict.detail}</p>
      </section>

      <div className={classes.columns}>
        <section>
          <h2 className={classes.h2}>What to do next</h2>
          {todo.length === 0 ? (
            <p className={classes.quiet}>Nothing open needs fixing on the computer that sets the score.</p>
          ) : (
            <ol className={classes.todo}>
              {todo.map((a) => (
                <li key={a.finding_id}>
                  <strong>{a.title}</strong>
                  <span>{a.why_first}</span>
                </li>
              ))}
            </ol>
          )}
          {todo.length > 0 && plan.score_after_top > plan.raw_now ? (
            <p className={classes.quiet}>
              Doing these would move the score from {plan.score_now ?? plan.raw_now} to {plan.score_after_top}.
            </p>
          ) : null}
          {accepted > 0 ? (
            <p className={classes.quiet}>
              {accepted} known problem{accepted === 1 ? " has" : "s have"} been accepted as a risk and {accepted === 1 ? "is" : "are"} not in this list.
            </p>
          ) : null}

          <h2 className={classes.h2}>New this week</h2>
          <p className={classes.quiet}>{news.summary}</p>
        </section>

        <section>
          <h2 className={classes.h2}>
            The basics: {working} of {briefing.essentials.length} working
          </h2>
          <ul className={classes.basics}>
            {briefing.essentials.map((e) => (
              <li key={e.key} data-state={e.state}>
                <span>{e.label}</span>
                <span>{WORD[e.state]}</span>
              </li>
            ))}
          </ul>

          <h2 className={classes.h2}>Against the government baseline</h2>
          <p className={classes.quiet}>
            {c.gap ?? 0} gap{c.gap === 1 ? "" : "s"} found, {c.no_gap ?? 0} with no gap found, {c.accepted ?? 0} accepted, {c.not_checked ?? 0} not
            checked yet. {(c.person ?? 0) + (c.not_covered ?? 0)} of the {baseline.goals.length} goals need a person to answer.
          </p>
        </section>
      </div>

      <footer className={classes.foot}>
        <p>
          <strong>What this page is not.</strong> It reports what Sentinel checked on the computers it scans. It is not a guarantee, an audit or a
          certification, and "not checked" is never counted as safe. Baseline: {baseline.source_name}, version {baseline.source_version}.
        </p>
        <p>Produced by Sentinel on this computer from stored scan results. No part of it was written by an AI model.</p>
      </footer>
    </article>
  );
}
