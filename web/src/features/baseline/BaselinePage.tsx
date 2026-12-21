import {
  IconAlertTriangle,
  IconCircleCheck,
  IconCircleDashed,
  IconCircleMinus,
  IconExternalLink,
  IconUser,
  type Icon,
} from "@tabler/icons-react";
import { Link } from "react-router";
import type { BaselineReport, GoalRow } from "../../api/types";
import { ErrorState, Loading, PageHeader, Panel } from "../../components/Page";
import { useDeviceScope } from "../../layout/DeviceScope";
import { useBaseline } from "../overview/api";
import classes from "./Baseline.module.css";

type State = GoalRow["state"];

export const STATE: Record<State, { word: string; icon: Icon; help: string }> = {
  gap: { word: "Gap found", icon: IconAlertTriangle, help: "A check tied to this goal found a problem that is still open." },
  accepted: { word: "Risk accepted", icon: IconCircleMinus, help: "A problem was found and you chose to accept it." },
  no_gap: { word: "No gap found", icon: IconCircleCheck, help: "The related checks ran and found nothing, in the part Sentinel checks." },
  not_checked: { word: "Not checked yet", icon: IconCircleDashed, help: "The related checks have not completed." },
  not_covered: { word: "Not covered", icon: IconCircleDashed, help: "Sentinel has no check for this yet." },
  person: { word: "Needs a person", icon: IconUser, help: "Software on a computer cannot see this. Someone has to answer." },
};
const ORDER: State[] = ["gap", "accepted", "not_checked", "no_gap", "not_covered", "person"];

/** Scan results beside a published baseline. Deliberately never says "compliant" or "met". */
export function BaselinePage() {
  const { deviceId } = useDeviceScope();
  const q = useBaseline(deviceId);
  return (
    <>
      <PageHeader
        title="Baseline check"
        docTitle="Baseline check"
        description="How your scan results line up with a short list of security practices published by the U.S. government for organisations of any size."
      />
      {q.isPending ? <Loading label="Loading baseline" /> : null}
      {q.isError ? <ErrorState error={q.error} onRetry={() => void q.refetch()} /> : null}
      {q.data ? <BaselineBody report={q.data} /> : null}
    </>
  );
}

export function BaselineBody({ report }: { report: BaselineReport }) {
  const rows = [...report.goals].sort((a, b) => ORDER.indexOf(a.state) - ORDER.indexOf(b.state));
  const everyday = rows.filter((r) => !r.ot_only);
  const industrial = rows.filter((r) => r.ot_only);
  return (
    <div className={classes.stack}>
      <div className={classes.note} role="note">
        <strong>Read this first.</strong> {report.disclaimer} Sentinel checks part of {report.checked_by_sentinel} of the{" "}
        {report.goals.length} goals; the rest are about people and paperwork, and are listed so nothing is hidden.{" "}
        <a href={report.source_url} target="_blank" rel="noreferrer">
          {report.source_name}, version {report.source_version} <IconExternalLink size={12} aria-hidden />
        </a>
      </div>

      <div className={classes.counts}>
        {ORDER.map((s) => {
          const I = STATE[s].icon;
          return (
            <div key={s} className={classes.count} data-state={s} title={STATE[s].help}>
              <I size={18} stroke={1.8} aria-hidden />
              <span className={classes.countNumber}>{report.counts[s] ?? 0}</span>
              <span className={classes.countWord}>{STATE[s].word}</span>
            </div>
          );
        })}
      </div>

      <Panel title="The goals" description="Problems first. Each row says which part of the goal Sentinel actually looks at." padded={false}>
        <ul className={classes.goals}>
          {everyday.map((r) => (
            <Goal key={r.id} row={r} />
          ))}
        </ul>
      </Panel>

      {industrial.length ? (
        <Panel
          title="Only if you run industrial control equipment"
          description="Pumps, plant controllers and similar. Most offices can skip these."
          padded={false}
        >
          <ul className={classes.goals}>
            {industrial.map((r) => (
              <Goal key={r.id} row={r} />
            ))}
          </ul>
        </Panel>
      ) : null}
    </div>
  );
}

function Goal({ row }: { row: GoalRow }) {
  const s = STATE[row.state];
  const I = s.icon;
  return (
    <li className={classes.goal} data-state={row.state}>
      <span className={classes.goalId}>{row.id}</span>
      <div className={classes.goalBody}>
        <span className={classes.goalName}>{row.plain}</span>
        <span className={classes.goalOfficial}>{row.name}</span>
        <span className={classes.goalDetail}>
          {row.link ? <Link to={row.link}>{row.detail}</Link> : row.detail}
        </span>
        {row.covers ? <span className={classes.goalCovers}>What Sentinel checks: {row.covers}</span> : null}
      </div>
      <span className={classes.goalState} title={s.help}>
        <I size={16} stroke={1.8} aria-hidden /> {s.word}
      </span>
    </li>
  );
}
