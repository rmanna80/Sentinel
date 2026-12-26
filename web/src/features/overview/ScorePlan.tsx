import { IconFlame } from "@tabler/icons-react";
import { Link } from "react-router";
import type { ImprovementPlan } from "../../api/types";
import { Panel } from "../../components/Page";
import { SeverityBadge } from "../../components/Severity";
import classes from "./ScorePlan.module.css";

/**
 * What to fix first and what each fix is worth. The numbers are the published score formula applied to the
 * open findings (a subtraction), so the panel can promise them; it never shows an estimate.
 */
export function ScorePlan({ plan, limit = 5 }: { plan: ImprovementPlan; limit?: number }) {
  if (plan.actions.length === 0) return null;
  const todo = plan.actions.filter((a) => !a.accepted);
  const shown = (todo.length ? todo : plan.actions).slice(0, limit);
  const now = plan.score_now ?? plan.raw_now;
  const first = Math.min(plan.top, todo.length);
  const gain = plan.score_after_top - plan.raw_now;
  const headline =
    todo.length === 0
      ? "Everything still costing points is a risk you chose to accept."
      : gain > 0
        ? `Fix the first ${first === 1 ? "one" : first} and the score goes from ${now} to ${plan.score_after_top}.`
        : "Start at the top of this list.";
  return (
    <Panel
      title="What to fix first"
      description={
        plan.other_devices > 0 && plan.device_name
          ? `For ${plan.device_name}, the computer that sets the score. ${plan.note}`
          : plan.note
      }
      actions={
        <Link to="/vulnerabilities" className={classes.all}>
          All findings
        </Link>
      }
      padded={false}
    >
      <p className={classes.headline}>
        {headline}
        {plan.score_after_all > plan.score_after_top ? ` Fix everything open and it reaches ${plan.score_after_all}.` : ""}
      </p>
      <ol className={classes.list}>
        {shown.map((a, i) => (
          <li key={a.finding_id} className={classes.row}>
            <span className={classes.rank} aria-hidden>
              {i + 1}
            </span>
            <span className={classes.body}>
              <Link to={`/vulnerabilities/${a.finding_id}`} className={classes.title}>
                {a.title}
              </Link>
              <span className={classes.why}>
                {a.known_exploited ? <IconFlame size={14} stroke={2} aria-hidden className={classes.flame} /> : null}
                {a.why_first}
              </span>
            </span>
            <SeverityBadge severity={a.severity} />
            <span className={classes.points} data-accepted={a.accepted || undefined} title="What the score formula deducts for this finding">
              +{a.points}
            </span>
          </li>
        ))}
      </ol>
      {plan.actions.length > shown.length ? (
        <p className={classes.more}>
          {plan.actions.length - shown.length} more open finding{plan.actions.length - shown.length === 1 ? "" : "s"} cost points.
        </p>
      ) : null}
    </Panel>
  );
}
