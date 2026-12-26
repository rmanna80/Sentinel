import { screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { ImprovementPlan } from "../../api/types";
import { renderUi } from "../../test/render";
import { ScorePlan } from "./ScorePlan";

const action = (id: number, title: string, severity: string, points: number, extra: Partial<ImprovementPlan["actions"][number]> = {}) => ({
  finding_id: id,
  title,
  severity,
  points,
  known_exploited: false,
  accepted: false,
  fix_available: false,
  why_first: `Worth ${points} points on the score.`,
  ...extra,
});

const plan: ImprovementPlan = {
  device_id: 1,
  device_name: "FRONT-DESK",
  score_now: 68,
  raw_now: 68,
  score_after_top: 99,
  score_after_all: 100,
  top: 3,
  other_devices: 0,
  note: "Each number is what the published score formula deducts for that finding. Nothing is estimated.",
  actions: [
    action(1, "Chrome has a weakness attackers are using", "critical", 20, {
      known_exploited: true,
      why_first: "Attackers are known to be using this weakness right now.",
    }),
    action(2, "The firewall is off on public networks", "high", 8),
    action(3, "Virus definitions are 9 days old", "medium", 3),
    action(4, "AutoPlay is on", "low", 1),
  ],
};

describe("ScorePlan", () => {
  it("says what the first fixes do to the score, and links each fix", () => {
    renderUi(<ScorePlan plan={plan} />);
    expect(screen.getByText(/Fix the first 3 and the score goes from 68 to 99\./)).toBeInTheDocument();
    expect(screen.getByText(/Fix everything open and it reaches 100\./)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Chrome has a weakness attackers are using" })).toHaveAttribute("href", "/vulnerabilities/1");
    expect(screen.getByText("+20")).toBeInTheDocument();
    expect(screen.getByText(/Nothing is estimated/)).toBeInTheDocument();
  });

  it("does not present an accepted risk as something to do", () => {
    const accepted = { ...plan, score_after_top: 68, actions: [action(9, "The system drive is not encrypted", "high", 8, { accepted: true, why_first: "You accepted this risk. It still costs 8 points." })] };
    renderUi(<ScorePlan plan={accepted} />);
    expect(screen.getByText(/Everything still costing points is a risk you chose to accept\./)).toBeInTheDocument();
    expect(screen.getByText(/It still costs 8 points/)).toBeInTheDocument();
  });

  it("renders nothing when nothing costs points", () => {
    renderUi(<ScorePlan plan={{ ...plan, actions: [] }} />);
    expect(screen.queryByText("What to fix first")).not.toBeInTheDocument();
  });
});
