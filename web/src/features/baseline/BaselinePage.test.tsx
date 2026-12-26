import { screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { BaselineReport, GoalRow } from "../../api/types";
import { renderUi } from "../../test/render";
import { BaselineBody } from "./BaselinePage";

const row = (id: string, state: GoalRow["state"], extra: Partial<GoalRow> = {}): GoalRow => ({
  id,
  name: `Official name ${id}`,
  plain: `Plain words ${id}`,
  state,
  detail: `Detail ${id}`,
  covers: "",
  ot_only: false,
  findings: [],
  link: null,
  ...extra,
});

const report: BaselineReport = {
  source_name: "CISA Cross-Sector Cybersecurity Performance Goals",
  source_version: "1.0.1 (March 2023)",
  source_url: "https://www.cisa.gov/cybersecurity-performance-goals-cpgs",
  disclaimer: "This compares scan results with a published baseline. It is not a compliance assessment or a certification.",
  counts: { gap: 1, accepted: 0, no_gap: 1, not_checked: 0, not_covered: 0, person: 2 },
  checked_by_sentinel: 2,
  goals: [
    row("2.R", "person", { detail: "When was the last backup?" }),
    row("2.L", "no_gap", { covers: "Checks that the system drive is encrypted." }),
    row("2.W", "gap", { detail: "The firewall is off", link: "/vulnerabilities/4", findings: [4] }),
    row("2.X", "person", { ot_only: true }),
  ],
};

describe("Baseline check", () => {
  it("leads with the disclaimer and never claims compliance", () => {
    const { container } = renderUi(<BaselineBody report={report} />);
    expect(screen.getByText(/not a compliance assessment or a certification/)).toBeInTheDocument();
    expect(container.textContent).not.toMatch(/\bcompliant\b|\bgoal met\b|\bpassed\b/i);
    expect(screen.getByRole("link", { name: /CISA Cross-Sector/ })).toHaveAttribute("href", report.source_url);
  });

  it("puts gaps first, says which part is checked, and separates industrial goals", () => {
    renderUi(<BaselineBody report={report} />);
    const ids = screen.getAllByText(/^\d\.[A-Z]$/).map((n) => n.textContent);
    expect(ids).toEqual(["2.W", "2.L", "2.R", "2.X"]);
    expect(screen.getByRole("link", { name: "The firewall is off" })).toHaveAttribute("href", "/vulnerabilities/4");
    expect(screen.getByText(/What Sentinel checks: Checks that the system drive is encrypted\./)).toBeInTheDocument();
    expect(screen.getByText("Only if you run industrial control equipment")).toBeInTheDocument();
    expect(screen.getByText("When was the last backup?")).toBeInTheDocument();
  });
});
