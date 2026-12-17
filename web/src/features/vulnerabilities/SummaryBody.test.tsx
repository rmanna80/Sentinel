import { screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { VulnSummary } from "../../api/types";
import { renderUi } from "../../test/render";
import { SummaryBody } from "./VulnerabilitiesPage";

const summary = {
  device_id: null,
  open_total: 10,
  by_severity: { critical: 6, high: 2, medium: 0, low: 2, info: 0 },
  by_ecosystem: [],
  by_source: {},
  top_affected_software: [],
  kev_count: 0,
  with_fixed_version: 7,
  items: { matched: 8, no_source: 71, error: 0, pending: 0 },
  items_by_ecosystem: {},
  nvd_not_enriched: 0,
  nvd_undecidable: 0,
  not_compared_reasons: [],
  covered_programs: ["7-Zip", "Google Chrome", "Mozilla Firefox"],
  last_matched_at: null,
  sources: [],
} as unknown as VulnSummary;

describe("vulnerability summary", () => {
  it("explains why only some programs were compared, and says unchecked is not safe", () => {
    renderUi(<SummaryBody s={summary} />);
    expect(screen.getByText(/Why only 8 of 79\?/)).toBeInTheDocument();
    expect(screen.getByText("not checked")).toBeInTheDocument();
    expect(screen.getByText(/which is not the same as safe/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /See which programs were not checked/ })).toHaveAttribute(
      "href",
      "/vulnerabilities?tab=software&status=no_source",
    );
  });

  it("says nothing extra when every program was compared", () => {
    renderUi(<SummaryBody s={{ ...summary, items: { ...summary.items, matched: 79, no_source: 0 } }} />);
    expect(screen.queryByText(/Why only/)).not.toBeInTheDocument();
  });
});
