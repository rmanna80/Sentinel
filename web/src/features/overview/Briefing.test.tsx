import { screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { Briefing as BriefingData } from "../../api/types";
import { renderUi } from "../../test/render";
import { Briefing } from "./Briefing";

const base: BriefingData = {
  verdict: { level: "attention", headline: "A few things are worth fixing", detail: "Nothing urgent, but 3 things could be safer.",
    next_step: "See recommended fixes", next_link: "/vulnerabilities" },
  essentials: [
    { key: "antivirus", label: "Antivirus", what: "Software that blocks known malicious programs.", state: "ok", detail: "No problems found in the last scan.", link: null },
    { key: "firewall", label: "Firewall", what: "Stops uninvited connections.", state: "problem", detail: "Firewall is off for public networks", link: "/vulnerabilities/4" },
    { key: "encryption", label: "Disk encryption", what: "Keeps files unreadable if lost.", state: "unknown", detail: "Not checked yet: this needs an elevated scan.", link: "/scans/1" },
  ],
  getting_started: [
    { key: "device", label: "Connect a computer", why: "Start with this one.", done: true, link: "/devices" },
    { key: "lookups", label: "Turn on vulnerability lookups", why: "Compare programs with published flaws.", done: false, link: "/integrations" },
  ],
  setup_complete: false,
  whats_new: { lookups_on: false, sources_on: [], sources_off: ["osv", "msrc", "nvd", "kev", "epss"], last_checked_at: null, days: 7,
    new_for_you: [], new_for_you_total: 0, known_exploited_open: 0, catalog_additions: null, programs_checked: 0, programs_total: 25,
    summary: "Vulnerability lookups are switched off." },
};

describe("Briefing", () => {
  it("leads with the verdict and its next step", () => {
    renderUi(<Briefing data={base} />);
    expect(screen.getByRole("heading", { name: "A few things are worth fixing" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /See recommended fixes/ })).toHaveAttribute("href", "/vulnerabilities");
  });

  it("shows working, needs attention and not checked as three different things", () => {
    renderUi(<Briefing data={base} />);
    expect(screen.getByText("Working")).toBeInTheDocument();
    expect(screen.getByText("Needs attention")).toBeInTheDocument();
    expect(screen.getByText("Not checked")).toBeInTheDocument();
    expect(screen.getByText(/1 of 3 are working/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Firewall/ })).toHaveAttribute("href", "/vulnerabilities/4");
  });

  it("shows an accepted risk as accepted, and does not count it as working", () => {
    const essentials = [
      ...base.essentials.filter((e) => e.key !== "encryption"),
      { key: "encryption", label: "Disk encryption", what: "Scrambles the disk.", state: "accepted" as const,
        detail: "You chose to accept this: The system drive is not encrypted", link: "/vulnerabilities/9" },
    ];
    renderUi(<Briefing data={{ ...base, essentials }} />);
    expect(screen.getByText("Risk accepted")).toBeInTheDocument();
    expect(screen.getByText(/1 of 3 are working/)).toBeInTheDocument();
    expect(screen.queryByText("Not checked")).not.toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Disk encryption/ })).toHaveAttribute("href", "/vulnerabilities/9");
    expect(screen.getByText(/You chose to accept this/)).toBeInTheDocument();
  });

  it("lists first steps until setup is complete, then stops", () => {
    const { unmount } = renderUi(<Briefing data={base} />);
    expect(screen.getByText("Getting started")).toBeInTheDocument();
    expect(screen.getByText(/1 of 2 done/)).toBeInTheDocument();
    expect(screen.getAllByRole("link", { name: "Do this" })).toHaveLength(1);
    unmount();
    renderUi(<Briefing data={{ ...base, setup_complete: true }} />);
    expect(screen.queryByText("Getting started")).not.toBeInTheDocument();
  });

  it("offers to turn lookups on when they are off, and lists new problems when they are on", () => {
    const { unmount } = renderUi(<Briefing data={base} />);
    expect(screen.getByRole("link", { name: "Turn on lookups" })).toHaveAttribute("href", "/integrations");
    unmount();
    renderUi(
      <Briefing
        data={{ ...base, whats_new: { ...base.whats_new, lookups_on: true, sources_on: ["osv", "kev"], programs_checked: 20,
          catalog_additions: 4, summary: "1 newly found weakness.",
          new_for_you: [{ finding_id: 9, title: "7-Zip: remote code execution", severity: "high", device: "DESK", software: "7-Zip 19.00",
            cve_id: "CVE-2026-0003", known_exploited: true, first_seen_at: "2026-12-09T10:00:00Z", published: null }],
          new_for_you_total: 1, known_exploited_open: 1 } }}
      />,
    );
    expect(screen.getByRole("link", { name: /7-Zip: remote code execution/ })).toHaveAttribute("href", "/vulnerabilities/9");
    expect(screen.getByText("Known exploited")).toBeInTheDocument();
    expect(screen.getByText(/Programs checked: 20 of 25/)).toBeInTheDocument();
  });
});
