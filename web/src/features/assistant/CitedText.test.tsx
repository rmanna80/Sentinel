import { screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { CitedText } from "./CitedText";
import { renderUi } from "../../test/render";

describe("CitedText", () => {
  it("marks a real record the assistant never read, and keeps it a link so it can be checked", () => {
    renderUi(
      <CitedText
        text="All fine, see [finding:1], [finding:2] and [alert:9]."
        checks={[
          { type: "finding", id: "1", valid: true, retrieved: true },
          { type: "finding", id: "2", valid: true, retrieved: false },
          { type: "alert", id: "9", valid: false, retrieved: false },
        ]}
      />,
    );
    expect(screen.getByRole("link", { name: "Finding 1" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Finding 2 (not read)" })).toBeInTheDocument();
    expect(screen.getByText("Alert 9 (unverified)")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /Alert 9/ })).not.toBeInTheDocument();
  });

  it("treats older messages without the retrieved flag as before", () => {
    renderUi(<CitedText text="See [finding:1]." checks={[{ type: "finding", id: "1", valid: true }]} />);
    expect(screen.getByRole("link", { name: "Finding 1" })).toBeInTheDocument();
  });
});
