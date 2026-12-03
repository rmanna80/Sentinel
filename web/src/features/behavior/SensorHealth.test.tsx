import { screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { SensorHealth } from "./SensorHealth";
import { renderUi } from "../../test/render";

const base = { reported_at: "2026-12-03T10:00:00Z", collector: "sysmon", events_last_cycle: 3, newest_event_at: null, waiting: 0,
  rule_errors: 0, dropped_future_events: 0, baseline_ready: null };

function stub(data: unknown) {
  vi.stubGlobal(
    "fetch",
    vi.fn(async () => new Response(JSON.stringify(data), { status: 200, headers: { "content-type": "application/json" } })),
  );
}

describe("SensorHealth", () => {
  beforeEach(() => vi.useRealTimers());
  afterEach(() => vi.unstubAllGlobals());

  it("says plainly when a device is not being watched", async () => {
    stub([
      { ...base, device_id: 1, device: "desk", state: "ok", explanation: "Reading telemetry and reporting normally." },
      { ...base, device_id: 2, device: "laptop", state: "silent", explanation: "No report for 190 minutes." },
      { ...base, device_id: 3, device: "pi", state: "off", explanation: "Sentinel X has not reported from this device.", reported_at: null },
    ]);
    renderUi(<SensorHealth />);
    expect(await screen.findByText("Not reporting")).toBeInTheDocument();
    expect(screen.getByText("Watching")).toBeInTheDocument();
    expect(screen.getByText("Off")).toBeInTheDocument();
    expect(screen.getByText(/1 device is not being watched/)).toBeInTheDocument();
    expect(screen.getByText("No report for 190 minutes.")).toBeInTheDocument();
  });

  it("shows nothing when no device is enrolled", async () => {
    stub([]);
    const { container } = renderUi(<SensorHealth />);
    await vi.waitFor(() => expect(fetch).toHaveBeenCalled());
    expect(container.querySelector("table")).toBeNull();
  });
});
