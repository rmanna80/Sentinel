import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi, beforeEach, afterEach } from "vitest";
import { NeighborsTab } from "./NeighborsTab";
import { renderUi } from "../../test/render";

const DEVICE = { id: 1, name: "pi-lab" };
const LIST = {
  device_id: 1,
  total: 2,
  new_unreviewed: 1,
  last_read_at: "2026-12-03T10:00:00Z",
  limits: "An absent device is not proof it is gone.",
  items: [
    { id: 10, device_id: 1, mac: "3c:84:6a:11:22:33", ips: ["192.168.1.1"], interface: "eth0", state: "reachable", is_gateway: true,
      randomized: false, in_baseline: true, label: "Router", trusted: true, first_seen: "2026-12-01T10:00:00Z",
      last_seen: "2026-12-03T10:00:00Z", times_seen: 9 },
    { id: 11, device_id: 1, mac: "da:a1:19:0c:5e:42", ips: ["192.168.1.37"], interface: "eth0", state: "stale", is_gateway: false,
      randomized: true, in_baseline: false, label: null, trusted: false, first_seen: "2026-12-03T09:00:00Z",
      last_seen: "2026-12-03T10:00:00Z", times_seen: 1 },
  ],
};

describe("NeighborsTab", () => {
  let calls: { url: string; method: string; body: unknown }[];
  beforeEach(() => {
    calls = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        const method = init?.method ?? "GET";
        calls.push({ url, method, body: init?.body ? JSON.parse(String(init.body)) : undefined });
        const json = (data: unknown) => new Response(JSON.stringify(data), { status: 200, headers: { "content-type": "application/json" } });
        if (url.includes("/api/network/devices/11")) return json({ ...LIST.items[1], label: "Sam's phone" });
        if (url.includes("/api/network/devices")) return json(LIST);
        if (url.includes("/api/devices")) return json([DEVICE]);
        return json({});
      }),
    );
  });
  afterEach(() => vi.unstubAllGlobals());

  it("lists devices, marks the new one, and states the limits of the list", async () => {
    renderUi(<NeighborsTab />);
    expect(await screen.findByText("da:a1:19:0c:5e:42")).toBeInTheDocument();
    expect(screen.getByText("New")).toBeInTheDocument();
    expect(screen.getByText("Random address")).toBeInTheDocument();
    expect(screen.getByText("Router", { selector: "span" })).toBeInTheDocument();
    expect(screen.getByText(/2 seen, 1 new and not yet named/)).toBeInTheDocument();
    expect(screen.getByText("An absent device is not proof it is gone.")).toBeInTheDocument();
  });

  it("names a device", async () => {
    const user = userEvent.setup();
    renderUi(<NeighborsTab />);
    await user.click(await screen.findByRole("button", { name: "Name it" }));
    await user.type(screen.getByRole("textbox", { name: "Name for da:a1:19:0c:5e:42" }), "Sam's phone");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(calls.some((c) => c.method === "PATCH")).toBe(true));
    expect(calls.find((c) => c.method === "PATCH")).toMatchObject({ body: { label: "Sam's phone" } });
  });
});
