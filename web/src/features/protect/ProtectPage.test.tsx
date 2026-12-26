import { screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { renderUi } from "../../test/render";
import type { BackupStatus, FailsafeStatus, Member } from "./api";
import { Backups, Failsafe, IsolationBanner, Team } from "./ProtectPage";

const failsafe: FailsafeStatus = {
  state: "normal",
  armed: false,
  armed_at: null,
  on_known_bad_file: true,
  on_critical_behaviour: true,
  triggers: [
    { kind: "known_bad_file", what: "A file on the computer matched a hash you yourself imported as known-malicious." },
    { kind: "critical_behaviour", what: "Live monitoring raised a detection rated both critical and high confidence." },
  ],
  order: null,
  responder: { installed: false, running: false, detail: "Not installed. Without it Sentinel cannot change the network; it can only tell you.", last_seen: null, version: null },
  signs: [],
  history: [],
  ready: false,
};
const backups: BackupStatus = {
  settings: { enabled: false, every_hours: 6, keep: 20, destination: "", folders: [], max_file_mb: 200 },
  destination: "C:\\Users\\x\\AppData\\Local\\Sentinel\\server\\backups",
  running: false,
  last_ok_at: null,
  last_error: null,
  last_note: null,
  next_at: null,
  warnings: [],
  snapshots: [],
  count: 0,
};
const member = (key: string, state: Member["state"], extra: Partial<Member> = {}): Member => ({
  key,
  name: key,
  job: `job of ${key}`,
  state,
  detail: `detail of ${key}`,
  last_activity: null,
  hands_to: null,
  fix: null,
  ...extra,
});

describe("Always-on protection", () => {
  it("without a responder it cannot be told to isolate, and says how to install one", () => {
    renderUi(<Failsafe status={failsafe} backups={backups} />);
    expect(screen.getByRole("button", { name: /Isolate now/ })).toBeDisabled();
    expect(screen.getByRole("button", { name: /Run a 60-second drill/ })).toBeDisabled();
    expect(screen.getByText(/install-responder\.ps1/)).toBeInTheDocument();
    expect(screen.getByText(/Not armed: Sentinel only isolates when you press the button/)).toBeInTheDocument();
    expect(screen.getByText(/That is the whole list\./)).toBeInTheDocument();
  });

  it("with a responder running the buttons work, and a sign shows the backup taken before it", () => {
    const ready: FailsafeStatus = {
      ...failsafe,
      responder: { installed: true, running: true, detail: "Running and able to act.", last_seen: "2026-12-25T12:00:00Z", version: "0.1.0" },
      signs: [{ key: "alert:4", kind: "known_bad_file", title: "Known-bad file found", device_id: 1, seen_at: "2026-12-25T12:00:00Z", link: "/threats/alerts/4", why: "It matched a hash you imported." }],
    };
    const withBackup: BackupStatus = {
      ...backups,
      snapshots: [{ id: "20261225-060000", created_at: "2026-12-25T06:00:00Z", database: true, folders: [], files: 10, bytes: 1000, complete: true, note: "" }],
    };
    renderUi(<Failsafe status={ready} backups={withBackup} />);
    expect(screen.getByRole("button", { name: /Isolate now/ })).toBeEnabled();
    expect(screen.getByRole("link", { name: "Known-bad file found" })).toHaveAttribute("href", "/threats/alerts/4");
    expect(screen.getByText(/Last backup before this:/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Not a reason to isolate" })).toBeInTheDocument();
  });

  it("an isolated computer gets an alert that explains the dead network and offers Reconnect", () => {
    renderUi(
      <IsolationBanner
        status={{ ...failsafe, state: "isolated", order: { id: 1, action: "isolate", reason: "Automatic: Known-bad file found", by: "system", at: "2026-12-25T12:00:00Z" } }}
      />,
    );
    expect(screen.getByRole("alert")).toHaveTextContent("This computer is cut off from the network");
    expect(screen.getByRole("alert")).toHaveTextContent("Sentinel itself");
    expect(screen.getByRole("button", { name: "Reconnect" })).toBeInTheDocument();
  });

  it("shows nothing when connected normally", () => {
    renderUi(<IsolationBanner status={failsafe} />);
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("the team says plainly that its members are not AI, and offers to schedule checks when none exist", () => {
    renderUi(<Team members={[member("scanner", "off", { fix: "/schedules" }), member("investigator", "working", { hands_to: "Responder" })]} />);
    expect(screen.getByText("The watch team: 1 of 2 working")).toBeInTheDocument();
    expect(screen.getByText(/ordinary programs following fixed rules, not AI/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Schedule regular checks" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Turn this on" })).toHaveAttribute("href", "/schedules");
    expect(screen.getByText(/hands to Responder/)).toBeInTheDocument();
  });

  it("backups say what they are not, show warnings, and offer restore per folder", () => {
    const status: BackupStatus = {
      ...backups,
      settings: { ...backups.settings, enabled: true, folders: ["C:\\Cases"] },
      warnings: ["Backups are kept on the same drive as the originals."],
      count: 1,
      snapshots: [
        {
          id: "20261225-060000",
          created_at: "2026-12-25T06:00:00Z",
          database: true,
          files: 10,
          bytes: 2048,
          complete: true,
          note: "Everything chosen was copied.",
          folders: [{ source: "C:\\Cases", files: 10, bytes: 2048, reused: 0, skipped_count: 0, skipped: [], error: null }],
        },
      ],
    };
    renderUi(<Backups status={status} />);
    expect(screen.getByText(/Not a backup of the whole computer/)).toBeInTheDocument();
    expect(screen.getByText(/same drive as the originals/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Restore C:\\Cases" })).toBeInTheDocument();
  });
});
