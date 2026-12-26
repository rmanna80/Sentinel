import { Button, Modal, NumberInput, Switch, Textarea, TextInput } from "@mantine/core";
import { notifications } from "@mantine/notifications";
import {
  IconArrowNarrowRight,
  IconCircleCheck,
  IconCircleOff,
  IconAlertTriangle,
  IconPlugConnected,
  IconPlugConnectedX,
  IconShieldBolt,
} from "@tabler/icons-react";
import { useEffect, useState } from "react";
import { Link } from "react-router";
import { errorMessage } from "../../api/client";
import { ErrorState, Loading, PageHeader, Panel } from "../../components/Page";
import { formatBytes, formatDateTime, formatRelative } from "../../lib/format";
import {
  type BackupSettings,
  type BackupStatus,
  type FailsafeStatus,
  type Member,
  type Snapshot,
  useArm,
  useAutopilot,
  useBackups,
  useDismissSign,
  useDrill,
  useFailsafe,
  useIsolate,
  useRelease,
  useRestore,
  useRunBackup,
  useSaveBackups,
  useTeam,
} from "./api";
import classes from "./Protect.module.css";

const fail = (e: unknown) => notifications.show({ color: "red", title: "That did not work", message: errorMessage(e) });

export function ProtectPage() {
  const team = useTeam();
  const failsafe = useFailsafe();
  const backups = useBackups();
  const failed = [team, failsafe, backups].find((q) => q.isError);
  return (
    <>
      <PageHeader
        title="Always-on protection"
        docTitle="Always-on protection"
        description="The workers that keep watching when you are not, the fail-safe that can cut this computer off the network, and automatic backups."
      />
      {failed ? <ErrorState error={failed.error} onRetry={() => void failed.refetch()} /> : null}
      {!failed && !(team.data && failsafe.data && backups.data) ? <Loading label="Loading protection status" /> : null}
      {team.data && failsafe.data && backups.data ? (
        <div className={classes.stack}>
          <IsolationBanner status={failsafe.data} />
          <Team members={team.data} />
          <Failsafe status={failsafe.data} backups={backups.data} />
          <Backups status={backups.data} />
        </div>
      ) : null}
    </>
  );
}

/** Shown wherever the computer is, or is about to be, cut off: it explains the dead network. */
export function IsolationBanner({ status }: { status: FailsafeStatus }) {
  const release = useRelease();
  if (status.state === "normal") return null;
  const text: Record<Exclude<FailsafeStatus["state"], "normal">, [string, string]> = {
    isolate_ordered: ["Cutting this computer off the network", "The responder has been told to switch off every network adapter."],
    isolated: [
      "This computer is cut off from the network",
      "Every network adapter is switched off, so nothing can connect in or out. This dashboard still works because it runs on this computer.",
    ],
    release_ordered: ["Reconnecting this computer", "The responder has been told to switch the network adapters back on."],
    drill_ordered: ["Drill in progress", "The network is switched off for 60 seconds and will come back on by itself."],
  };
  const [title, body] = text[status.state];
  return (
    <section className={classes.banner} role="alert" data-state={status.state}>
      <IconPlugConnectedX size={28} stroke={1.8} aria-hidden />
      <div className={classes.bannerText}>
        <h2>{title}</h2>
        <p>{body}</p>
        {status.order ? (
          <p className={classes.bannerWhy}>
            Why: {status.order.reason}. Ordered {formatRelative(status.order.at)} by {status.order.by === "system" ? "Sentinel itself" : status.order.by}.
          </p>
        ) : null}
      </div>
      {status.state === "isolated" ? (
        <Button
          color="gray"
          variant="default"
          loading={release.isPending}
          onClick={() => {
            if (window.confirm("Reconnect this computer to the network? Only do this once you are sure the threat is dealt with.")) {
              release.mutate("Reconnected from the dashboard", { onError: fail });
            }
          }}
        >
          Reconnect
        </Button>
      ) : null}
    </section>
  );
}

const STATE_ICON = { working: IconCircleCheck, off: IconCircleOff, problem: IconAlertTriangle } as const;
const STATE_WORD = { working: "Working", off: "Off", problem: "Needs fixing" } as const;

export function Team({ members }: { members: Member[] }) {
  const autopilot = useAutopilot();
  const working = members.filter((m) => m.state === "working").length;
  const scannerOff = members.some((m) => m.key === "scanner" && m.state === "off");
  return (
    <Panel
      title={`The watch team: ${working} of ${members.length} working`}
      description="Six workers, each with one job, passing what they find to the next. They are ordinary programs following fixed rules, not AI; the AI assistant can explain their findings but cannot start or steer any of them."
      actions={
        scannerOff ? (
          <Button
            size="xs"
            loading={autopilot.isPending}
            onClick={() =>
              autopilot.mutate(undefined, {
                onError: fail,
                onSuccess: (r) =>
                  notifications.show({ message: r.created.length ? `Scheduled: ${r.created.join("; ")}` : "Every computer already has a schedule." }),
              })
            }
          >
            Schedule regular checks
          </Button>
        ) : null
      }
      padded={false}
    >
      <ul className={classes.team}>
        {members.map((m) => {
          const I = STATE_ICON[m.state];
          return (
            <li key={m.key} className={classes.member} data-state={m.state}>
              <div className={classes.memberHead}>
                <span className={classes.memberName}>{m.name}</span>
                <span className={classes.memberState}>
                  <I size={15} stroke={2} aria-hidden /> {STATE_WORD[m.state]}
                </span>
              </div>
              <p className={classes.memberJob}>{m.job}</p>
              <p className={classes.memberDetail}>{m.detail}</p>
              <p className={classes.memberMeta}>
                {m.last_activity ? `Last activity ${formatRelative(m.last_activity)}` : "No activity yet"}
                {m.hands_to ? (
                  <span className={classes.handoff}>
                    <IconArrowNarrowRight size={14} aria-hidden /> hands to {m.hands_to}
                  </span>
                ) : null}
              </p>
              {m.fix ? (
                <Link to={m.fix} className={classes.memberFix}>
                  {m.state === "problem" ? "Fix this" : "Turn this on"}
                </Link>
              ) : null}
            </li>
          );
        })}
      </ul>
    </Panel>
  );
}

export function Failsafe({ status, backups }: { status: FailsafeStatus; backups: BackupStatus }) {
  const arm = useArm();
  const isolate = useIsolate();
  const drill = useDrill();
  const dismiss = useDismissSign();
  const busy = status.state !== "normal";
  const canAct = status.responder.running;
  const setArmed = (armed: boolean) => {
    if (
      armed &&
      !window.confirm(
        "Arm the fail-safe?\n\nSentinel will then cut this computer off the network BY ITSELF when one of the listed signs appears. A false alarm means the computer drops offline until someone presses Reconnect here.\n\nRun the drill first if you have not.",
      )
    )
      return;
    arm.mutate({ armed, on_known_bad_file: status.on_known_bad_file, on_critical_behaviour: status.on_critical_behaviour }, { onError: fail });
  };
  return (
    <Panel
      title="Fail-safe: cut this computer off the network"
      description="Switches off every network adapter so an intruder loses access and nothing more can leave. The computer stays on, evidence is kept, and one click reconnects it. It never shuts the computer down and never deletes anything."
    >
      <div className={classes.failsafe}>
        <div className={classes.failsafeMain}>
          <div className={classes.statusLine} data-ok={canAct || undefined}>
            {canAct ? <IconPlugConnected size={18} aria-hidden /> : <IconAlertTriangle size={18} aria-hidden />}
            <span>
              <strong>Responder:</strong> {status.responder.detail}
              {!status.responder.installed ? (
                <>
                  {" "}
                  To install it, open PowerShell as administrator in the Sentinel folder and run <code>scripts\install-responder.ps1</code>.
                </>
              ) : null}
            </span>
          </div>

          <Switch
            checked={status.armed}
            disabled={arm.isPending}
            onChange={(e) => setArmed(e.currentTarget.checked)}
            label={status.armed ? "Armed: Sentinel isolates by itself on the signs below" : "Not armed: Sentinel only isolates when you press the button"}
            description={
              status.armed && !canAct
                ? "Armed, but nothing can carry it out until the responder is running. Sentinel will tell you to disconnect by hand."
                : "Only signs that appear after arming count. It never reconnects by itself."
            }
          />

          <ul className={classes.triggers} aria-label="Signs that fire the fail-safe when armed">
            {status.triggers.map((t) => (
              <li key={t.kind}>{t.what}</li>
            ))}
          </ul>
          <p className={classes.quiet}>
            That is the whole list. Less certain signs, such as a sign-in after several wrong passwords, raise an alert and wait for you.
          </p>

          <div className={classes.buttons}>
            <Button
              color="red"
              leftSection={<IconShieldBolt size={16} />}
              disabled={busy || !canAct}
              loading={isolate.isPending}
              onClick={() => {
                const reason = window.prompt("Isolate this computer now? It will lose all network access until you press Reconnect.\n\nReason (kept in the audit log):", "");
                if (reason !== null) isolate.mutate(reason, { onError: fail });
              }}
            >
              Isolate now
            </Button>
            <Button
              variant="default"
              disabled={busy || !canAct}
              loading={drill.isPending}
              onClick={() => {
                if (window.confirm("Run a drill? This computer will lose its network for 60 seconds and then reconnect by itself. Save anything that needs the network first.")) {
                  drill.mutate(undefined, { onError: fail });
                }
              }}
            >
              Run a 60-second drill
            </Button>
          </div>
        </div>

        <div className={classes.failsafeSide}>
          <h3 className={classes.h3}>Signs right now</h3>
          {status.signs.length === 0 ? (
            <p className={classes.quiet}>None of the listed signs is present.</p>
          ) : (
            <ul className={classes.signs}>
              {status.signs.map((s) => {
                const before = backups.snapshots.find((b) => new Date(b.created_at) < new Date(s.seen_at));
                return (
                  <li key={s.key}>
                    <Link to={s.link}>{s.title}</Link>
                    <span>
                      {formatRelative(s.seen_at)}. {s.why}
                    </span>
                    <span>{before ? `Last backup before this: ${formatDateTime(before.created_at)}.` : "No backup was taken before this."}</span>
                    <button type="button" className={classes.linkButton} onClick={() => dismiss.mutate(s.key, { onError: fail })}>
                      Not a reason to isolate
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
          <h3 className={classes.h3}>What it has done</h3>
          {status.history.length === 0 ? (
            <p className={classes.quiet}>Nothing yet.</p>
          ) : (
            <ol className={classes.history}>
              {status.history.slice(0, 8).map((h, i) => (
                <li key={`${h.at}-${i}`}>
                  <span className={classes.historyWhen}>{formatDateTime(h.at)}</span>
                  <span>
                    <strong>{h.event.replaceAll("_", " ")}</strong> ({h.by === "system" ? "Sentinel" : h.by}): {h.detail}
                  </span>
                </li>
              ))}
            </ol>
          )}
        </div>
      </div>
    </Panel>
  );
}

export function Backups({ status }: { status: BackupStatus }) {
  const save = useSaveBackups();
  const run = useRunBackup();
  const [form, setForm] = useState<BackupSettings>(status.settings);
  const [folders, setFolders] = useState(status.settings.folders.join("\n"));
  const [restoring, setRestoring] = useState<{ snap: Snapshot; index: number } | null>(null);
  const savedKey = JSON.stringify(status.settings);
  useEffect(() => {
    setForm(status.settings);
    setFolders(status.settings.folders.join("\n"));
    // Reset the form only when what is saved on the server changes, not on every refresh.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [savedKey]);
  const submit = () =>
    save.mutate(
      { ...form, folders: folders.split("\n").map((f) => f.trim()).filter(Boolean) },
      { onError: fail, onSuccess: () => notifications.show({ message: "Backup settings saved" }) },
    );
  return (
    <Panel
      title="Automatic backups"
      description="Dated copies of Sentinel's own data and of the folders you list. Not a backup of the whole computer: Windows and its programs are not included."
      actions={
        <Button size="xs" variant="default" loading={run.isPending || status.running} onClick={() => run.mutate(undefined, { onError: fail })}>
          {status.running ? "Backing up" : "Back up now"}
        </Button>
      }
    >
      <div className={classes.backups}>
        <form
          className={classes.form}
          onSubmit={(e) => {
            e.preventDefault();
            submit();
          }}
        >
          <Switch
            checked={form.enabled}
            onChange={(e) => setForm({ ...form, enabled: e.currentTarget.checked })}
            label="Back up automatically"
          />
          <div className={classes.row}>
            <NumberInput
              label="Every (hours)"
              min={1}
              max={168}
              value={form.every_hours}
              onChange={(v) => setForm({ ...form, every_hours: Number(v) || 6 })}
            />
            <NumberInput label="Keep the newest" min={2} max={365} value={form.keep} onChange={(v) => setForm({ ...form, keep: Number(v) || 20 })} />
          </div>
          <Textarea
            label="Folders to back up"
            description="One full path per line, for example C:\Cases"
            autosize
            minRows={3}
            value={folders}
            onChange={(e) => setFolders(e.currentTarget.value)}
          />
          <TextInput
            label="Where to keep the backups"
            description={`Best on another drive, for example E:\\SentinelBackups. Leave empty to use ${status.destination}`}
            value={form.destination}
            onChange={(e) => setForm({ ...form, destination: e.currentTarget.value })}
          />
          <Button type="submit" loading={save.isPending}>
            Save
          </Button>
        </form>

        <div>
          {status.warnings.map((w) => (
            <p key={w} className={classes.warning} role="note">
              <IconAlertTriangle size={16} aria-hidden /> {w}
            </p>
          ))}
          {status.last_error ? (
            <p className={classes.warning} role="alert">
              <IconAlertTriangle size={16} aria-hidden /> The last backup failed: {status.last_error}
            </p>
          ) : null}
          <p className={classes.quiet}>
            {status.last_ok_at ? `Last good backup ${formatRelative(status.last_ok_at)}.` : "No backup has been taken yet."}{" "}
            {status.next_at ? `Next one ${formatRelative(status.next_at)}.` : ""} {status.count} kept in {status.destination}.
          </p>
          {status.snapshots.length ? (
            <ul className={classes.snapshots}>
              {status.snapshots.slice(0, 12).map((s) => (
                <li key={s.id}>
                  <div>
                    <strong>{formatDateTime(s.created_at)}</strong>
                    <span className={classes.quiet}>
                      {" "}
                      {s.files.toLocaleString()} {s.files === 1 ? "file" : "files"}, {formatBytes(s.bytes)}. {s.note}
                    </span>
                  </div>
                  {s.folders.map((f, i) =>
                    f.error ? null : (
                      <button key={f.source} type="button" className={classes.linkButton} onClick={() => setRestoring({ snap: s, index: i })}>
                        Restore {f.source}
                      </button>
                    ),
                  )}
                </li>
              ))}
            </ul>
          ) : null}
        </div>
      </div>
      <RestoreDialog target={restoring} onClose={() => setRestoring(null)} />
    </Panel>
  );
}

function RestoreDialog({ target, onClose }: { target: { snap: Snapshot; index: number } | null; onClose: () => void }) {
  const restore = useRestore();
  const folder = target?.snap.folders[target.index];
  return (
    <Modal opened={target !== null} onClose={onClose} title="Restore this folder?" centered>
      {target && folder ? (
        <div className={classes.dialog}>
          <p>
            Sentinel will copy <strong>{folder.source}</strong> as it was on <strong>{formatDateTime(target.snap.created_at)}</strong> ({folder.files.toLocaleString()}{" "}
            files) into a <strong>new folder next to the original</strong>.
          </p>
          <p>Nothing is overwritten or deleted. Your current folder stays exactly as it is, and you choose what to copy back.</p>
          {folder.skipped_count ? <p className={classes.warning}>{folder.skipped_count} files were skipped when this backup was taken and are not in it.</p> : null}
          <div className={classes.buttons}>
            <Button
              loading={restore.isPending}
              onClick={() =>
                restore.mutate(
                  { id: target.snap.id, folder_index: target.index },
                  {
                    onError: fail,
                    onSuccess: (r) => {
                      onClose();
                      notifications.show({ autoClose: false, title: "Restored", message: `${r.files.toLocaleString()} files are in ${r.restored_to}` });
                    },
                  },
                )
              }
            >
              Restore into a new folder
            </Button>
            <Button variant="default" onClick={onClose}>
              Cancel
            </Button>
          </div>
        </div>
      ) : null}
    </Modal>
  );
}
