# Design: response actions (Sentinel Response)

Status: **proposal, not built.** Sentinel today cannot change anything on a device: the agent's command
table contains only read operations, and that is a property people rely on. This document proposes how
response could be added without giving that up. Nothing here exists yet.

## What exists today

- Findings carry remediation text and can have tasks (owner, due date, done) attached.
- A finding is marked resolved when a later scan no longer observes it: that is the verification step.
- Detections can be acknowledged or dismissed. Nothing acts on them.

So the "manual" half of response (tell the person what to do, track it, check it) is in place. What is missing
is Sentinel doing the action itself.

## The decision that comes first

**May Sentinel ever act without a person approving that specific action?** The directive forbids silent
privilege and arbitrary remote execution, and this design assumes the answer is **no**: every action is
approved by a signed-in person, in the dashboard, with the exact effect shown before they agree. If the owner
later wants unattended actions for a narrow case, that is a separate decision with its own review.

## Principles

1. **A separate program.** The read-only agent stays read-only. Actions are carried out by a second,
   separately installed component (`sentinel-responder`) with its own action table. A device without it
   installed cannot be acted on at all, and installing it is a visible, deliberate step.
2. **Named actions with typed parameters,** exactly like the command table: no free-form commands, no
   scripts sent from the server, no shell.
3. **Approval is per action and per target.** The server stores who approved what and when in the audit log
   before the responder is told anything. An approval expires after a few minutes.
4. **Every action records how to undo it** and what the state was before. An action that cannot be undone is
   not in the first set.
5. **Nothing is deleted.** No file deletion, no quarantine that moves files, no account removal.
6. **The model never triggers an action.** The assistant may explain an action or draft the request; it has
   no tool that creates or approves one.
7. **Verification is a scan,** not the action's own report: after acting, the relevant check runs again and
   the result is shown next to the action.

## Candidate first actions

| Action | Effect | Undo | Verified by |
| --- | --- | --- | --- |
| End a process | Stops one process, identified by its start time and id together so a reused id cannot hit the wrong one | Not undoable, but nothing persistent changes | Process no longer listed |
| Disable a scheduled task Sentinel flagged | Task remains, disabled | Enable it again | Task state check |
| Disable a startup (Run key) entry Sentinel flagged | Value moved to a Sentinel backup key | Move it back | Autorun check |
| Block an address in the host firewall | One named, tagged rule | Remove that rule | Firewall rule listing |
| Turn the Windows Firewall profile back on | Profile enabled | Record the previous state and restore it | Firewall profile check |

## Why none of this is built yet

- It needs the owner's decision above.
- Each action has to be developed and tested on a real Windows machine with a standard and an administrator
  account. This work has only had a Linux container, and an untested action that changes a system is worse
  than no action.
- Remote approval only makes sense once devices are authenticated properly (see
  [multi-device.md](multi-device.md)); on one machine the person can already do the step by hand from the
  finding's instructions.

## Order of work, once decided

1. The action model, approval flow and audit records on the server, with a responder that implements one
   harmless action ("show a notification on the device") end to end.
2. Disable and re-enable a scheduled task, on Windows, with the undo tested as carefully as the action.
3. The remaining candidates, one at a time, each with its verification check.
