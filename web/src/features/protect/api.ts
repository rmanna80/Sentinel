import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../../api/client";
import type { TeamMember } from "../../api/types";

export type Member = TeamMember;

export interface Sign {
  key: string;
  kind: "known_bad_file" | "critical_behaviour";
  title: string;
  device_id: number | null;
  seen_at: string;
  link: string;
  why: string;
}
export interface FailsafeStatus {
  state: "normal" | "isolate_ordered" | "isolated" | "release_ordered" | "drill_ordered";
  armed: boolean;
  armed_at: string | null;
  on_known_bad_file: boolean;
  on_critical_behaviour: boolean;
  triggers: { kind: string; what: string }[];
  order: { id: number; action: string; reason: string; by: string; at: string } | null;
  responder: { installed: boolean; running: boolean; detail: string; last_seen: string | null; version: string | null };
  signs: Sign[];
  history: { at: string; event: string; by: string; detail: string }[];
  ready: boolean;
}
export interface FolderResult {
  source: string;
  files: number;
  bytes: number;
  reused: number;
  skipped_count: number;
  skipped: { path: string; reason: string }[];
  error: string | null;
}
export interface Snapshot {
  id: string;
  created_at: string;
  database: boolean;
  folders: FolderResult[];
  files: number;
  bytes: number;
  complete: boolean;
  note: string;
}
export interface BackupSettings {
  enabled: boolean;
  every_hours: number;
  keep: number;
  destination: string;
  folders: string[];
  max_file_mb: number;
}
export interface BackupStatus {
  settings: BackupSettings;
  destination: string;
  running: boolean;
  last_ok_at: string | null;
  last_error: string | null;
  last_note: string | null;
  next_at: string | null;
  warnings: string[];
  snapshots: Snapshot[];
  count: number;
}

const keys = { all: ["protect"] as const };

export function useTeam() {
  return useQuery({ queryKey: [...keys.all, "team"], queryFn: () => api.get<Member[]>("/api/protect/team"), refetchInterval: 15_000 });
}
export function useFailsafe(interval = 5_000) {
  return useQuery({
    queryKey: [...keys.all, "failsafe"],
    queryFn: () => api.get<FailsafeStatus>("/api/protect/failsafe"),
    refetchInterval: interval,
  });
}
export function useBackups() {
  return useQuery({
    queryKey: [...keys.all, "backups"],
    queryFn: () => api.get<BackupStatus>("/api/protect/backups"),
    refetchInterval: (q) => (q.state.data?.running ? 2_000 : 30_000),
  });
}

function useProtectMutation<TBody, TOut>(fn: (body: TBody) => Promise<TOut>) {
  const qc = useQueryClient();
  return useMutation({ mutationFn: fn, onSuccess: () => qc.invalidateQueries({ queryKey: keys.all }) });
}

export const useIsolate = () => useProtectMutation((reason: string) => api.post<FailsafeStatus>("/api/protect/failsafe/isolate", { reason }));
export const useRelease = () => useProtectMutation((reason: string) => api.post<FailsafeStatus>("/api/protect/failsafe/release", { reason }));
export const useDrill = () => useProtectMutation((_: void) => api.post<FailsafeStatus>("/api/protect/failsafe/drill"));
export const useDismissSign = () => useProtectMutation((key: string) => api.post<FailsafeStatus>("/api/protect/failsafe/dismiss", { key }));
export const useArm = () =>
  useProtectMutation((body: { armed: boolean; on_known_bad_file: boolean; on_critical_behaviour: boolean }) =>
    api.put<FailsafeStatus>("/api/protect/failsafe/settings", body),
  );
export const useSaveBackups = () => useProtectMutation((body: BackupSettings) => api.put<BackupStatus>("/api/protect/backups/settings", body));
export const useRunBackup = () => useProtectMutation((_: void) => api.post<{ started: boolean }>("/api/protect/backups/run"));
export const useRestore = () =>
  useProtectMutation((body: { id: string; folder_index: number }) =>
    api.post<{ restored_to: string; files: number }>(`/api/protect/backups/${body.id}/restore`, { folder_index: body.folder_index, confirm: "restore" }),
  );
export const useAutopilot = () => useProtectMutation((_: void) => api.post<{ created: string[] }>("/api/protect/autopilot"));
