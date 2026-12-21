import { useQuery } from "@tanstack/react-query";
import { api } from "../../api/client";
import type { BaselineReport, Briefing, ImprovementPlan, Overview } from "../../api/types";

export const overviewKeys = {
  all: ["overview"] as const,
  detail: (deviceId: number | null, days: number) => ["overview", deviceId, days] as const,
};

export function useOverview(deviceId: number | null, days: number) {
  return useQuery({
    queryKey: overviewKeys.detail(deviceId, days),
    queryFn: () => api.get<Overview>("/api/dashboard/overview", { device_id: deviceId, days }),
    placeholderData: (prev) => prev,
    refetchInterval: 30_000,
  });
}

/** What to fix first and what each fix is worth on the score (arithmetic on the published formula). */
export function useImprovements(deviceId: number | null) {
  return useQuery({
    queryKey: ["dashboard", "improvements", deviceId] as const,
    queryFn: () => api.get<ImprovementPlan>("/api/dashboard/improvements", { device_id: deviceId ?? undefined }),
    refetchInterval: 60_000,
  });
}

/** Scan results set against CISA's Cybersecurity Performance Goals. Not a compliance assessment. */
export function useBaseline(deviceId: number | null) {
  return useQuery({
    queryKey: ["dashboard", "baseline", deviceId] as const,
    queryFn: () => api.get<BaselineReport>("/api/dashboard/baseline", { device_id: deviceId ?? undefined }),
  });
}

/** The overview in plain words: verdict, basic protections, first steps and what is new. */
export function useBriefing(deviceId: number | null) {
  return useQuery({
    queryKey: ["dashboard", "briefing", deviceId] as const,
    queryFn: () => api.get<Briefing>("/api/dashboard/briefing", { device_id: deviceId ?? undefined }),
    refetchInterval: 60_000,
  });
}
