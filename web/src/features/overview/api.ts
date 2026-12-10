import { useQuery } from "@tanstack/react-query";
import { api } from "../../api/client";
import type { Briefing, Overview } from "../../api/types";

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

/** The overview in plain words: verdict, basic protections, first steps and what is new. */
export function useBriefing(deviceId: number | null) {
  return useQuery({
    queryKey: ["dashboard", "briefing", deviceId] as const,
    queryFn: () => api.get<Briefing>("/api/dashboard/briefing", { device_id: deviceId ?? undefined }),
    refetchInterval: 60_000,
  });
}
