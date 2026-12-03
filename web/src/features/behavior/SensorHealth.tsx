import { Table, Text } from "@mantine/core";
import type { SensorOut } from "../../api/types";
import { ErrorState, Panel } from "../../components/Page";
import { Tag } from "../../components/Status";
import { Time } from "../../components/Time";
import { useSensors } from "./api";

const STATE: Record<SensorOut["state"], { label: string; tone: "good" | "warn" | "danger" | "neutral" }> = {
  ok: { label: "Watching", tone: "good" },
  waiting: { label: "Catching up", tone: "warn" },
  behind: { label: "Behind", tone: "warn" },
  error: { label: "Cannot read telemetry", tone: "danger" },
  silent: { label: "Not reporting", tone: "danger" },
  off: { label: "Off", tone: "neutral" },
};

/**
 * Whether each device is actually being watched. An empty detection list means "nothing happened" only if the
 * sensor was running; this panel is what lets a person tell the two apart.
 */
export function SensorHealth() {
  const sensors = useSensors();
  if (sensors.isPending) return null;
  if (sensors.isError) return <ErrorState error={sensors.error} title="Sensor status unavailable" />;
  if (sensors.data.length === 0) return null;
  const attention = sensors.data.filter((s) => s.state === "error" || s.state === "silent").length;
  return (
    <Panel
      title="Sensors"
      description={
        attention > 0
          ? `${attention} device${attention === 1 ? " is" : "s are"} not being watched. No detections from a device in that state does not mean nothing happened.`
          : "Which devices Sentinel X is watching right now."
      }
      padded={false}
    >
      <div style={{ overflowX: "auto" }}>
        <Table miw={640} mt={8}>
          <Table.Thead>
            <Table.Tr>
              <Table.Th>Device</Table.Th>
              <Table.Th>State</Table.Th>
              <Table.Th>What that means</Table.Th>
              <Table.Th>Last report</Table.Th>
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {sensors.data.map((s) => (
              <Table.Tr key={s.device_id}>
                <Table.Td>{s.device}</Table.Td>
                <Table.Td>
                  <Tag tone={STATE[s.state].tone}>{STATE[s.state].label}</Tag>
                </Table.Td>
                <Table.Td>
                  <Text size="sm">{s.explanation}</Text>
                </Table.Td>
                <Table.Td>
                  <Time value={s.reported_at} mode="relative" empty="Never" />
                </Table.Td>
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
      </div>
    </Panel>
  );
}
