import { Alert, Button, Group, Select, Stack, Switch, Table, Text, TextInput } from "@mantine/core";
import { useState, type FormEvent } from "react";
import { errorMessage } from "../../api/client";
import type { NetworkDeviceOut } from "../../api/types";
import { Empty, ErrorState, Loading, Panel } from "../../components/Page";
import { Tag } from "../../components/Status";
import { Time } from "../../components/Time";
import { useDeviceScope } from "../../layout/DeviceScope";
import { useDevices } from "../devices/api";
import { useNetworkDevices, useUpdateNetworkDevice } from "./api";

/** Devices an enrolled computer has seen on its own network, read passively from its neighbour table. */
export function NeighborsTab() {
  const { deviceId: scoped } = useDeviceScope();
  const devices = useDevices();
  const [picked, setPicked] = useState<number | null>(null);
  const deviceId = scoped ?? picked ?? devices.data?.[0]?.id ?? null;
  const list = useNetworkDevices(deviceId);
  return (
    <Stack gap="md">
      {scoped === null ? (
        <Select
          label="Seen from"
          w={260}
          data={(devices.data ?? []).map((d) => ({ value: String(d.id), label: d.name }))}
          value={deviceId ? String(deviceId) : null}
          onChange={(v) => setPicked(v ? Number(v) : null)}
        />
      ) : null}
      {devices.data && devices.data.length === 0 ? <Empty title="No devices enrolled" /> : null}
      {list.isPending && deviceId !== null ? <Loading /> : null}
      {list.isError ? <ErrorState error={list.error} /> : null}
      {list.data && deviceId !== null ? (
        <Panel
          title="Devices on this network"
          description={
            list.data.total === 0
              ? undefined
              : `${list.data.total} seen${list.data.new_unreviewed ? `, ${list.data.new_unreviewed} new and not yet named` : ""}.`
          }
          padded={false}
        >
          {list.data.items.length === 0 ? (
            <Empty title="Nothing recorded yet">
              Run a full or posture scan on this computer. It reads the list of devices the computer has already talked to; it does not
              scan the network.
            </Empty>
          ) : (
            <div style={{ overflowX: "auto" }}>
              <Table miw={860} mt={8}>
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th>Name</Table.Th>
                    <Table.Th>IP address</Table.Th>
                    <Table.Th>Hardware address</Table.Th>
                    <Table.Th>First seen</Table.Th>
                    <Table.Th>Last seen</Table.Th>
                    <Table.Th>Trusted</Table.Th>
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {list.data.items.map((d) => (
                    <NeighborRow key={d.id} device={d} observerId={deviceId} />
                  ))}
                </Table.Tbody>
              </Table>
            </div>
          )}
          <Alert color="gray" variant="light" m="md" title="What this list can and cannot tell you">
            <Text size="sm">{list.data.limits}</Text>
          </Alert>
        </Panel>
      ) : null}
    </Stack>
  );
}

function NeighborRow({ device, observerId }: { device: NetworkDeviceOut; observerId: number }) {
  const update = useUpdateNetworkDevice(observerId);
  const [editing, setEditing] = useState(false);
  const [name, setName] = useState(device.label ?? "");
  const isNew = !device.in_baseline && !device.label && !device.trusted;
  const save = (e: FormEvent) => {
    e.preventDefault();
    update.mutate({ id: device.id, body: { label: name } }, { onSuccess: () => setEditing(false) });
  };
  return (
    <Table.Tr>
      <Table.Td>
        {editing ? (
          <form onSubmit={save}>
            <Group gap="xs" wrap="nowrap">
              <TextInput
                aria-label={`Name for ${device.mac}`}
                size="xs"
                value={name}
                maxLength={120}
                onChange={(e) => setName(e.currentTarget.value)}
                autoFocus
              />
              <Button type="submit" size="xs" loading={update.isPending}>
                Save
              </Button>
              <Button size="xs" variant="subtle" onClick={() => setEditing(false)}>
                Cancel
              </Button>
            </Group>
          </form>
        ) : (
          <Group gap="xs" wrap="nowrap">
            {device.label ? <Text size="sm">{device.label}</Text> : <span className="sn-dim">Not named</span>}
            <Button size="compact-xs" variant="subtle" onClick={() => setEditing(true)}>
              {device.label ? "Rename" : "Name it"}
            </Button>
          </Group>
        )}
        <Group gap={6} mt={4}>
          {isNew ? <Tag tone="warn">New</Tag> : null}
          {device.is_gateway ? <Tag>Router</Tag> : null}
          {device.randomized ? <Tag>Random address</Tag> : null}
        </Group>
        {update.isError ? (
          <Text c="red" size="xs" role="alert">
            {errorMessage(update.error)}
          </Text>
        ) : null}
      </Table.Td>
      <Table.Td>
        {device.ips.map((ip) => (
          <div key={ip} className="sn-mono">
            {ip}
          </div>
        ))}
      </Table.Td>
      <Table.Td>
        <span className="sn-mono">{device.mac}</span>
      </Table.Td>
      <Table.Td>
        <Time value={device.first_seen} mode="absolute" />
      </Table.Td>
      <Table.Td>
        <Time value={device.last_seen} mode="relative" />
      </Table.Td>
      <Table.Td>
        <Switch
          aria-label={`Trust ${device.label ?? device.mac}`}
          checked={device.trusted}
          disabled={update.isPending}
          onChange={(e) => update.mutate({ id: device.id, body: { trusted: e.currentTarget.checked } })}
        />
      </Table.Td>
    </Table.Tr>
  );
}
