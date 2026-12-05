/** Human labels and filter-language slugs for contract enums. */
import type { CollectorMode, JobKind, JobStatus } from '@/gen/scanit/v1/collector_pb';
import type { LinkKind } from '@/gen/scanit/v1/model_pb';
import { DeviceKind, FlowClass, IdentifierKind, Source, Transport, ZoneKind } from '@/gen/scanit/v1/model_pb';

function slugOf(enumObj: Record<number, string>, v: number): string {
  return (enumObj[v] ?? 'UNSPECIFIED').toLowerCase();
}

export const deviceKindSlug = (k: DeviceKind): string =>
  k === DeviceKind.UNSPECIFIED ? 'unknown' : slugOf(DeviceKind, k);
export const zoneKindSlug = (k: ZoneKind): string =>
  k === ZoneKind.UNSPECIFIED ? 'unknown' : slugOf(ZoneKind, k);
export const sourceSlug = (s: Source): string => slugOf(Source, s);
export const transportSlug = (t: Transport): string =>
  t === Transport.UNSPECIFIED ? '' : slugOf(Transport, t);
export const flowClassSlug = (c: FlowClass): string =>
  c === FlowClass.UNSPECIFIED ? 'unknown' : slugOf(FlowClass, c);

const KIND_LABEL: Partial<Record<DeviceKind, string>> = {
  [DeviceKind.UNSPECIFIED]: 'Unknown',
  [DeviceKind.SERVER]: 'Server',
  [DeviceKind.WORKSTATION]: 'Workstation',
  [DeviceKind.SWITCH]: 'Switch',
  [DeviceKind.ROUTER]: 'Router',
  [DeviceKind.FIREWALL]: 'Firewall',
  [DeviceKind.ACCESS_POINT]: 'Access point',
  [DeviceKind.PRINTER]: 'Printer',
  [DeviceKind.IOT]: 'IoT device',
  [DeviceKind.PLC]: 'PLC',
  [DeviceKind.HMI]: 'HMI',
  [DeviceKind.RTU]: 'RTU',
  [DeviceKind.ENGINEERING_STATION]: 'Engineering station',
  [DeviceKind.HISTORIAN]: 'Historian',
  [DeviceKind.VIRTUAL_IP]: 'Virtual IP',
  [DeviceKind.UNKNOWN_SWITCH]: 'Inferred switch',
  [DeviceKind.MOBILE]: 'Mobile',
  [DeviceKind.HYPERVISOR]: 'Hypervisor',
};
export const deviceKindLabel = (k: DeviceKind): string => KIND_LABEL[k] ?? `Kind ${k}`;

const ZONE_LABEL: Record<number, string> = { 0: 'Unclassified', 1: 'IT', 2: 'OT', 3: 'DMZ', 4: 'Guest' };
export const zoneKindLabel = (k: ZoneKind): string => ZONE_LABEL[k] ?? `Kind ${k}`;

const SOURCE_LABEL: Partial<Record<Source, string>> = {
  [Source.NMAP]: 'nmap',
  [Source.SNMP]: 'SNMP',
  [Source.LLDP]: 'LLDP',
  [Source.CDP]: 'CDP',
  [Source.MAC_TABLE]: 'MAC table',
  [Source.ARP]: 'ARP',
  [Source.FLOW]: 'Flow export',
  [Source.ZEEK]: 'Zeek',
  [Source.AGENT]: 'Agent',
  [Source.IMPORT]: 'Import',
  [Source.MANUAL]: 'Manual',
  [Source.DNS_LOG]: 'DNS log',
  [Source.FIREWALL_LOG]: 'Firewall log',
  [Source.VPN_LOG]: 'VPN log',
};
export const sourceLabel = (s: Source): string => SOURCE_LABEL[s] ?? 'Unknown';

const CLASS_LABEL: Record<number, string> = {
  0: 'Unclassified',
  1: 'Internal',
  2: 'Internet',
  3: 'Third party',
};
export const flowClassLabel = (c: FlowClass): string => CLASS_LABEL[c] ?? `Class ${c}`;

const TRANSPORT_LABEL: Record<number, string> = { 0: '', 1: 'TCP', 2: 'UDP', 3: 'ICMP', 4: 'other' };
export const transportLabel = (t: Transport): string => TRANSPORT_LABEL[t] ?? '';

/** "modbus · TCP/502" */
export function protoPortLabel(appProto: string, transport: Transport, port: number): string {
  const tp = `${transportLabel(transport)}${port ? `/${port}` : ''}`;
  return appProto ? (tp ? `${appProto} · ${tp}` : appProto) : tp || '—';
}

const LINK_LABEL: Record<number, string> = {
  0: 'Unknown',
  1: 'LLDP',
  2: 'CDP',
  3: 'MAC table',
  4: 'Manual',
  5: 'Inferred',
};
export const linkKindLabel = (k: LinkKind): string => LINK_LABEL[k] ?? `Kind ${k}`;

const IDENT_LABEL: Record<number, string> = {
  0: 'Unknown',
  1: 'Agent ID',
  2: 'Serial',
  3: 'MAC',
  4: 'FQDN',
  5: 'Hostname',
  6: 'IP',
};
export const identifierKindLabel = (k: IdentifierKind): string => IDENT_LABEL[k] ?? `Kind ${k}`;
export const identifierStrength = (k: IdentifierKind): 'strong' | 'good' | 'weak' =>
  k === IdentifierKind.AGENT_ID || k === IdentifierKind.SERIAL
    ? 'strong'
    : k === IdentifierKind.MAC
      ? 'good'
      : 'weak';

const MODE_LABEL: Record<number, string> = {
  0: 'unknown',
  1: 'netgear',
  2: 'flow',
  3: 'scan',
  4: 'sensor',
  5: 'agent',
  6: 'import',
};
export const collectorModeLabel = (m: CollectorMode): string => MODE_LABEL[m] ?? String(m);

const JOB_KIND_LABEL: Record<number, string> = {
  0: 'Unknown',
  1: 'nmap scan',
  2: 'SNMP walk',
  3: 'Host inventory',
};
export const jobKindLabel = (k: JobKind): string => JOB_KIND_LABEL[k] ?? String(k);

const JOB_STATUS_LABEL: Record<number, string> = {
  0: 'Unknown',
  1: 'Pending',
  2: 'Running',
  3: 'Succeeded',
  4: 'Failed',
  5: 'Rejected',
};
export const jobStatusLabel = (s: JobStatus): string => JOB_STATUS_LABEL[s] ?? String(s);
