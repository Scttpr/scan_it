/** The filter language's vocabulary. The server is authoritative; this drives highlighting and autocomplete. */
export interface KeyInfo {
  key: string;
  scope: 'device' | 'flow';
  hint: string;
  /** Static values offered by autocomplete. Dynamic ones come from loaded data. */
  values?: readonly string[];
  /** The server refuses the key below this role (viewers). */
  minRole?: 'operator';
}

/**
 * Example values for keys whose values are not static (and may not be loaded yet), shown
 * next to the key when the empty filter is focused.
 */
export const KEY_EXAMPLES: Readonly<Record<string, string>> = {
  zone: 'ot, office',
  vendor: 'siemens',
  model: 'S7-1500*',
  os: 'windows*',
  ip: '10.20.0.0/24',
  mac: '00:1b:1b*',
  name: 'plc-*',
  speaks: 's7comm',
  software: 'openssh',
  proto: 'modbus, https',
  port: '502',
  country: 'cn',
  asn: '8075',
  domain: '*.example.com',
  process: 'java',
  account: 'vendor-x',
};

export const DEVICE_KINDS = [
  'server',
  'workstation',
  'switch',
  'router',
  'firewall',
  'access_point',
  'printer',
  'iot',
  'plc',
  'hmi',
  'rtu',
  'engineering_station',
  'historian',
  'virtual_ip',
  'unknown_switch',
  'mobile',
  'hypervisor',
] as const;

export const SOURCES = [
  'nmap',
  'snmp',
  'lldp',
  'cdp',
  'mac_table',
  'arp',
  'flow',
  'zeek',
  'agent',
  'import',
  'manual',
  'dns_log',
  'firewall_log',
  'vpn_log',
] as const;

export const FILTER_KEYS: readonly KeyInfo[] = [
  { key: 'zone', scope: 'device', hint: 'zone name or kind (it, ot, dmz, guest); none = no zone' },
  { key: 'kind', scope: 'device', hint: 'device kind', values: DEVICE_KINDS },
  { key: 'vendor', scope: 'device', hint: 'manufacturer (whole value; use prefix* for a prefix)' },
  { key: 'model', scope: 'device', hint: 'model' },
  { key: 'os', scope: 'device', hint: 'operating system' },
  { key: 'ip', scope: 'device', hint: 'address or CIDR, e.g. 10.20.0.0/24' },
  { key: 'mac', scope: 'device', hint: 'MAC address or prefix*' },
  { key: 'name', scope: 'device', hint: 'display name, prefix* allowed' },
  { key: 'source', scope: 'device', hint: 'what observed it', values: SOURCES },
  { key: 'provisional', scope: 'device', hint: 'only weak identifiers known', values: ['true', 'false'] },
  { key: 'device', scope: 'device', hint: 'one device by its id (everything it takes part in)' },
  { key: 'speaks', scope: 'device', hint: 'devices taking part in a conversation with this protocol' },
  { key: 'software', scope: 'device', hint: 'installed software product (host agent)' },
  {
    key: 'seen',
    scope: 'device',
    hint: 'last seen, e.g. <7d or >30d',
    values: ['<1h', '<24h', '<7d', '>7d', '>30d'],
  },
  { key: 'proto', scope: 'flow', hint: 'application protocol or tcp/udp/icmp' },
  { key: 'port', scope: 'flow', hint: 'destination port' },
  { key: 'class', scope: 'flow', hint: 'flow class', values: ['internal', 'internet', 'third_party'] },
  { key: 'external', scope: 'flow', hint: 'destination outside all zones', values: ['true', 'false'] },
  { key: 'country', scope: 'flow', hint: 'destination country (ISO code)' },
  { key: 'asn', scope: 'flow', hint: 'destination AS number' },
  {
    key: 'domain',
    scope: 'flow',
    hint: 'destination domain; *.example.com or prefix* allowed (operators and admins)',
    minRole: 'operator',
  },
  { key: 'endpoint', scope: 'flow', hint: 'conversations with one external endpoint, by its id' },
  { key: 'process', scope: 'flow', hint: 'program at either end (host agent), e.g. process:java' },
  {
    key: 'tool',
    scope: 'flow',
    hint: 'remote-access tool of a third-party path (operators and admins)',
    values: ['teamviewer', 'anydesk', 'ipsec', 'openvpn', 'rdp', 'rdp-gateway', 'ssh'],
    minRole: 'operator',
  },
  {
    key: 'account',
    scope: 'flow',
    hint: 'remote-access account or vendor name (operators and admins)',
    minRole: 'operator',
  },
];

export const KEY_BY_NAME: ReadonlyMap<string, KeyInfo> = new Map(FILTER_KEYS.map((k) => [k.key, k]));

export const EXAMPLE_QUERIES: ReadonlyArray<{ query: string; label: string }> = [
  { query: 'zone:ot kind:plc', label: 'All PLCs in OT zones' },
  { query: 'zone:ot external:true', label: 'What reaches the outside from OT' },
  { query: 'class:third_party', label: 'Third-party maintenance paths' },
  { query: 'proto:modbus,s7comm,enip', label: 'Industrial protocol conversations' },
  { query: 'provisional:true seen:<24h', label: 'Unknown devices seen today' },
  { query: 'kind:switch,router,firewall', label: 'Network equipment' },
  { query: '!zone:ot class:internet !country:fr', label: 'IT traffic to foreign destinations' },
];

/** Industrial questions, offered on empty states and in the query bar. */
export const OT_EXAMPLE_QUERIES: ReadonlyArray<{ query: string; label: string }> = [
  { query: 'kind:plc', label: 'What talks to PLCs' },
  { query: 'zone:ot class:internet', label: 'What reaches the internet from OT zones' },
  { query: 'class:third_party', label: 'Vendor access paths' },
  { query: 'speaks:s7comm', label: 'Devices speaking s7comm' },
];
