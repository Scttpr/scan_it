/**
 * Deterministic demo dataset for the mock transport. Everything derives from a seeded
 * PRNG and the `now` passed in, so two builds with the same `now` are identical.
 */
import { create } from '@bufbuild/protobuf';

import {
  CollectorMode,
  ComponentStatusSchema,
  JobKind,
  JobSchema,
  JobStatus,
} from '@/gen/scanit/v1/collector_pb';
import {
  DeviceKind,
  FlowClass,
  IdentifierKind,
  IdentifierSchema,
  LinkKind,
  RemoteAccessEvidence,
  Source,
  Transport,
  ZoneKind,
} from '@/gen/scanit/v1/model_pb';
import type {
  MergeCandidate,
  QuarantinedSighting,
  Collector,
  Conversation,
  DeviceSummary,
  ExternalEndpoint,
  JobRecord,
  PhysicalLink,
  Site,
  Zone,
} from '@/gen/scanit/v1/query_pb';
import {
  MergeCandidateSchema,
  FactSchema,
  QuarantinedSightingSchema,
  CollectorSchema,
  ConversationSchema,
  DeviceSummarySchema,
  ExternalEndpointSchema,
  JobRecordSchema,
  PhysicalLinkSchema,
  SiteSchema,
  ZoneSchema,
} from '@/gen/scanit/v1/query_pb';
import { msToTs } from '@/lib/format';

export interface Dataset {
  now: number;
  sites: Site[];
  zones: Zone[];
  devices: DeviceSummary[];
  externals: ExternalEndpoint[];
  links: PhysicalLink[];
  conversations: Conversation[];
  collectors: Collector[];
  jobs: JobRecord[];
  /** Conversation id -> destination domains / processes, for GetConversation. */
  convMeta: Map<string, { domains: string[]; srcProc: string[]; dstProc: string[] }>;
  candidates: MergeCandidate[];
  quarantine: QuarantinedSighting[];
  /** Large synthetic sites are generated on first use so start-up stays fast. */
  ensureSite(siteId: string): void;
}

export function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export function hashString(s: string): number {
  let h = 2166136261;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}

const H = 3600_000;
const D = 24 * H;

interface ExtSpec {
  org: string;
  asn: number;
  country: string;
  category: string;
  domains: string[];
  net: string;
}

const EXTERNALS: ExtSpec[] = [
  {
    org: 'Microsoft Corporation',
    asn: 8075,
    country: 'US',
    category: 'cloud',
    net: '52.96',
    domains: [
      'outlook.office365.com',
      'login.microsoftonline.com',
      'teams.microsoft.com',
      'graph.microsoft.com',
      'sharepoint.com',
    ],
  },
  {
    org: 'Microsoft Corporation',
    asn: 8075,
    country: 'IE',
    category: 'update',
    net: '13.107',
    domains: ['update.microsoft.com', 'download.windowsupdate.com', 'ctldl.windowsupdate.com'],
  },
  {
    org: 'Google LLC',
    asn: 15169,
    country: 'US',
    category: 'cloud',
    net: '142.250',
    domains: ['www.google.com', 'dns.google', 'fonts.gstatic.com', 'mail.google.com'],
  },
  {
    org: 'Amazon.com, Inc.',
    asn: 16509,
    country: 'DE',
    category: 'cloud',
    net: '3.120',
    domains: [
      's3.eu-central-1.amazonaws.com',
      'ec2.eu-central-1.amazonaws.com',
      'erp-saas.example-cloud.com',
    ],
  },
  {
    org: 'Cloudflare, Inc.',
    asn: 13335,
    country: 'US',
    category: 'cdn',
    net: '104.16',
    domains: ['cdnjs.cloudflare.com', 'one.one.one.one', 'registry.npmjs.org'],
  },
  {
    org: 'Akamai Technologies',
    asn: 20940,
    country: 'NL',
    category: 'cdn',
    net: '23.50',
    domains: ['a248.e.akamai.net', 'static.adobe.com'],
  },
  {
    org: 'OVH SAS',
    asn: 16276,
    country: 'FR',
    category: 'hosting',
    net: '51.75',
    domains: ['intranet-partner.example.fr', 'backup.example-hosting.fr'],
  },
  {
    org: 'Canonical Group',
    asn: 41231,
    country: 'GB',
    category: 'update',
    net: '185.125',
    domains: ['archive.ubuntu.com', 'security.ubuntu.com', 'ntp.ubuntu.com'],
  },
  {
    org: 'GitHub, Inc.',
    asn: 36459,
    country: 'US',
    category: 'cloud',
    net: '140.82',
    domains: ['github.com', 'api.github.com'],
  },
  {
    org: 'Slack Technologies',
    asn: 16509,
    country: 'US',
    category: 'cloud',
    net: '3.33',
    domains: ['slack.com', 'wss-primary.slack.com'],
  },
  {
    org: 'Zoom Video Communications',
    asn: 30103,
    country: 'US',
    category: 'cloud',
    net: '170.114',
    domains: ['zoom.us', 'eu01web.zoom.us'],
  },
  {
    org: 'Apple Inc.',
    asn: 714,
    country: 'US',
    category: 'cloud',
    net: '17.253',
    domains: ['icloud.com', 'push.apple.com', 'captive.apple.com'],
  },
  {
    org: 'NTP Pool Project',
    asn: 3215,
    country: 'FR',
    category: 'time',
    net: '162.159',
    domains: ['0.fr.pool.ntp.org', '1.fr.pool.ntp.org'],
  },
  {
    org: 'Orange S.A.',
    asn: 3215,
    country: 'FR',
    category: 'isp',
    net: '80.10',
    domains: ['smtp.orange.fr'],
  },
  {
    org: 'Hetzner Online GmbH',
    asn: 24940,
    country: 'DE',
    category: 'hosting',
    net: '95.216',
    domains: ['', 'files.example-supplier.de'],
  },
  {
    org: 'Alibaba (US) Technology',
    asn: 45102,
    country: 'CN',
    category: 'unknown',
    net: '47.74',
    domains: ['', 'iot-telemetry.example-cam.cn'],
  },
  { org: 'JSC Selectel', asn: 49505, country: 'RU', category: 'unknown', net: '5.188', domains: [''] },
  {
    org: 'DigitalOcean, LLC',
    asn: 14061,
    country: 'SG',
    category: 'unknown',
    net: '159.89',
    domains: ['', ''],
  },
];

const VENDOR_EXTERNALS: ExtSpec[] = [
  {
    org: 'Siemens AG',
    asn: 12643,
    country: 'DE',
    category: 'vendor',
    net: '146.254',
    domains: ['remoteservice.siemens.example', 'cRSP-gw.siemens.example'],
  },
  {
    org: 'TeamViewer Germany GmbH',
    asn: 43304,
    country: 'DE',
    category: 'remote_access',
    net: '188.172',
    domains: ['router7.teamviewer.com', 'master3.teamviewer.com'],
  },
  {
    org: 'Acme Automation Services',
    asn: 197540,
    country: 'FR',
    category: 'vendor',
    net: '91.134',
    domains: ['vpn.acme-automation.example'],
  },
];

const FIRST = [
  'amelie',
  'bruno',
  'chloe',
  'david',
  'emma',
  'farid',
  'gaelle',
  'hugo',
  'ines',
  'julien',
  'karim',
  'lea',
  'marc',
  'nadia',
  'olivier',
  'pauline',
  'quentin',
  'rosa',
  'samir',
  'tess',
];

export function buildDataset(now: number): Dataset {
  const rnd = mulberry32(0x5ca9_17);
  const pick = <T>(arr: readonly T[]): T => arr[Math.floor(rnd() * arr.length)]!;
  const ts = (ms: number) => msToTs(Math.floor(ms / 1000) * 1000);

  const sites: Site[] = [
    create(SiteSchema, { id: 'site-lyon', name: 'Plant Lyon' }),
    create(SiteSchema, { id: 'site-stress', name: 'Stress test (2,000 nodes)' }),
    create(SiteSchema, { id: 'site-20k', name: 'Stress test (20,000 nodes)' }),
    create(SiteSchema, { id: 'site-big', name: 'Big Plant (55 zones)' }),
  ];
  const zones: Zone[] = [];
  const devices: DeviceSummary[] = [];
  const externals: ExternalEndpoint[] = [];
  const links: PhysicalLink[] = [];
  const conversations: Conversation[] = [];
  const convMeta: Dataset['convMeta'] = new Map();

  const zone = (
    id: string,
    site: string,
    name: string,
    kind: ZoneKind,
    purdue: number,
    cidrs: string[],
    passive = false,
  ) => {
    const z = create(ZoneSchema, {
      id,
      siteId: site,
      name,
      kind,
      purdueLevel: purdue,
      cidrs,
      passiveOnly: passive,
      // Active scanning is opted in per subnet; passive-only zones never get any.
      policy: {
        $typeName: 'scanit.v1.ZonePolicy',
        allowedCidrs: passive || kind === ZoneKind.OT || kind === ZoneKind.GUEST ? [] : cidrs,
        deniedCidrs: [],
        maxPacketsPerSecond: passive ? 0 : 200,
        maxNmapTiming: 3,
        collectProcessArgs: false,
        collectUsernames: false,
        collectSnmpContact: kind === ZoneKind.IT,
        allowServiceDetection: kind === ZoneKind.IT && !id.includes('office'),
        allowOsDetection: false,
        collectDomains: false,
        collectAccessAccounts: false,
      },
    });
    zones.push(z);
    return z;
  };

  let macSeq = 0;
  const OUI: Record<string, string> = {
    Siemens: '00:1b:1b',
    'Rockwell Automation': '00:00:bc',
    Schneider: '00:80:f4',
    Cisco: '00:1e:49',
    Dell: 'd4:be:d9',
    HP: '3c:d9:2b',
    Lenovo: '54:ee:75',
    Apple: 'f0:18:98',
    Fortinet: '00:09:0f',
    Aruba: '94:b4:0f',
    Moxa: '00:90:e8',
    Axis: 'ac:cc:8e',
    Wago: '00:30:de',
    Phoenix: '00:a0:45',
    Beckhoff: '00:01:05',
    Samsung: '8c:79:f5',
    VMware: '00:50:56',
    Supermicro: 'ac:1f:6b',
    Brother: '00:1b:a9',
    Netgear: 'a0:04:60',
    Unknown: '02:00:5e',
  };
  const mac = (vendor: string) => {
    macSeq++;
    const oui = OUI[vendor] ?? OUI.Unknown!;
    const h = (n: number) => n.toString(16).padStart(2, '0');
    return `${oui}:${h((macSeq >> 16) & 255)}:${h((macSeq >> 8) & 255)}:${h(macSeq & 255)}`;
  };

  interface DevOpts {
    vendor?: string;
    model?: string;
    os?: string;
    provisional?: boolean;
    sources?: Source[];
    stale?: number; // ms since last seen
    noMac?: boolean;
    seenFromOutside?: boolean;
  }
  const device = (z: Zone, name: string, kind: DeviceKind, ip: string, o: DevOpts = {}): DeviceSummary => {
    const vendor = o.vendor ?? '';
    const d = create(DeviceSummarySchema, {
      id: `dev-${z.id}-${z.deviceCount + 1}`,
      siteId: z.siteId,
      zoneId: z.id,
      displayName: name,
      kind,
      vendor,
      model: o.model ?? '',
      os: o.os ?? '',
      primaryIp: ip,
      primaryMac: o.noMac ? '' : mac(vendor || 'Unknown'),
      provisional: o.provisional ?? false,
      firstSeen: ts(now - (20 + Math.floor(rnd() * 200)) * D),
      lastSeen: ts(now - (o.stale ?? Math.floor(rnd() * 50) * 60_000)),
      sources: o.sources ?? [Source.NMAP, Source.ARP],
      // No collector has authority over the guest network: its devices are only known as
      // the far end of conversations reported from elsewhere.
      seenFromOutside: o.seenFromOutside ?? z.id === 'zone-guest',
    });
    devices.push(d);
    z.deviceCount++;
    return d;
  };

  let linkSeq = 0;
  const link = (a: DeviceSummary, aIf: string, b: DeviceSummary, bIf: string, kind: LinkKind, vlan = 0) => {
    links.push(
      create(PhysicalLinkSchema, {
        id: `lnk-${++linkSeq}`,
        aDeviceId: a.id,
        aInterface: aIf,
        bDeviceId: b.id,
        bInterface: bIf,
        kind,
        vlan,
        lastSeen: ts(now - Math.floor(rnd() * 30) * 60_000),
      }),
    );
  };

  let convSeq = 0;
  interface ConvOpts {
    cls?: FlowClass;
    /** The external end initiated the conversation. */
    inbound?: boolean;
    transport?: Transport;
    scale?: number;
    sources?: Source[];
    domains?: string[];
    srcProc?: string;
    dstProc?: string;
    stale?: number;
    /** Industrial write (value change, program download) seen on this conversation. */
    writes?: boolean;
    /** Third-party context from the access log. */
    tool?: string;
    account?: string;
    /** Agent sightings only: no byte counters, `flows` counts the sightings. */
    sightingsOnly?: boolean;
    evidence?: RemoteAccessEvidence;
  }
  const conv = (
    src: DeviceSummary,
    dst: DeviceSummary | ExternalEndpoint,
    port: number,
    proto: string,
    o: ConvOpts = {},
  ) => {
    const isExt = dst.$typeName === 'scanit.v1.ExternalEndpoint';
    const scale = o.scale ?? 1;
    const out = Math.floor((2_000 + rnd() * 400_000) * scale * (0.2 + rnd() * rnd() * 20));
    const inn = Math.floor(out * (0.3 + rnd() * 6));
    const id = `cnv-${++convSeq}`;
    conversations.push(
      create(ConversationSchema, {
        id,
        srcDeviceId: src.id,
        dstDeviceId: isExt ? '' : dst.id,
        dstExternalId: isExt ? dst.id : '',
        flowClass: o.cls ?? (isExt ? FlowClass.INTERNET : FlowClass.INTERNAL),
        transport: o.transport ?? Transport.TCP,
        dstPort: port,
        bytesOut: BigInt(o.sightingsOnly ? 0 : out),
        bytesIn: BigInt(o.sightingsOnly ? 0 : inn),
        packets: BigInt(o.sightingsOnly ? 0 : Math.floor((out + inn) / 700) + 3),
        appProto: proto,
        flows: BigInt(1 + Math.floor(rnd() * 400 * scale)),
        firstSeen: ts(now - (2 + Math.floor(rnd() * 90)) * D),
        lastSeen: ts(now - (o.stale ?? Math.floor(rnd() * 55) * 60_000)),
        sources: o.sources ?? [Source.FLOW],
        inbound: isExt && !!o.inbound,
        // A passive sensor or an agent decodes the protocol; flow export only knows the port.
        appProtoDecoded:
          !!proto && (o.sources ?? [Source.FLOW]).some((x) => x === Source.ZEEK || x === Source.AGENT),
        // Every third flow-export-only conversation comes from a sampling exporter (sFlow).
        sampled: (o.sources ?? [Source.FLOW]).every((x) => x === Source.FLOW) && convSeq % 3 === 0,
        writesObserved: !!o.writes,
        remoteAccessTool: o.tool ?? '',
        remoteAccessAccount: o.account ?? '',
        // How the tool is known: an access log or the owning process establish it; a relay
        // domain or a port only hints at it.
        remoteAccessEvidence: !o.tool
          ? RemoteAccessEvidence.UNSPECIFIED
          : (o.evidence ??
            ((o.sources ?? [Source.FLOW]).some((x) => x === Source.VPN_LOG || x === Source.FIREWALL_LOG)
              ? RemoteAccessEvidence.LOG
              : o.srcProc
                ? RemoteAccessEvidence.PROCESS
                : RemoteAccessEvidence.PORT)),
        presenceOnly: !!o.sightingsOnly,
        srcProcesses: o.srcProc ? [o.srcProc] : [],
        dstProcesses: o.dstProc ? [o.dstProc] : [],
      }),
    );
    const domains = o.domains ?? (isExt && dst.domain ? [dst.domain] : []);
    convMeta.set(id, {
      domains,
      srcProc: o.srcProc ? [o.srcProc] : [],
      dstProc: o.dstProc ? [o.dstProc] : [],
    });
  };

  // ---- externals -----------------------------------------------------------------------
  let extSeq = 0;
  const mkExt = (s: ExtSpec, domain: string, i: number) => {
    const e = create(ExternalEndpointSchema, {
      id: `ext-${++extSeq}`,
      ip: `${s.net}.${(hashString(s.org + domain + i) % 250) + 1}.${(hashString(domain + s.net + i) % 250) + 2}`,
      domain,
      asn: s.asn,
      asOrg: s.org,
      country: s.country,
      category: s.category,
    });
    externals.push(e);
    return e;
  };
  const inet: ExternalEndpoint[] = [];
  const byOrg = new Map<string, ExternalEndpoint[]>();
  for (const s of EXTERNALS)
    s.domains.forEach((d, i) => {
      const e = mkExt(s, d, i);
      inet.push(e);
      byOrg.set(s.org, [...(byOrg.get(s.org) ?? []), e]);
    });
  const [siemensRs, siemensGw] = VENDOR_EXTERNALS[0]!.domains.map((d, i) =>
    mkExt(VENDOR_EXTERNALS[0]!, d, i),
  ) as [ExternalEndpoint, ExternalEndpoint];
  const [tv1, tv2] = VENDOR_EXTERNALS[1]!.domains.map((d, i) => mkExt(VENDOR_EXTERNALS[1]!, d, i)) as [
    ExternalEndpoint,
    ExternalEndpoint,
  ];
  const acmeVpn = mkExt(VENDOR_EXTERNALS[2]!, VENDOR_EXTERNALS[2]!.domains[0]!, 0);
  const ext = (org: string) => pick(byOrg.get(org)!);
  const updates = byOrg.get('Microsoft Corporation')!.filter((e) => e.category === 'update');
  const office365 = byOrg.get('Microsoft Corporation')!.filter((e) => e.category === 'cloud');

  // ---- Plant Lyon ----------------------------------------------------------------------
  const S = 'site-lyon';
  const zOffice = zone('zone-office', S, 'office', ZoneKind.IT, -1, ['10.10.0.0/22']);
  const zServers = zone('zone-servers', S, 'servers', ZoneKind.IT, -1, ['10.20.0.0/24']);
  const zDmz = zone('zone-dmz', S, 'dmz', ZoneKind.DMZ, -1, ['172.16.10.0/24']);
  const zGuest = zone('zone-guest', S, 'guest-wifi', ZoneKind.GUEST, -1, ['192.168.50.0/24']);
  const zSup = zone('zone-ot-sup', S, 'ot-supervision', ZoneKind.OT, 3, ['10.100.0.0/24']);
  const zCell1 = zone('zone-ot-cell1', S, 'ot-cell-1', ZoneKind.OT, 1, ['192.168.10.0/24'], true);
  const zCell2 = zone('zone-ot-cell2', S, 'ot-cell-2', ZoneKind.OT, 1, ['192.168.10.0/24'], true);

  const NET = [Source.SNMP, Source.LLDP, Source.NMAP];
  const AGENT = [Source.AGENT, Source.NMAP, Source.ARP, Source.FLOW];

  // Core network (lives in the server zone)
  const fw = device(zDmz, 'fw-edge-01', DeviceKind.FIREWALL, '172.16.10.1', {
    vendor: 'Fortinet',
    model: 'FortiGate 100F',
    os: 'FortiOS 7.4.5',
    sources: [...NET, Source.FIREWALL_LOG],
  });
  const rtr = device(zServers, 'rtr-core-01', DeviceKind.ROUTER, '10.20.0.1', {
    vendor: 'Cisco',
    model: 'ISR 4331',
    os: 'IOS XE 17.9',
    sources: NET,
  });
  const swCore = device(zServers, 'sw-core-01', DeviceKind.SWITCH, '10.20.0.2', {
    vendor: 'Cisco',
    model: 'Catalyst 9300-48P',
    os: 'IOS XE 17.9',
    sources: NET,
  });
  const swSrv = device(zServers, 'sw-srv-01', DeviceKind.SWITCH, '10.20.0.3', {
    vendor: 'Cisco',
    model: 'Catalyst 9200-24T',
    os: 'IOS XE 17.6',
    sources: NET,
  });
  link(fw, 'port1', rtr, 'Gi0/0/0', LinkKind.LLDP);
  link(rtr, 'Gi0/0/1', swCore, 'Te1/1/1', LinkKind.CDP);
  link(swCore, 'Te1/1/2', swSrv, 'Te1/1/1', LinkKind.LLDP);

  // Servers
  const srv = (name: string, ip: number, os: string, o: DevOpts = {}) =>
    device(zServers, name, DeviceKind.SERVER, `10.20.0.${ip}`, {
      vendor: 'Dell',
      model: 'PowerEdge R650',
      os,
      sources: AGENT,
      ...o,
    });
  const dc1 = srv('dc-01', 10, 'Windows Server 2022');
  const dc2 = srv('dc-02', 11, 'Windows Server 2022');
  const file = srv('fs-01', 12, 'Windows Server 2019');
  const erp = srv('erp-app-01', 13, 'Ubuntu 24.04 LTS');
  const erpDb = srv('erp-db-01', 14, 'Ubuntu 24.04 LTS');
  const mes = srv('mes-01', 15, 'Windows Server 2019');
  const bkp = srv('backup-01', 16, 'Debian 12', { vendor: 'Supermicro', model: 'SSG-6049P' });
  const mon = srv('monitoring-01', 17, 'Debian 12', { vendor: 'VMware', model: 'Virtual Machine' });
  const wsus = srv('wsus-01', 18, 'Windows Server 2022', { vendor: 'VMware', model: 'Virtual Machine' });
  const print = srv('print-01', 19, 'Windows Server 2019', { vendor: 'VMware', model: 'Virtual Machine' });
  const git = srv('git-01', 20, 'Ubuntu 22.04 LTS', { vendor: 'VMware', model: 'Virtual Machine' });
  const hv = [1, 2, 3].map((i) =>
    device(zServers, `esx-0${i}`, DeviceKind.HYPERVISOR, `10.20.0.${30 + i}`, {
      vendor: 'Dell',
      model: 'PowerEdge R750',
      os: 'VMware ESXi 8.0',
      sources: [Source.SNMP, Source.NMAP],
    }),
  );
  const vip = device(zServers, 'erp-vip', DeviceKind.VIRTUAL_IP, '10.20.0.100', {
    sources: [Source.ARP, Source.FLOW],
    provisional: true,
    noMac: true,
  });
  const servers = [dc1, dc2, file, erp, erpDb, mes, bkp, mon, wsus, print, git];
  [...servers, ...hv].forEach((s, i) => link(swSrv, `Gi1/0/${i + 1}`, s, 'eth0', LinkKind.MAC_TABLE, 20));
  for (let i = 0; i < 6; i++)
    srv(
      `app-${String(i + 1).padStart(2, '0')}`,
      40 + i,
      pick(['Ubuntu 22.04 LTS', 'Debian 12', 'Windows Server 2022']),
      { vendor: 'VMware', model: 'Virtual Machine' },
    );

  // DMZ
  const dmzSw = device(zDmz, 'sw-dmz-01', DeviceKind.SWITCH, '172.16.10.2', {
    vendor: 'Cisco',
    model: 'Catalyst 2960X',
    os: 'IOS 15.2',
    sources: NET,
  });
  const proxy = device(zDmz, 'rproxy-01', DeviceKind.SERVER, '172.16.10.10', {
    vendor: 'VMware',
    model: 'Virtual Machine',
    os: 'Debian 12',
    sources: AGENT,
  });
  const vpn = device(zDmz, 'vpn-gw-01', DeviceKind.FIREWALL, '172.16.10.11', {
    vendor: 'Fortinet',
    model: 'FortiGate 60F',
    os: 'FortiOS 7.2.8',
    sources: [...NET, Source.VPN_LOG],
  });
  const jump = device(zDmz, 'jump-vendor-01', DeviceKind.SERVER, '172.16.10.12', {
    vendor: 'VMware',
    model: 'Virtual Machine',
    os: 'Windows Server 2022',
    sources: AGENT,
  });
  const mail = device(zDmz, 'mail-relay-01', DeviceKind.SERVER, '172.16.10.13', {
    vendor: 'VMware',
    model: 'Virtual Machine',
    os: 'Debian 12',
    sources: AGENT,
  });
  const histDmz = device(zDmz, 'historian-mirror', DeviceKind.HISTORIAN, '172.16.10.20', {
    vendor: 'Dell',
    model: 'PowerEdge R450',
    os: 'Windows Server 2019',
    sources: AGENT,
  });
  const webProxy = device(zDmz, 'webproxy-01', DeviceKind.SERVER, '172.16.10.14', {
    vendor: 'VMware',
    model: 'Virtual Machine',
    os: 'Debian 12',
    sources: AGENT,
  });
  link(fw, 'port3', dmzSw, 'Gi1/0/24', LinkKind.LLDP, 110);
  [proxy, vpn, jump, mail, histDmz, webProxy].forEach((d, i) =>
    link(dmzSw, `Gi1/0/${i + 1}`, d, 'eth0', LinkKind.MAC_TABLE, 110),
  );

  // Office: access switches, workstations, printers, APs
  const access = [1, 2, 3, 4].map((i) =>
    device(zOffice, `sw-acc-0${i}`, DeviceKind.SWITCH, `10.10.0.${i + 1}`, {
      vendor: i === 4 ? 'Netgear' : 'Cisco',
      model: i === 4 ? 'GS724T' : 'Catalyst 9200L-48P',
      os: i === 4 ? '' : 'IOS XE 17.6',
      sources: NET,
    }),
  );
  access.forEach((a, i) =>
    link(swCore, `Gi1/0/${i + 1}`, a, 'Te1/1/1', i === 3 ? LinkKind.MAC_TABLE : LinkKind.LLDP, 10),
  );
  const aps = [1, 2, 3, 4, 5].map((i) =>
    device(zOffice, `ap-floor${Math.ceil(i / 2)}-${i}`, DeviceKind.ACCESS_POINT, `10.10.0.${20 + i}`, {
      vendor: 'Aruba',
      model: 'AP-515',
      os: 'ArubaOS 8.10',
      sources: [Source.SNMP, Source.LLDP],
    }),
  );
  aps.forEach((ap, i) => link(access[i % 3]!, `Gi1/0/${40 + i}`, ap, 'eth0', LinkKind.LLDP, 10));
  const printers = [1, 2, 3, 4].map((i) =>
    device(zOffice, `prn-${['rd', 'hr', 'prod', 'lobby'][i - 1]}`, DeviceKind.PRINTER, `10.10.0.${40 + i}`, {
      vendor: i % 2 ? 'HP' : 'Brother',
      model: i % 2 ? 'LaserJet M507' : 'MFC-L8900CDW',
      sources: [Source.NMAP, Source.SNMP],
    }),
  );
  printers.forEach((p, i) => link(access[i]!, `Gi1/0/${46}`, p, '', LinkKind.MAC_TABLE, 10));
  const workstations: DeviceSummary[] = [];
  for (let i = 0; i < 132; i++) {
    const laptop = rnd() < 0.6;
    const macos = rnd() < 0.12;
    const vendor = macos ? 'Apple' : pick(['Dell', 'HP', 'Lenovo']);
    const name = `${laptop ? 'lt' : 'ws'}-${pick(FIRST)}-${String(i + 1).padStart(3, '0')}`;
    const agent = rnd() < 0.7;
    const w = device(
      zOffice,
      name,
      DeviceKind.WORKSTATION,
      `10.10.${1 + Math.floor(i / 250)}.${(i % 250) + 2}`,
      {
        vendor,
        model: macos
          ? 'MacBook Pro 14"'
          : vendor === 'Dell'
            ? laptop
              ? 'Latitude 7440'
              : 'OptiPlex 7010'
            : vendor === 'HP'
              ? laptop
                ? 'EliteBook 840 G10'
                : 'EliteDesk 800 G9'
              : laptop
                ? 'ThinkPad T14 Gen 4'
                : 'ThinkCentre M70q',
        os: macos ? 'macOS 15.1' : pick(['Windows 11 23H2', 'Windows 11 24H2', 'Windows 10 22H2']),
        sources: agent ? AGENT : [Source.NMAP, Source.ARP, Source.MAC_TABLE],
        stale: rnd() < 0.08 ? (3 + Math.floor(rnd() * 20)) * D : undefined,
      },
    );
    workstations.push(w);
    const sw = access[i % 4]!;
    if (laptop && rnd() < 0.3) link(aps[i % aps.length]!, 'wlan0', w, 'wlan0', LinkKind.MAC_TABLE, 10);
    else link(sw, `Gi1/0/${(i >> 2) + 1}`, w, laptop ? '' : 'eth0', LinkKind.MAC_TABLE, 10);
  }
  // A few unknown / provisional office devices
  for (let i = 0; i < 6; i++) {
    const u = device(zOffice, `10.10.3.${200 + i}`, DeviceKind.UNSPECIFIED, `10.10.3.${200 + i}`, {
      provisional: true,
      noMac: i % 2 === 0,
      sources: [Source.FLOW],
      stale: i === 0 ? 2 * H : undefined,
    });
    if (i % 2) link(access[3]!, `g${10 + i}`, u, '', LinkKind.MAC_TABLE, 10);
  }

  // Guest Wi-Fi
  const guests: DeviceSummary[] = [];
  for (let i = 0; i < 22; i++) {
    const g = device(
      zGuest,
      rnd() < 0.5 ? `192.168.50.${20 + i}` : `${pick(['iphone', 'galaxy', 'pixel', 'ipad'])}-${pick(FIRST)}`,
      rnd() < 0.8 ? DeviceKind.MOBILE : DeviceKind.IOT,
      `192.168.50.${20 + i}`,
      {
        vendor: pick(['Apple', 'Samsung', '']),
        provisional: rnd() < 0.7,
        sources: [Source.ARP, Source.FLOW],
        stale: rnd() < 0.3 ? Math.floor(rnd() * 5 * D) : undefined,
      },
    );
    guests.push(g);
    link(aps[i % aps.length]!, 'wlan1', g, '', LinkKind.MAC_TABLE, 50);
  }

  // OT supervision (Purdue level 3)
  const OTS = [Source.ZEEK, Source.NMAP, Source.ARP];
  const otFw = device(zSup, 'fw-ot-01', DeviceKind.FIREWALL, '10.100.0.1', {
    vendor: 'Fortinet',
    model: 'FortiGate Rugged 60F',
    os: 'FortiOS 7.2.8',
    sources: [...NET, Source.FIREWALL_LOG],
  });
  const otSw = device(zSup, 'sw-ot-core', DeviceKind.SWITCH, '10.100.0.2', {
    vendor: 'Cisco',
    model: 'IE-4010-16S12P',
    os: 'IOS 15.2',
    sources: NET,
  });
  const hist = device(zSup, 'historian-01', DeviceKind.HISTORIAN, '10.100.0.10', {
    vendor: 'Dell',
    model: 'PowerEdge R650',
    os: 'Windows Server 2019',
    sources: [Source.AGENT, ...OTS],
  });
  const scada1 = device(zSup, 'scada-01', DeviceKind.SERVER, '10.100.0.11', {
    vendor: 'Dell',
    model: 'PowerEdge R450',
    os: 'Windows Server 2019',
    sources: [Source.AGENT, ...OTS],
  });
  const scada2 = device(zSup, 'scada-02', DeviceKind.SERVER, '10.100.0.12', {
    vendor: 'Dell',
    model: 'PowerEdge R450',
    os: 'Windows Server 2019',
    sources: [Source.AGENT, ...OTS],
  });
  const eng = device(zSup, 'eng-station-01', DeviceKind.ENGINEERING_STATION, '10.100.0.20', {
    vendor: 'Siemens',
    model: 'SIMATIC Field PG M6',
    os: 'Windows 10 LTSC 2021',
    sources: [Source.AGENT, ...OTS],
  });
  const opc = device(zSup, 'opc-gw-01', DeviceKind.SERVER, '10.100.0.13', {
    vendor: 'Siemens',
    model: 'SIMATIC IPC547',
    os: 'Windows Server 2016',
    sources: OTS,
  });
  const ntpOt = device(zSup, 'ntp-ot-01', DeviceKind.IOT, '10.100.0.5', {
    vendor: 'Moxa',
    model: 'TimeServer',
    sources: OTS,
  });
  const supOps = [1, 2, 3].map((i) =>
    device(zSup, `op-station-0${i}`, DeviceKind.HMI, `10.100.0.${30 + i}`, {
      vendor: 'Dell',
      model: 'OptiPlex 7010',
      os: 'Windows 10 LTSC 2021',
      sources: OTS,
    }),
  );
  link(swCore, 'Te1/1/4', otFw, 'wan1', LinkKind.LLDP, 100);
  link(otFw, 'internal1', otSw, 'Gi1/1', LinkKind.LLDP, 100);
  [hist, scada1, scada2, eng, opc, ntpOt, ...supOps].forEach((d, i) =>
    link(otSw, `Gi1/${i + 2}`, d, 'eth0', LinkKind.MAC_TABLE, 100),
  );

  // Two OT cells that reuse 192.168.10.0/24: same IPs, different devices.
  const cellPlcs: DeviceSummary[][] = [];
  const cellHmis: DeviceSummary[][] = [];
  [zCell1, zCell2].forEach((z, ci) => {
    const c = ci + 1;
    const siemens = ci === 0;
    const sw = device(z, `sw-cell${c}`, DeviceKind.SWITCH, '192.168.10.2', {
      vendor: siemens ? 'Siemens' : 'Moxa',
      model: siemens ? 'SCALANCE XC208' : 'EDS-408A',
      sources: [Source.SNMP, Source.LLDP],
    });
    link(otSw, `Gi1/${14 + c}`, sw, 'P8', LinkKind.LLDP, 200 + c);
    const plcs: DeviceSummary[] = [];
    for (let i = 0; i < 8; i++) {
      const p = device(
        z,
        `plc-c${c}-${String(i + 1).padStart(2, '0')}`,
        DeviceKind.PLC,
        `192.168.10.${10 + i}`,
        siemens
          ? {
              vendor: 'Siemens',
              model: i < 5 ? 'S7-1500 CPU 1515-2 PN' : 'S7-1200 CPU 1214C',
              os: i < 5 ? 'FW V2.9.4' : 'FW V4.5.2',
              sources: [Source.ZEEK, Source.LLDP],
            }
          : {
              vendor: i < 4 ? 'Rockwell Automation' : 'Schneider',
              model: i < 4 ? 'ControlLogix 1756-L83E' : 'Modicon M340',
              os: i < 4 ? 'FW 33.011' : 'FW 3.40',
              sources: [Source.ZEEK],
            },
      );
      plcs.push(p);
    }
    const hmis: DeviceSummary[] = [];
    for (let i = 0; i < 3; i++) {
      hmis.push(
        device(
          z,
          `hmi-c${c}-${i + 1}`,
          DeviceKind.HMI,
          `192.168.10.${30 + i}`,
          siemens
            ? {
                vendor: 'Siemens',
                model: 'SIMATIC HMI TP1500 Comfort',
                os: 'Windows CE 6.0',
                sources: [Source.ZEEK, Source.LLDP],
              }
            : {
                vendor: 'Rockwell Automation',
                model: 'PanelView Plus 7',
                os: 'Windows 10 IoT',
                sources: [Source.ZEEK],
              },
        ),
      );
    }
    const rtu = device(z, `rtu-c${c}-01`, DeviceKind.RTU, '192.168.10.40', {
      vendor: siemens ? 'Siemens' : 'Schneider',
      model: siemens ? 'SICAM A8000' : 'SCADAPack 474',
      sources: [Source.ZEEK],
    });
    const ios: DeviceSummary[] = [];
    for (let i = 0; i < 5; i++)
      ios.push(
        device(z, `io-c${c}-${i + 1}`, DeviceKind.IOT, `192.168.10.${50 + i}`, {
          vendor: pick(['Wago', 'Phoenix', 'Beckhoff']),
          model: pick(['750-362', 'AXL F BK PN', 'EK1100']),
          sources: [Source.ZEEK],
          provisional: rnd() < 0.3,
        }),
      );
    const cam = device(z, `cam-c${c}`, DeviceKind.IOT, '192.168.10.70', {
      vendor: 'Axis',
      model: 'P3265-LV',
      os: 'AXIS OS 11.8',
      sources: [Source.ZEEK, Source.ARP],
    });
    const unknown = device(z, '192.168.10.99', DeviceKind.UNSPECIFIED, '192.168.10.99', {
      provisional: true,
      noMac: ci === 1,
      sources: [Source.ZEEK],
      stale: ci === 0 ? 35 * 60_000 : 6 * H,
    });
    cellPlcs.push(plcs);
    cellHmis.push(hmis);

    if (siemens) {
      [...plcs, ...hmis, rtu].forEach((d, i) =>
        link(sw, `P${(i % 7) + 1}`, d, 'X1 P1', i < 8 ? LinkKind.LLDP : LinkKind.MAC_TABLE, 201),
      );
      [...ios, cam, unknown].forEach((d) => link(sw, 'P7', d, '', LinkKind.MAC_TABLE, 201));
    } else {
      // Unmanaged switch nobody documented: inferred from several MACs on one port.
      const ghost = device(z, 'unmanaged switch (inferred)', DeviceKind.UNKNOWN_SWITCH, '', {
        sources: [Source.MAC_TABLE],
        provisional: true,
        noMac: true,
      });
      link(sw, '5', ghost, '', LinkKind.INFERRED, 202);
      [...plcs.slice(0, 4), ...hmis, rtu].forEach((d, i) =>
        link(sw, String((i % 4) + 1), d, '', LinkKind.MAC_TABLE, 202),
      );
      [...plcs.slice(4), ...ios, cam, unknown].forEach((d) => link(ghost, '', d, '', LinkKind.INFERRED, 202));
      // 4G maintenance router plugged in by a vendor.
      const lte = device(z, 'lte-router-acme', DeviceKind.ROUTER, '192.168.10.254', {
        vendor: 'Moxa',
        model: 'OnCell G4302',
        sources: [Source.ZEEK, Source.ARP],
      });
      link(ghost, '', lte, '', LinkKind.INFERRED, 202);
      conv(lte, acmeVpn, 1194, 'openvpn', {
        tool: 'openvpn',
        account: 'acme-service',
        cls: FlowClass.THIRD_PARTY,
        transport: Transport.UDP,
        scale: 4,
        sources: [Source.ZEEK],
      });
      plcs.slice(0, 4).forEach((p) =>
        conv(lte, p, 44818, 'enip', {
          cls: FlowClass.THIRD_PARTY,
          sources: [Source.ZEEK],
          scale: 0.4,
          tool: 'openvpn',
          account: 'acme-service',
          writes: p === plcs[0],
        }),
      );
    }

    // Industrial conversations
    const Z = [Source.ZEEK];
    plcs.forEach((p, i) => {
      const proto = siemens
        ? (['s7comm', 102] as const)
        : i < 4
          ? (['enip', 44818] as const)
          : (['modbus', 502] as const);
      conv(hmis[i % 3]!, p, proto[1], proto[0], { sources: Z, scale: 3, writes: i % 3 === 0 });
      if (i % 2 === 0) conv(hmis[(i + 1) % 3]!, p, proto[1], proto[0], { sources: Z });
      conv(ci === 0 ? scada1 : scada2, p, proto[1], proto[0], {
        sources: [Source.ZEEK, Source.FLOW],
        scale: 5,
      });
      if (siemens || i < 4)
        conv(opc, p, siemens ? 4840 : 44818, siemens ? 'opcua' : 'enip', { sources: Z, scale: 2 });
      if (i < 3)
        conv(eng, p, proto[1], proto[0], {
          sources: Z,
          scale: 0.3,
          stale: (1 + i) * D,
          srcProc: siemens ? 'Siemens.Automation.Portal.exe' : 'Studio5000.exe',
        });
      if (i > 0 && i % 3 === 0)
        conv(p, plcs[i - 1]!, siemens ? 102 : 44818, siemens ? 's7comm' : 'enip', { sources: Z, scale: 0.5 });
    });
    conv(rtu, ci === 0 ? scada1 : scada2, 20000, 'dnp3', { sources: Z });
    ios.forEach((io, i) =>
      conv(plcs[i % plcs.length]!, io, siemens ? 34964 : 2222, siemens ? 'profinet' : 'enip', {
        sources: Z,
        transport: Transport.UDP,
        scale: 6,
      }),
    );
    [...plcs, ...hmis].forEach(
      (d, i) =>
        i % 2 === 0 && conv(d, ntpOt, 123, 'ntp', { transport: Transport.UDP, sources: Z, scale: 0.01 }),
    );
    conv(cam, scada1, 554, 'rtsp', { sources: Z, scale: 30 });
    conv(unknown, plcs[0]!, siemens ? 102 : 502, siemens ? 's7comm' : 'modbus', {
      sources: Z,
      scale: 0.05,
      stale: ci === 0 ? 40 * 60_000 : 6 * H,
    });
    if (ci === 0) {
      // Shadow remote-access tool on an HMI, and an HMI fetching Windows updates directly.
      conv(hmis[0]!, tv1, 5938, 'teamviewer', {
        cls: FlowClass.THIRD_PARTY,
        sources: Z,
        scale: 2,
        tool: 'teamviewer',
      });
      conv(hmis[0]!, tv2, 443, 'tls', {
        cls: FlowClass.THIRD_PARTY,
        sources: Z,
        scale: 0.2,
        tool: 'teamviewer',
      });
      conv(
        cam,
        externals.find((e) => e.domain === 'iot-telemetry.example-cam.cn')!,
        443,
        'tls',
        { sources: Z, scale: 0.4 },
      );
    } else {
      conv(hmis[1]!, updates[0]!, 443, 'tls', { sources: Z, scale: 8 });
      conv(hmis[1]!, updates[1]!, 80, 'http', { sources: Z, scale: 20 });
    }
  });

  // Supervision flows
  [scada1, scada2].forEach((s) => {
    conv(s, hist, 1433, 'mssql', {
      scale: 10,
      srcProc: 'WinCC.exe',
      dstProc: 'sqlservr.exe',
      sources: [Source.AGENT, Source.FLOW],
    });
    supOps.forEach((op) => conv(op, s, 3389, 'rdp', { scale: 4, sources: [Source.ZEEK] }));
    conv(s, dc1, 389, 'ldap', { scale: 0.2 });
  });
  conv(opc, hist, 4840, 'opcua', { scale: 8, sources: [Source.ZEEK] });
  conv(hist, histDmz, 5450, 'pi-replication', {
    scale: 20,
    srcProc: 'piarchss.exe',
    sources: [Source.AGENT, Source.FLOW, Source.FIREWALL_LOG],
  });
  conv(mes, histDmz, 443, 'https', { scale: 5 });
  conv(mes, scada1, 4840, 'opcua', { scale: 2, sources: [Source.FLOW, Source.FIREWALL_LOG] });
  conv(eng, file, 445, 'smb', { scale: 2 });
  conv(eng, wsus, 8530, 'http', { scale: 6 });
  conv(
    eng,
    inet.find((e) => e.domain === 'dns.google')!,
    53,
    'dns',
    { transport: Transport.UDP, scale: 0.02, sources: [Source.ZEEK] },
  );

  // Third-party path 1: Siemens remote service -> VPN gateway -> jump host -> engineering station -> cell 1 PLCs
  conv(vpn, siemensRs, 443, 'ipsec-nat-t', {
    tool: 'ipsec',
    account: 'siemens-rs-042',
    cls: FlowClass.THIRD_PARTY,
    inbound: true,
    scale: 12,
    sources: [Source.VPN_LOG, Source.FIREWALL_LOG],
    transport: Transport.UDP,
  });
  conv(vpn, siemensGw, 500, 'ike', {
    tool: 'ipsec',
    account: 'siemens-rs-042',
    cls: FlowClass.THIRD_PARTY,
    scale: 0.1,
    sources: [Source.VPN_LOG],
    transport: Transport.UDP,
  });
  conv(vpn, jump, 3389, 'rdp', {
    tool: 'ipsec',
    account: 'siemens-rs-042',
    cls: FlowClass.THIRD_PARTY,
    scale: 9,
    sources: [Source.VPN_LOG, Source.FLOW],
  });
  conv(jump, eng, 3389, 'rdp', {
    tool: 'rdp',
    account: 'siemens-rs-042',
    cls: FlowClass.THIRD_PARTY,
    scale: 8,
    sources: [Source.FLOW, Source.FIREWALL_LOG],
    srcProc: 'mstsc.exe',
    dstProc: 'svchost.exe',
  });
  cellPlcs[0]!.slice(0, 5).forEach((p) =>
    conv(eng, p, 102, 's7comm', {
      tool: 'ipsec',
      account: 'siemens-rs-042',
      writes: p === cellPlcs[0]![0] || p === cellPlcs[0]![2],
      cls: FlowClass.THIRD_PARTY,
      scale: 1.5,
      sources: [Source.ZEEK],
      srcProc: 'Siemens.Automation.Portal.exe',
      stale: 3 * H,
    }),
  );

  // Office flows
  workstations.forEach((w, i) => {
    const agent = w.sources.includes(Source.AGENT);
    // The host agent reports socket sightings without byte counters.
    if (agent)
      conv(w, erp, 8443, 'https', {
        sources: [Source.AGENT],
        sightingsOnly: true,
        srcProc: 'erp-client.exe',
        dstProc: 'java',
      });
    conv(w, i % 2 ? dc1 : dc2, 53, 'dns', { transport: Transport.UDP, scale: 0.05 });
    if (rnd() < 0.8) conv(w, i % 2 ? dc2 : dc1, 88, 'kerberos', { scale: 0.05 });
    if (rnd() < 0.7) conv(w, file, 445, 'smb', { scale: 12, srcProc: agent ? 'System' : undefined });
    if (rnd() < 0.45) conv(w, vip, 443, 'https', { scale: 3, srcProc: agent ? 'msedge.exe' : undefined });
    if (rnd() < 0.25) conv(w, print, 445, 'smb', { scale: 0.5 });
    if (rnd() < 0.2) conv(w, printers[i % 4]!, 9100, 'jetdirect', { scale: 2 });
    if (rnd() < 0.1) conv(w, git, 22, 'ssh', { scale: 3, srcProc: agent ? 'ssh' : undefined });
    if (w.os.startsWith('Windows')) conv(w, wsus, 8530, 'http', { scale: 4 });
    conv(w, pick(office365), 443, 'https', {
      scale: 6,
      srcProc: agent ? pick(['OUTLOOK.EXE', 'ms-teams.exe', 'msedge.exe']) : undefined,
    });
    const n = 1 + Math.floor(rnd() * 3);
    for (let k = 0; k < n; k++) {
      const e = pick(inet);
      conv(
        w,
        e,
        e.category === 'time' ? 123 : 443,
        e.category === 'time' ? 'ntp' : rnd() < 0.2 ? 'quic' : 'https',
        { transport: e.category === 'time' || rnd() < 0.15 ? Transport.UDP : Transport.TCP },
      );
    }
  });
  conv(vip, erp, 8443, 'https', { scale: 40 });
  conv(erp, erpDb, 5432, 'postgresql', { scale: 60, srcProc: 'java', dstProc: 'postgres' });
  conv(erp, ext('Amazon.com, Inc.'), 443, 'https', { scale: 5, srcProc: 'java' });
  conv(mes, erp, 8443, 'https', { scale: 4 });
  servers.forEach((s) => {
    if (s !== bkp) conv(bkp, s, 10050, 'backup', { scale: 80, stale: 9 * H });
    conv(mon, s, 161, 'snmp', { transport: Transport.UDP, scale: 0.3 });
    if (s.os.startsWith('Windows') && s !== wsus) conv(s, wsus, 8530, 'http', { scale: 3 });
    if (/Ubuntu|Debian/.test(s.os))
      conv(s, ext('Canonical Group'), 443, 'https', { scale: 2, srcProc: 'apt' });
    conv(s, dc1, 53, 'dns', { transport: Transport.UDP, scale: 0.05 });
  });
  [swCore, swSrv, rtr, fw, otSw, otFw, dmzSw, ...access].forEach((n) =>
    conv(mon, n, 161, 'snmp', { transport: Transport.UDP, scale: 0.4 }),
  );
  conv(wsus, updates[0]!, 443, 'https', { scale: 200, srcProc: 'svchost.exe' });
  conv(wsus, updates[1]!, 80, 'http', { scale: 300 });
  conv(dc1, ext('NTP Pool Project'), 123, 'ntp', { transport: Transport.UDP, scale: 0.01 });
  conv(
    dc1,
    inet.find((e) => e.domain === 'one.one.one.one')!,
    53,
    'dns',
    { transport: Transport.UDP, scale: 0.6 },
  );
  conv(
    dc2,
    inet.find((e) => e.domain === 'dns.google')!,
    53,
    'dns',
    { transport: Transport.UDP, scale: 0.6 },
  );
  conv(mail, office365[0]!, 25, 'smtp', { scale: 6, srcProc: 'postfix' });
  conv(
    mail,
    externals.find((e) => e.domain === 'smtp.orange.fr')!,
    587,
    'smtp',
    { scale: 1 },
  );
  conv(proxy, erp, 8443, 'https', { scale: 15, srcProc: 'nginx' });
  conv(webProxy, ext('Cloudflare, Inc.'), 443, 'https', { scale: 30, srcProc: 'squid' });
  conv(webProxy, ext('Akamai Technologies'), 443, 'https', { scale: 25, srcProc: 'squid' });
  conv(
    bkp,
    externals.find((e) => e.domain === 'backup.example-hosting.fr')!,
    443,
    'https',
    { scale: 500, srcProc: 'restic', stale: 7 * H },
  );
  conv(git, ext('GitHub, Inc.'), 443, 'https', { scale: 8 });
  conv(
    workstations[7]!,
    externals.find((e) => e.asOrg === 'JSC Selectel')!,
    8443,
    'tls',
    { scale: 0.3 },
  );
  conv(
    workstations[19]!,
    externals.find((e) => e.asOrg === 'DigitalOcean, LLC')!,
    22,
    'ssh',
    { scale: 0.8 },
  );
  guests.forEach((g) => {
    const n = 1 + Math.floor(rnd() * 3);
    for (let k = 0; k < n; k++)
      conv(g, pick(inet), 443, rnd() < 0.3 ? 'quic' : 'https', {
        transport: rnd() < 0.3 ? Transport.UDP : Transport.TCP,
      });
  });

  // ---- Synthetic sites for performance work ------------------------------------------
  type ZoneSpec = { name: string; kind: ZoneKind; purdue: number };
  /** Synthetic site: `zoneCount` generated zones, or the named ones of `specs`. */
  const synth = (site: string, prefix: string, zoneCount: number, perZone: number, specs?: ZoneSpec[]) => {
    const KINDS = [
      ZoneKind.IT,
      ZoneKind.IT,
      ZoneKind.DMZ,
      ZoneKind.OT,
      ZoneKind.OT,
      ZoneKind.IT,
      ZoneKind.OT,
      ZoneKind.IT,
      ZoneKind.OT,
      ZoneKind.GUEST,
    ];
    const zs: Zone[] = [];
    for (let i = 0; i < (specs?.length ?? zoneCount); i++) {
      const spec = specs?.[i];
      const kind = spec?.kind ?? KINDS[i % KINDS.length]!;
      zs.push(
        zone(
          `zone-${prefix}${i}`,
          site,
          spec?.name ?? `${['it', 'ot', 'dmz', 'guest'][kind - 1]}-${String(i + 1).padStart(2, '0')}`,
          kind,
          spec?.purdue ?? (kind === ZoneKind.OT ? (i % 3) + 1 : -1),
          [`10.${50 + (i % 200)}.0.0/16`],
          kind === ZoneKind.OT,
        ),
      );
    }
    const all: DeviceSummary[][] = zs.map((z, zi) => {
      const list: DeviceSummary[] = [];
      const sw = device(z, `sw-${z.name}`, DeviceKind.SWITCH, `10.${50 + (zi % 200)}.0.1`, {
        vendor: 'Cisco',
        sources: NET,
      });
      list.push(sw);
      for (let i = 0; i < perZone - 1; i++) {
        const kind =
          z.kind === ZoneKind.OT
            ? pick([DeviceKind.PLC, DeviceKind.PLC, DeviceKind.HMI, DeviceKind.IOT, DeviceKind.RTU])
            : z.kind === ZoneKind.DMZ
              ? DeviceKind.SERVER
              : pick([
                  DeviceKind.WORKSTATION,
                  DeviceKind.WORKSTATION,
                  DeviceKind.WORKSTATION,
                  DeviceKind.SERVER,
                  DeviceKind.PRINTER,
                ]);
        const d = device(
          z,
          `${z.name}-n${String(i + 1).padStart(3, '0')}`,
          kind,
          `10.${50 + (zi % 200)}.${Math.floor(i / 250)}.${(i % 250) + 2}`,
          {
            vendor: pick(['Dell', 'HP', 'Siemens', 'Cisco']),
          },
        );
        list.push(d);
        link(sw, `Gi1/0/${i + 1}`, d, '', LinkKind.MAC_TABLE);
      }
      return list;
    });
    for (let zi = 1; zi < all.length; zi++)
      link(all[0]![0]!, `Te1/${zi}`, all[zi]![0]!, 'Te1/1', LinkKind.LLDP);
    all.forEach((list, zi) => {
      for (let i = 1; i < list.length; i++) {
        const local = perZone > 200 ? 2 : 3;
        for (let k = 0; k < local; k++)
          conv(
            list[i]!,
            list[1 + Math.floor(rnd() * (perZone - 1))]!,
            pick([443, 445, 502, 102, 53]),
            pick(['https', 'smb', 'modbus', 's7comm', 'dns']),
          );
        if (rnd() < 0.6)
          conv(
            list[i]!,
            all[Math.floor(rnd() * Math.min(10, all.length))]![1 + Math.floor(rnd() * 20)]!,
            443,
            'https',
          );
        if (zs[zi]!.kind !== ZoneKind.OT && rnd() < 0.5) conv(list[i]!, pick(inet), 443, 'https');
      }
    });
    return all;
  };
  synth('site-stress', 's', 20, 100);
  // Hostile names, as a scanned device could report them: they must only ever render as text
  // (panels, tables, tooltips, palette, exports, tab title). Three devices are renamed so the
  // site keeps its 2,000 devices.
  {
    const list = devices.filter((d) => d.zoneId === 'zone-s0' && d.kind !== DeviceKind.SWITCH).slice(0, 3);
    [HOSTILE_NAMES.markup, HOSTILE_NAMES.script, HOSTILE_NAMES.long].forEach((n, i) => {
      const d = list[i];
      if (!d) return;
      d.displayName = n;
      d.vendor = n.slice(0, 80);
    });
    const first = conversations.find((c) => c.srcDeviceId === list[0]?.id);
    if (first) first.appProto = '<b>proto</b>';
  }
  /**
   * Big Plant: 49 office buildings named office-b001 … office-b049 next to the plant's own
   * zones, about 10,000 devices, and devices without a zone: the case zone grouping is for.
   */
  const bigPlant = () => {
    const specs: ZoneSpec[] = [
      { name: 'office', kind: ZoneKind.IT, purdue: 4 },
      { name: 'servers', kind: ZoneKind.IT, purdue: 4 },
      { name: 'dmz', kind: ZoneKind.DMZ, purdue: 3 },
      { name: 'remote-access', kind: ZoneKind.DMZ, purdue: 3 },
      { name: 'scada', kind: ZoneKind.OT, purdue: 2 },
      { name: 'cell-a', kind: ZoneKind.OT, purdue: 1 },
      { name: 'cell-b', kind: ZoneKind.OT, purdue: 1 },
      ...Array.from({ length: 49 }, (_, i) => ({
        name: `office-b${String(i + 1).padStart(3, '0')}`,
        kind: ZoneKind.IT,
        purdue: 4,
      })),
    ];
    const all = synth('site-big', 'b', 0, 180, specs);
    for (let i = 0; i < 12; i++) {
      const d = create(DeviceSummarySchema, {
        id: `dev-big-unzoned-${i + 1}`,
        siteId: 'site-big',
        zoneId: '',
        displayName: `10.200.0.${10 + i}`,
        kind: i % 3 ? DeviceKind.UNSPECIFIED : DeviceKind.WORKSTATION,
        primaryIp: `10.200.0.${10 + i}`,
        provisional: true,
        firstSeen: ts(now - 3 * H),
        lastSeen: ts(now - 15 * 60_000),
        sources: [Source.ZEEK],
      });
      devices.push(d);
      conv(d, all[1]![1 + i]!, 445, 'smb');
    }
  };
  const lazySites = new Map<string, () => void>([
    ['site-20k', () => synth('site-20k', 'h', 40, 500)],
    ['site-big', bigPlant],
  ]);
  const ensureSite = (siteId: string) => {
    const build = lazySites.get(siteId);
    if (build) {
      lazySites.delete(siteId);
      build();
    }
  };

  // ---- identity review queue -----------------------------------------------------------
  const byName = (n: string) => devices.find((d) => d.siteId === S && d.displayName === n)!;
  const candidate = (
    id: string,
    a: DeviceSummary,
    b: DeviceSummary,
    reason: string,
    shared: Array<[IdentifierKind, string]>,
    ago: number,
  ) =>
    create(MergeCandidateSchema, {
      id,
      deviceA: a,
      deviceB: b,
      reason,
      sharedIdentifiers: shared.map(([kind, value]) => create(IdentifierSchema, { kind, value })),
      createdAt: ts(now - ago),
    });
  const candidates: MergeCandidate[] = [
    candidate(
      'mc-1',
      byName('erp-vip'),
      erp,
      'ip conflict: the same address answered with two MAC addresses',
      [[IdentifierKind.IP, '10.20.0.100']],
      3 * H,
    ),
    candidate(
      'mc-2',
      workstations[3]!,
      workstations[4]!,
      'shared hostname after a re-image',
      [[IdentifierKind.HOSTNAME, workstations[3]!.displayName]],
      26 * H,
    ),
    candidate(
      'mc-3',
      byName('192.168.10.99'),
      cellPlcs[0]![0]!,
      'same MAC prefix and switch port',
      [[IdentifierKind.MAC, '00:1b:1b:00:00:d6']],
      2 * D,
    ),
  ];

  // ---- collectors and jobs -------------------------------------------------------------
  /**
   * A long-running part's health as the collector last reported it. `since` is optional on
   * the wire (the real server drops it when the collector did not send a valid one).
   */
  const comp = (
    name: string,
    healthy: boolean,
    detail: string,
    sinceAgo: number | undefined,
    observations: number,
  ) =>
    create(ComponentStatusSchema, {
      name,
      healthy,
      detail,
      since: sinceAgo === undefined ? undefined : ts(now - sinceAgo),
      observations: BigInt(observations),
    });
  const collector = (
    id: string,
    name: string,
    z: Zone,
    modes: CollectorMode[],
    lastSeenAgo: number,
    revoked = false,
    components: ReturnType<typeof comp>[] = [],
    certDays = 300,
  ) =>
    create(CollectorSchema, {
      id,
      name,
      siteId: z.siteId,
      zoneId: z.id,
      modes,
      version: '0.1.0',
      os: 'linux',
      arch: name.includes('pi') ? 'arm64' : 'amd64',
      enrolledAt: ts(now - 60 * D),
      lastSeen: ts(now - lastSeenAgo),
      revoked,
      components,
      certificateExpires: ts(now + certDays * D),
    });
  const collectors = [
    collector(
      'col-1',
      'col-servers',
      zServers,
      [CollectorMode.NETGEAR, CollectorMode.FLOW, CollectorMode.SCAN],
      20_000,
      false,
      [comp('flow', true, 'receiving NetFlow v9 from 2 exporters', 6 * D, 1_284_550)],
    ),
    collector('col-2', 'col-office', zOffice, [CollectorMode.SCAN, CollectorMode.NETGEAR], 45_000),
    collector('col-7', 'agents-office', zOffice, [CollectorMode.AGENT], 25_000, false, [
      comp('agent', true, '41 hosts reporting', undefined, 88_210),
    ]),
    collector('col-3', 'sensor-ot-sup', zSup, [CollectorMode.SENSOR, CollectorMode.NETGEAR], 30_000, false, [
      comp('sensor', true, 'capturing on eth1 (SPAN), 0 drops', 9 * D, 412_904),
    ]),
    collector(
      'col-4',
      'sensor-cell1-pi',
      zCell1,
      [CollectorMode.SENSOR],
      70_000,
      false,
      [comp('sensor', true, 'capturing on eth1 (TAP)', 4 * D, 96_377)],
      9,
    ),
    collector('col-5', 'sensor-cell2-pi', zCell2, [CollectorMode.SENSOR], 3 * H, false, [
      comp('sensor', false, 'eth1: link down (no packets for 3 h)', 3 * H, 51_002),
    ]),
    collector('col-6', 'col-dmz-old', zDmz, [CollectorMode.SCAN], 30 * D, true, [], -20),
  ];
  const job = (
    id: string,
    col: string,
    status: JobStatus,
    kind: JobKind,
    targets: string[],
    ago: number,
    error = '',
    obs = 0,
  ) =>
    create(JobRecordSchema, {
      job: create(
        JobSchema,
        kind === JobKind.NMAP_SCAN
          ? {
              id,
              kind,
              spec: {
                case: 'nmapScan',
                value: {
                  $typeName: 'scanit.v1.NmapScanSpec',
                  targets,
                  ports: '',
                  serviceDetection: true,
                  osDetection: false,
                  timing: 3,
                },
              },
            }
          : {
              id,
              kind,
              spec: {
                case: 'snmpWalk',
                value: { $typeName: 'scanit.v1.SnmpWalkSpec', targets, credentialRef: 'snmp-ro' },
              },
            },
      ),
      collectorId: col,
      status,
      error,
      createdAt: ts(now - ago),
      startedAt: status === JobStatus.PENDING ? undefined : ts(now - ago + 20_000),
      finishedAt:
        status === JobStatus.SUCCEEDED || status === JobStatus.FAILED ? ts(now - ago + 400_000) : undefined,
      observations: BigInt(obs),
    });
  const jobs = [
    job('job-1007', 'col-2', JobStatus.RUNNING, JobKind.NMAP_SCAN, ['10.10.0.0/22'], 5 * 60_000, '', 212),
    job(
      'job-1006',
      'col-1',
      JobStatus.SUCCEEDED,
      JobKind.SNMP_WALK,
      ['10.20.0.1', '10.20.0.2', '10.20.0.3'],
      2 * H,
      '',
      1840,
    ),
    job('job-1005', 'col-1', JobStatus.SUCCEEDED, JobKind.NMAP_SCAN, ['10.20.0.0/24'], 26 * H, '', 933),
    job(
      'job-1004',
      'col-3',
      JobStatus.FAILED,
      JobKind.SNMP_WALK,
      ['10.100.0.2'],
      2 * D,
      'snmp: timeout after 3 retries (credential "snmp-ro")',
      0,
    ),
    job(
      'job-1003',
      'col-4',
      JobStatus.REJECTED,
      JobKind.NMAP_SCAN,
      ['192.168.10.0/24'],
      5 * D,
      'refused by local policy: zone is passive-only',
      0,
    ),
  ];

  // ---- quarantined sightings -----------------------------------------------------------
  // What a collector reported about a device or an address outside its own zone: stored,
  // not applied, until an operator decides.
  const qFact = (key: string, value: string, source: Source, confidence: number, col: Collector) =>
    create(FactSchema, {
      key,
      value,
      source,
      confidence,
      observedAt: ts(now - 40 * 60_000),
      collectorId: col.id,
      collectorName: col.name,
    });
  const byColId = (id: string) => collectors.find((c) => c.id === id)!;
  const [colServers, colOffice, colSup] = [byColId('col-1'), byColId('col-2'), byColId('col-3')];
  const cellPlc = cellPlcs[0]![1]!;
  const dmzHost = devices.find((d) => d.zoneId === zDmz.id && d.kind === DeviceKind.SERVER)!;
  // The device both of them describe stays unplaced (no zone) until an operator decides.
  const unplaced = create(DeviceSummarySchema, {
    id: 'dev-unplaced-1',
    siteId: S,
    zoneId: '',
    displayName: '10.100.0.77',
    kind: DeviceKind.UNSPECIFIED,
    vendor: 'Siemens',
    primaryIp: '10.100.0.77',
    primaryMac: '00:1b:1b:aa:00:77',
    provisional: true,
    firstSeen: ts(now - 2 * H),
    lastSeen: ts(now - 20 * 60_000),
    sources: [Source.ZEEK, Source.NMAP],
  });
  devices.push(unplaced);
  const quarantine: QuarantinedSighting[] = [
    create(QuarantinedSightingSchema, {
      id: 'qs-1',
      collectorId: colSup.id,
      collectorName: colSup.name,
      collectorZoneId: zSup.id,
      targetZoneId: zCell1.id,
      targetDevice: cellPlc,
      reason: `Collector "${colSup.name}" (zone ${zSup.name}) reported attributes for ${cellPlc.primaryIp} in zone ${zCell1.name}, where it has no authority. The same address exists in ${zCell2.name}, so the sighting could describe either device.`,
      identifiers: [
        create(IdentifierSchema, { kind: IdentifierKind.IP, value: cellPlc.primaryIp }),
        create(IdentifierSchema, { kind: IdentifierKind.MAC, value: cellPlc.primaryMac }),
      ],
      facts: [
        qFact('firmware', 'V2.9.7', Source.ZEEK, 75, colSup),
        qFact('s7.module', '6ES7 516-3AN02-0AB0', Source.ZEEK, 80, colSup),
      ],
      observedAt: ts(now - 40 * 60_000),
      occurrences: 14,
      conflictKind: 'foreign_zone',
    }),
    create(QuarantinedSightingSchema, {
      id: 'qs-2',
      collectorId: colOffice.id,
      collectorName: colOffice.name,
      collectorZoneId: zOffice.id,
      targetZoneId: zServers.id,
      reason: `Collector "${colOffice.name}" (zone ${zOffice.name}) saw a new device at 10.20.0.250 in zone ${zServers.name}. Only collectors of ${zServers.name} may create devices there.`,
      identifiers: [
        create(IdentifierSchema, { kind: IdentifierKind.IP, value: '10.20.0.250' }),
        create(IdentifierSchema, { kind: IdentifierKind.HOSTNAME, value: 'backup-nas' }),
      ],
      facts: [
        qFact('vendor', 'Synology', Source.NMAP, 50, colOffice),
        qFact('os_version', 'Linux 4.4 (guess)', Source.NMAP, 40, colOffice),
      ],
      observedAt: ts(now - 3 * H),
      occurrences: 3,
      conflictKind: 'foreign_zone',
    }),
    create(QuarantinedSightingSchema, {
      id: 'qs-3',
      collectorId: colServers.id,
      collectorName: colServers.name,
      collectorZoneId: zServers.id,
      targetZoneId: zDmz.id,
      targetDevice: dmzHost,
      reason: `Collector "${colServers.name}" (zone ${zServers.name}) reported a characteristic of ${dmzHost.displayName} in zone ${zDmz.name}, where it has no authority.`,
      identifiers: [create(IdentifierSchema, { kind: IdentifierKind.IP, value: dmzHost.primaryIp })],
      facts: [qFact('os_version', 'Debian 11', Source.SNMP, 90, colServers)],
      observedAt: ts(now - 26 * H),
      occurrences: 1,
      conflictKind: 'foreign_zone',
    }),
    // Conflicting authority: two collectors each claim 10.100.0.77 for their own zone.
    create(QuarantinedSightingSchema, {
      id: 'qs-4',
      collectorId: colSup.id,
      collectorName: colSup.name,
      collectorZoneId: zSup.id,
      targetZoneId: zSup.id,
      targetDevice: unplaced,
      reason: `Collectors "${colSup.name}" and "${colServers.name}" both describe 10.100.0.77 as a device of their own zone; only one zone can own it.`,
      identifiers: [
        create(IdentifierSchema, { kind: IdentifierKind.IP, value: '10.100.0.77' }),
        create(IdentifierSchema, { kind: IdentifierKind.MAC, value: '00:1b:1b:aa:00:77' }),
      ],
      facts: [qFact('vendor', 'Siemens', Source.ZEEK, 75, colSup)],
      observedAt: ts(now - 20 * 60_000),
      occurrences: 6,
      conflictKind: 'conflicting_authority',
      suggestedZoneId: zSup.id,
      conflictGroup: 'cg-1',
    }),
    create(QuarantinedSightingSchema, {
      id: 'qs-5',
      collectorId: colServers.id,
      collectorName: colServers.name,
      collectorZoneId: zServers.id,
      targetZoneId: zServers.id,
      targetDevice: unplaced,
      reason: `Collectors "${colServers.name}" and "${colSup.name}" both describe 10.100.0.77 as a device of their own zone; only one zone can own it.`,
      identifiers: [create(IdentifierSchema, { kind: IdentifierKind.IP, value: '10.100.0.77' })],
      facts: [qFact('device_kind', 'server', Source.NMAP, 40, colServers)],
      observedAt: ts(now - 25 * 60_000),
      occurrences: 2,
      conflictKind: 'conflicting_authority',
      suggestedZoneId: zSup.id,
      conflictGroup: 'cg-1',
    }),
  ];

  // ---- what's new: a few things first seen in the last hours (Plant Lyon) ----------------
  // Built last so the random sequence of everything above is unchanged.
  const fresh = <T extends { firstSeen?: unknown }>(x: T, agoMs: number): T => {
    (x as { firstSeen: unknown }).firstSeen = ts(now - agoMs);
    return x;
  };
  const freshConv = (agoMs: number) => fresh(conversations[conversations.length - 1]!, agoMs);
  const laptop = fresh(
    device(zSup, 'eng-laptop-07', DeviceKind.ENGINEERING_STATION, '10.100.0.87', {
      vendor: 'Dell',
      model: 'Latitude 5440',
      os: 'Windows 11',
      sources: [Source.ZEEK, Source.ARP],
      stale: 6 * 60_000,
    }),
    3 * H,
  );
  const camera = fresh(
    device(zOffice, 'cam-lobby-02', DeviceKind.IOT, '10.10.3.201', {
      vendor: 'Hikvision',
      model: 'DS-2CD2143',
      sources: [Source.ARP, Source.NMAP],
    }),
    5 * H,
  );
  const anydesk = mkExt(
    {
      org: 'philandro Software GmbH',
      asn: 202_486,
      country: 'DE',
      category: 'remote_access',
      net: '195.181',
      domains: [],
    },
    'relay-fr12.anydesk.example',
    0,
  );
  const hik = mkExt(
    { org: 'Hangzhou Hikvision', asn: 37_963, country: 'CN', category: 'cloud', net: '47.91', domains: [] },
    'p2p.hik-connect.example',
    0,
  );
  // A vendor reaches a cell PLC through an engineering laptop nobody had seen before.
  conv(laptop, anydesk, 443, 'anydesk', {
    cls: FlowClass.THIRD_PARTY,
    tool: 'anydesk',
    account: 'unknown',
    srcProc: 'AnyDesk.exe',
    sources: [Source.ZEEK],
    scale: 3,
  });
  freshConv(150 * 60_000);
  conv(laptop, cellPlcs[0]![1]!, 102, 's7comm', { writes: true, sources: [Source.ZEEK], scale: 0.8 });
  freshConv(2 * H);
  conv(camera, hik, 443, 'https', { scale: 0.5 });
  freshConv(4 * H);
  conv(workstations[3]!, scada1, 3389, 'rdp', { scale: 1.2, sources: [Source.FLOW, Source.FIREWALL_LOG] });
  freshConv(6 * H);

  // External endpoints carry their first and last conversation (ExternalEndpoint.first_seen).
  const extSpan = new Map<string, [number, number]>();
  for (const c of conversations) {
    if (!c.dstExternalId) continue;
    const f = Number(c.firstSeen?.seconds ?? 0n);
    const l = Number(c.lastSeen?.seconds ?? 0n);
    const s = extSpan.get(c.dstExternalId);
    extSpan.set(c.dstExternalId, s ? [Math.min(s[0], f), Math.max(s[1], l)] : [f, l]);
  }
  for (const e of externals) {
    const s = extSpan.get(e.id);
    if (!s) continue;
    e.firstSeen = ts(s[0] * 1000);
    e.lastSeen = ts(s[1] * 1000);
  }
  // Like the server: an internal hop carrying a remote-access account is tied to the vendor
  // endpoint of a third-party session with the same account (shown to every role).
  const viaByAccount = new Map<string, string>();
  for (const c of conversations)
    if (c.remoteAccessAccount && c.dstExternalId && c.flowClass === FlowClass.THIRD_PARTY)
      if (!viaByAccount.has(c.remoteAccessAccount)) viaByAccount.set(c.remoteAccessAccount, c.dstExternalId);
  for (const c of conversations)
    if (c.remoteAccessAccount && !c.dstExternalId)
      c.remoteAccessViaExternalId = viaByAccount.get(c.remoteAccessAccount) ?? '';

  return {
    now,
    sites,
    zones,
    devices,
    externals,
    links,
    conversations,
    collectors,
    jobs,
    convMeta,
    candidates,
    quarantine,
    ensureSite,
  };
}

/** Device names used to prove that API strings are never interpreted as markup or links. */
export const HOSTILE_NAMES = {
  markup: '<img src=x onerror=alert(1)>',
  script: 'javascript:alert(1)',
  long: `long-${'x'.repeat(3995)}`,
} as const;
