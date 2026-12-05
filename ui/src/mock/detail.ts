/** Generates a plausible full device record from its summary (mock only). */
import { create } from '@bufbuild/protobuf';

import {
  DeviceKind,
  IdentifierKind,
  ListeningSocketSchema,
  Source,
  Transport,
} from '@/gen/scanit/v1/model_pb';
import type {
  Device,
  DeviceProcess,
  DeviceService,
  DeviceSoftware,
  DeviceSummary,
  Fact,
} from '@/gen/scanit/v1/query_pb';
import {
  DeviceIdentifierSchema,
  DeviceInterfaceSchema,
  DeviceProcessSchema,
  DeviceSchema,
  DeviceServiceSchema,
  DeviceSoftwareSchema,
  FactSchema,
} from '@/gen/scanit/v1/query_pb';

import { msToTs, tsToMs } from '@/lib/format';

import { hashString, mulberry32 } from './dataset';

const NETWORK = new Set([DeviceKind.SWITCH, DeviceKind.ROUTER, DeviceKind.FIREWALL, DeviceKind.ACCESS_POINT]);

/** The collectors that can have reported facts, to fill in provenance. */
export interface CollectorRef {
  id: string;
  name: string;
  zoneId: string;
  revoked?: boolean;
}

export function buildDevice(
  s: DeviceSummary,
  zoneName: string,
  collectors: readonly CollectorRef[] = [],
): Device {
  const rnd = mulberry32(hashString(s.id));
  const has = (src: Source) => s.sources.includes(src);
  const seen = { firstSeen: s.firstSeen, lastSeen: s.lastSeen };
  const isIpName = /^\d+\.\d+\.\d+\.\d+$/.test(s.displayName);
  const host = s.displayName.replace(/[^a-z0-9-]/gi, '-').toLowerCase();

  const identifiers = [];
  if (has(Source.AGENT))
    identifiers.push(
      create(DeviceIdentifierSchema, {
        kind: IdentifierKind.AGENT_ID,
        value: `a-${hashString(s.id).toString(16).padStart(8, '0')}-${hashString(s.displayName).toString(16)}`,
        ...seen,
      }),
    );
  if ((NETWORK.has(s.kind) || s.kind === DeviceKind.PLC) && s.vendor)
    identifiers.push(
      create(DeviceIdentifierSchema, {
        kind: IdentifierKind.SERIAL,
        value: `${s.vendor.slice(0, 3).toUpperCase()}${hashString(s.id + 'sn')
          .toString(36)
          .toUpperCase()}`,
        ...seen,
      }),
    );
  if (s.primaryMac)
    identifiers.push(
      create(DeviceIdentifierSchema, { kind: IdentifierKind.MAC, value: s.primaryMac, ...seen }),
    );
  if (!isIpName && s.kind !== DeviceKind.UNKNOWN_SWITCH) {
    if (s.kind === DeviceKind.SERVER || s.kind === DeviceKind.WORKSTATION)
      identifiers.push(
        create(DeviceIdentifierSchema, {
          kind: IdentifierKind.FQDN,
          value: `${host}.corp.example`,
          zoneId: s.zoneId,
          ...seen,
        }),
      );
    identifiers.push(
      create(DeviceIdentifierSchema, {
        kind: IdentifierKind.HOSTNAME,
        value: host,
        zoneId: s.zoneId,
        ...seen,
      }),
    );
  }
  if (s.primaryIp)
    identifiers.push(
      create(DeviceIdentifierSchema, {
        kind: IdentifierKind.IP,
        value: s.primaryIp,
        zoneId: s.zoneId,
        ...seen,
      }),
    );

  const facts: Fact[] = [];
  // Provenance: the collector of the device's own zone, except for what is seen from
  // elsewhere (address tables, devices no local collector describes) and manual input.
  const own = collectors.find((c) => c.zoneId === s.zoneId && !c.revoked);
  const other = collectors.find((c) => c.zoneId !== s.zoneId && !c.revoked);
  const reporter = (source: Source) =>
    source === Source.MANUAL || source === Source.IMPORT
      ? undefined
      : s.seenFromOutside || source === Source.ARP
        ? (other ?? own)
        : (own ?? other);
  const fact = (key: string, value: string, source: Source, confidence: number, ageMs = 0) => {
    if (!value) return;
    const col = reporter(source);
    facts.push(
      create(FactSchema, {
        key,
        value,
        source,
        confidence,
        observedAt: ageMs ? msToTs((tsToMs(s.lastSeen) ?? 0) - ageMs) : s.lastSeen,
        collectorId: col?.id ?? '',
        collectorName: col?.name ?? '',
      }),
    );
  };
  const best = has(Source.AGENT)
    ? Source.AGENT
    : has(Source.SNMP)
      ? Source.SNMP
      : has(Source.ZEEK)
        ? Source.ZEEK
        : (s.sources[0] ?? Source.NMAP);
  const bestConf = best === Source.AGENT ? 95 : best === Source.SNMP ? 90 : best === Source.ZEEK ? 75 : 50;
  fact('vendor', s.vendor, best, bestConf);
  if (s.primaryMac && s.vendor)
    fact('vendor', s.vendor === 'VMware' ? 'VMware, Inc.' : `${s.vendor} (OUI)`, Source.ARP, 35);
  fact('model', s.model, best, bestConf - 5);
  fact(
    'os_family',
    /Windows/.test(s.os)
      ? 'windows'
      : /Ubuntu|Debian|Linux/.test(s.os)
        ? 'linux'
        : /macOS/.test(s.os)
          ? 'macos'
          : '',
    best,
    bestConf,
  );
  fact('os_version', s.os, best, bestConf);
  if (has(Source.NMAP) && s.os)
    fact(
      'os_version',
      /Windows/.test(s.os)
        ? 'Microsoft Windows 10|11|2019 (guess)'
        : /Ubuntu|Debian/.test(s.os)
          ? 'Linux 5.x - 6.x (guess)'
          : `${s.os.split(' ')[0]} (guess)`,
      Source.NMAP,
      40,
    );
  if (s.kind === DeviceKind.PLC || NETWORK.has(s.kind))
    fact('firmware', s.os.replace(/^FW /, ''), best, bestConf);
  fact('device_kind', DeviceKind[s.kind]?.toLowerCase() ?? '', best, bestConf);
  if (s.kind === DeviceKind.PLC && has(Source.NMAP)) fact('device_kind', 'iot', Source.NMAP, 30);
  if (has(Source.SNMP)) {
    fact(
      'location',
      `Building ${1 + Math.floor(rnd() * 3)}, rack ${String.fromCharCode(65 + Math.floor(rnd() * 6))}${1 + Math.floor(rnd() * 12)}`,
      Source.SNMP,
      80,
    );
    fact('contact', 'netops@corp.example', Source.SNMP, 80);
    fact('description', `${s.vendor} ${s.model} ${s.os}`.trim(), Source.SNMP, 90);
  }
  if (s.kind === DeviceKind.PLC) fact('description', `${zoneName} line controller`, Source.MANUAL, 100);

  // Industrial identity, decoded by the passive sensor (`proto.field` keys).
  const H = 3600_000;
  if (s.kind === DeviceKind.PLC && s.vendor === 'Siemens') {
    fact(
      's7.module',
      s.model.includes('1500') ? '6ES7 516-3AN02-0AB0' : '6ES7 214-1AG40-0XB0',
      Source.ZEEK,
      85,
    );
    fact(
      's7.serial_number',
      `S C-${hashString(s.id).toString(36).toUpperCase().slice(0, 8)}`,
      Source.ZEEK,
      85,
    );
    fact('s7.plant_id', zoneName.toUpperCase(), Source.ZEEK, 70);
    fact('s7.firmware', s.os.replace(/^FW /, ''), Source.ZEEK, 85);
    fact('s7.firmware', 'V2.8.3', Source.ZEEK, 60, 30 * 24 * H);
    fact('ot.protocols', 's7comm, opcua', Source.ZEEK, 80);
  } else if (s.kind === DeviceKind.PLC && s.vendor.startsWith('Rockwell')) {
    fact('enip.vendor_id', '1 (Rockwell Automation/Allen-Bradley)', Source.ZEEK, 85);
    fact('enip.product_code', String(150 + (hashString(s.id) % 20)), Source.ZEEK, 85);
    fact('enip.product_name', s.model || '1756-L83E/B', Source.ZEEK, 85);
    fact('enip.revision', '33.11', Source.ZEEK, 80);
    fact('ot.protocols', 'enip, cip', Source.ZEEK, 80);
  } else if (s.kind === DeviceKind.PLC) {
    fact('modbus.unit_ids', '1, 2, 247', Source.ZEEK, 75);
    fact('modbus.vendor_name', s.vendor || 'unknown', Source.ZEEK, 70);
    fact('modbus.product_code', s.model || 'unknown', Source.ZEEK, 70);
    fact('ot.protocols', 'modbus', Source.ZEEK, 80);
  } else if (s.kind === DeviceKind.RTU) {
    fact('dnp3.address', String(10 + (hashString(s.id) % 50)), Source.ZEEK, 80);
    fact('ot.protocols', 'dnp3', Source.ZEEK, 80);
  } else if (s.kind === DeviceKind.HMI) {
    fact('ot.protocols', s.vendor === 'Siemens' ? 's7comm, vnc' : 'enip, rdp', Source.ZEEK, 70);
  }
  // Other namespaced keys are shown grouped by prefix.
  if (NETWORK.has(s.kind) && has(Source.SNMP)) {
    fact(
      'snmp.sys_object_id',
      `1.3.6.1.4.1.${s.vendor === 'Cisco' ? '9.1.2134' : '4526.100.4.32'}`,
      Source.SNMP,
      90,
    );
    fact('snmp.sys_uptime', `${1 + Math.floor(rnd() * 300)} days`, Source.SNMP, 90);
  }
  if (s.kind === DeviceKind.WORKSTATION) fact('dhcp.vendor_class', 'MSFT 5.0', Source.FLOW, 60);

  const interfaces = [];
  if (s.kind === DeviceKind.SWITCH || s.kind === DeviceKind.ROUTER || s.kind === DeviceKind.FIREWALL) {
    const n = s.kind === DeviceKind.SWITCH ? 12 : 4;
    for (let i = 1; i <= n; i++) {
      interfaces.push(
        create(DeviceInterfaceSchema, {
          name: s.kind === DeviceKind.SWITCH ? `Gi1/0/${i}` : `port${i}`,
          mac: s.primaryMac.replace(/..$/, (i + 16).toString(16)),
          ips: i === 1 && s.primaryIp ? [`${s.primaryIp}/24`] : [],
          vlan: i === 1 ? 1 : 10 * (1 + (i % 3)),
          description: i === n ? 'uplink' : '',
          up: rnd() < 0.8,
        }),
      );
    }
  } else if (s.primaryIp || s.primaryMac) {
    interfaces.push(
      create(DeviceInterfaceSchema, {
        name: /Windows/.test(s.os) ? 'Ethernet0' : s.kind === DeviceKind.PLC ? 'X1' : 'eth0',
        mac: s.primaryMac,
        ips: s.primaryIp ? [`${s.primaryIp}/24`] : [],
        vlan: 0,
        up: true,
      }),
    );
  }

  const services: DeviceService[] = [];
  const svc = (
    port: number,
    name: string,
    product = '',
    version = '',
    transport = Transport.TCP,
    source = has(Source.NMAP) ? Source.NMAP : (s.sources[0] ?? Source.ZEEK),
  ) =>
    services.push(
      create(DeviceServiceSchema, {
        ip: s.primaryIp,
        transport,
        port,
        name,
        product,
        version,
        source,
        lastSeen: s.lastSeen,
      }),
    );
  if (/Windows/.test(s.os)) {
    svc(135, 'msrpc', 'Microsoft Windows RPC');
    svc(445, 'microsoft-ds', 'Microsoft SMB');
    if (s.kind !== DeviceKind.WORKSTATION || rnd() < 0.3)
      svc(3389, 'ms-wbt-server', 'Microsoft Terminal Services');
  }
  if (/Ubuntu|Debian/.test(s.os)) svc(22, 'ssh', 'OpenSSH', /24\.04/.test(s.os) ? '9.6p1' : '9.2p1');
  if (/^dc-/.test(s.displayName)) {
    svc(53, 'domain', 'Microsoft DNS', '', Transport.UDP);
    svc(88, 'kerberos-sec', 'Microsoft Windows Kerberos');
    svc(389, 'ldap', 'Microsoft Windows Active Directory LDAP');
  }
  if (/erp-app|rproxy|git|wsus/.test(s.displayName))
    svc(
      /wsus/.test(s.displayName) ? 8530 : 443,
      'https',
      /rproxy/.test(s.displayName) ? 'nginx' : '',
      /rproxy/.test(s.displayName) ? '1.26.2' : '',
    );
  if (/erp-db/.test(s.displayName)) svc(5432, 'postgresql', 'PostgreSQL', '16.4');
  if (NETWORK.has(s.kind)) {
    svc(22, 'ssh', s.vendor === 'Cisco' ? 'Cisco SSH' : '', '2.0');
    svc(161, 'snmp', '', 'v2c', Transport.UDP, Source.SNMP);
    if (s.vendor === 'Netgear') svc(80, 'http', 'Netgear switch admin');
  }
  if (s.kind === DeviceKind.PLC) {
    if (s.vendor === 'Siemens') {
      svc(
        102,
        's7comm',
        'Siemens S7',
        s.model.includes('1500') ? 'S7-1500' : 'S7-1200',
        Transport.TCP,
        Source.ZEEK,
      );
      svc(443, 'https', 'Siemens web server', '', Transport.TCP, Source.ZEEK);
      svc(4840, 'opcua', 'OPC UA server', '', Transport.TCP, Source.ZEEK);
    } else if (s.vendor === 'Schneider')
      svc(502, 'modbus', 'Schneider Modbus/TCP', '', Transport.TCP, Source.ZEEK);
    else {
      svc(44818, 'enip', 'EtherNet/IP', '', Transport.TCP, Source.ZEEK);
      svc(2222, 'enip-io', 'EtherNet/IP implicit', '', Transport.UDP, Source.ZEEK);
    }
  }
  if (s.kind === DeviceKind.HMI)
    svc(
      s.vendor === 'Siemens' ? 5900 : 3389,
      s.vendor === 'Siemens' ? 'vnc' : 'ms-wbt-server',
      s.vendor === 'Siemens' ? 'Sm@rtServer' : '',
      '',
      Transport.TCP,
      Source.ZEEK,
    );
  if (s.kind === DeviceKind.PRINTER) {
    svc(9100, 'jetdirect');
    svc(631, 'ipp', 'CUPS-compatible');
    svc(80, 'http', `${s.vendor} embedded web server`);
  }
  if (s.kind === DeviceKind.HISTORIAN) svc(5450, 'pi-data', 'PI Data Archive', '2018 SP3');

  const software: DeviceSoftware[] = [];
  const processes: DeviceProcess[] = [];
  if (has(Source.AGENT)) {
    const sw = (vendor: string, product: string, version: string) =>
      software.push(
        create(DeviceSoftwareSchema, {
          vendor,
          product,
          version,
          source: Source.AGENT,
          lastSeen: s.lastSeen,
        }),
      );
    const proc = (name: string, path: string, user: string, port?: number) =>
      processes.push(
        create(DeviceProcessSchema, {
          name,
          path,
          user,
          lastSeen: s.lastSeen,
          listening: port
            ? [create(ListeningSocketSchema, { ip: '0.0.0.0', transport: Transport.TCP, port })]
            : [],
        }),
      );
    if (/Windows/.test(s.os)) {
      sw('Microsoft', 'Edge', '131.0.2903.70');
      sw('Microsoft', 'Defender Antivirus', '4.18.24090');
      proc('svchost.exe', 'C:\\Windows\\System32\\svchost.exe', '', 135);
      proc('System', '', '', 445);
      if (s.kind === DeviceKind.WORKSTATION) {
        sw('Microsoft', 'Office 365 Apps', '16.0.18129');
        sw('Zoom', 'Zoom Workplace', '6.2.11');
        proc('OUTLOOK.EXE', 'C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE', '');
        proc('ms-teams.exe', 'C:\\Program Files\\WindowsApps\\MSTeams\\ms-teams.exe', '');
        proc('msedge.exe', 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe', '');
        proc('erp-client.exe', 'C:\\Program Files\\Acme ERP\\erp-client.exe', '');
      }
      if (s.kind === DeviceKind.ENGINEERING_STATION) {
        sw('Siemens', 'TIA Portal', 'V18 Update 4');
        sw('Siemens', 'STEP 7 Professional', 'V18');
        sw('TeamViewer', 'TeamViewer', '15.58.4');
        proc(
          'Siemens.Automation.Portal.exe',
          'C:\\Program Files\\Siemens\\Automation\\Portal V18\\Bin\\Siemens.Automation.Portal.exe',
          '',
        );
      }
      if (s.kind === DeviceKind.HISTORIAN) {
        sw('AVEVA', 'PI Data Archive', '2018 SP3');
        proc('piarchss.exe', 'D:\\PI\\bin\\piarchss.exe', '', 5450);
      }
    } else {
      sw('OpenSSL', 'openssl', '3.0.13');
      sw('OpenBSD', 'openssh-server', '9.6p1');
      proc('sshd', '/usr/sbin/sshd', '', 22);
      if (/erp-app/.test(s.displayName)) {
        sw('Eclipse Adoptium', 'temurin-jre', '21.0.5');
        proc('java', '/usr/lib/jvm/temurin-21/bin/java', '', 8443);
      }
      if (/erp-db/.test(s.displayName)) {
        sw('PostgreSQL', 'postgresql', '16.4');
        proc('postgres', '/usr/lib/postgresql/16/bin/postgres', '', 5432);
      }
      if (/rproxy/.test(s.displayName)) {
        sw('F5', 'nginx', '1.26.2');
        proc('nginx', '/usr/sbin/nginx', '', 443);
      }
    }
  }

  return create(DeviceSchema, { summary: s, identifiers, facts, interfaces, services, software, processes });
}
