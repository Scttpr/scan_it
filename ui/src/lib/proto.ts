/**
 * One convention for how sure we are about a protocol and a volume, used by tables, panels,
 * edge tooltips, exports and the legend:
 *
 *   modbus      decoded from the traffic (passive sensor, agent)
 *   modbus?     guessed from the port number (flow export); the "?" is part of the text so
 *               it survives canvas tooltips, CSV and screen readers
 *   ≈ 12 MB     estimated from sampled packets (sFlow, sampled NetFlow)
 */
import type { Transport } from '@/gen/scanit/v1/model_pb';

import { formatBytes } from './format';

export const GUESSED_MARK = '?';
export const ESTIMATE_MARK = '≈';

export const PROTO_DECODED_HINT = 'Decoded from the traffic';
export const PROTO_GUESSED_HINT = 'Guessed from the port number: not decoded from the traffic';
export const VOLUME_SAMPLED_HINT = 'Estimate: scaled up from sampled packets, not counted exactly';

type ProtoFields = { appProto: string; appProtoDecoded: boolean };

/** "modbus" when decoded, "modbus?" when guessed from the port, "" when unknown. */
export function protoText(c: ProtoFields): string {
  if (!c.appProto) return '';
  return c.appProtoDecoded ? c.appProto : `${c.appProto}${GUESSED_MARK}`;
}

const TRANSPORT: Record<number, string> = { 1: 'TCP', 2: 'UDP', 3: 'ICMP', 4: 'other' };

/** "modbus · TCP/502", "modbus? · TCP/502" or "TCP/502". */
export function protoPortText(c: ProtoFields & { transport: Transport; dstPort: number }): string {
  const tp = `${TRANSPORT[c.transport] ?? ''}${c.dstPort ? `/${c.dstPort}` : ''}`;
  const p = protoText(c);
  return p ? (tp ? `${p} · ${tp}` : p) : tp || '—';
}

/** Byte volume, with "≈" when it is an estimate from sampled traffic. */
export function volumeText(bytes: number | bigint, sampled: boolean): string {
  return sampled ? `${ESTIMATE_MARK} ${formatBytes(bytes)}` : formatBytes(bytes);
}

/** Marks a path on which writes to industrial devices were observed. */
export const WRITES_MARK = 'W!';
export const WRITES_HINT =
  'Writes to OT devices observed: the initiator changed values or state on an industrial device (not only read).';

/**
 * How a remote-access tool is known, with the same honesty as protocols: an access log or
 * the tool's own process establishes it ("teamviewer"); a relay domain or a well-known port
 * only hints at it ("teamviewer?").
 */
export type Evidence = 0 | 1 | 2 | 3 | 4; // RemoteAccessEvidence: unspecified, log, process, domain, port

export const EVIDENCE_HINT: Record<number, string> = {
  0: 'How the tool was identified is not known',
  1: 'Established from a VPN, firewall or gateway log entry',
  2: "Established: the tool's own process owned the connection",
  3: 'Hinted only: the destination is a known relay domain of this tool',
  4: 'Hinted only: the port is the one this tool usually uses',
};

export const evidenceEstablished = (e: number): boolean => e === 1 || e === 2;

/** "teamviewer" when established by a log or process, "teamviewer?" when only hinted. */
export function toolText(tool: string, evidence: number): string {
  if (!tool) return '';
  return evidenceEstablished(evidence) ? tool : `${tool}${GUESSED_MARK}`;
}

/** The strongest evidence of several (log > process > domain > port > unknown). */
export function strongestEvidence(list: readonly number[]): number {
  const ranked = list.filter((e) => e > 0);
  return ranked.length ? Math.min(...ranked) : 0;
}
