import { transportSlug, zoneKindSlug } from '@/api/labels';
import type { Conversation, DeviceSummary, ExternalEndpoint, Zone } from '@/gen/scanit/v1/query_pb';

import type { Vocabulary } from './filter/autocomplete';

const uniq = (values: Iterable<string>, max = 200): string[] => {
  const seen = new Map<string, string>();
  for (const v of values) {
    if (v && !seen.has(v.toLowerCase())) seen.set(v.toLowerCase(), v);
    if (seen.size >= max) break;
  }
  return [...seen.values()].sort((a, b) => a.localeCompare(b));
};

/** Autocomplete values learnt from data the UI has already loaded. */
export function buildVocabulary(data: {
  zones?: readonly Zone[];
  devices?: readonly DeviceSummary[];
  conversations?: readonly Conversation[];
  externals?: readonly ExternalEndpoint[];
}): Vocabulary {
  const zones = data.zones ?? [];
  const devices = data.devices ?? [];
  const convs = data.conversations ?? [];
  const exts = data.externals ?? [];
  return {
    zone: [...uniq(zones.map((z) => zoneKindSlug(z.kind))), ...uniq(zones.map((z) => z.name)), 'none'],
    vendor: uniq(devices.map((d) => d.vendor.toLowerCase())),
    model: uniq(devices.map((d) => d.model)),
    os: uniq(devices.map((d) => d.os)),
    proto: uniq([...convs.map((c) => c.appProto), ...convs.map((c) => transportSlug(c.transport))]),
    port: uniq(convs.map((c) => String(c.dstPort))).sort((a, b) => Number(a) - Number(b)),
    country: uniq(exts.map((e) => e.country.toLowerCase())),
    asn: uniq(exts.map((e) => (e.asn ? String(e.asn) : ''))),
    domain: uniq(exts.map((e) => e.domain)),
  };
}
