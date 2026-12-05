/**
 * Privacy notices driven by the server's `redacted` lists (`Device.redacted`,
 * `GetConversationResponse.redacted`): the names of the fields withheld from the caller's
 * role. The UI never guesses from the role or the device kind; it says "hidden for your
 * role" exactly where the server says it withheld something, instead of showing what
 * would look like empty data.
 */

/** True when `field` (e.g. "processes", "dst_domains") was withheld. */
export function isRedacted(redacted: readonly string[] | undefined, field: string): boolean {
  return !!redacted?.some((r) => r === field || r.startsWith(`${field}.`));
}

/** True when the domain of the external end was withheld ("dst_external.domain"). */
export function domainRedacted(redacted: readonly string[] | undefined): boolean {
  return !!redacted?.some((r) => r === 'dst_external.domain' || r === 'domain' || r.endsWith('.domain'));
}

export const HIDDEN_NOTICE =
  'Hidden for your role. Process and destination details of workstations and mobile devices are only shown to operators and admins.';

export const DOMAIN_HIDDEN_NOTICE =
  'The domain is withheld for your role because a workstation or a mobile device talked to this endpoint. Organisation, country and category are still shown.';
