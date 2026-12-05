/**
 * The information architecture of the app in one place: the rail, the command palette, the
 * keyboard shortcuts and the help page all read this list, so they cannot drift apart.
 * Pages are grouped by the intent of the person using them, not by data type.
 */
import type { LucideIcon } from 'lucide-react';
import {
  CircleHelp,
  GitMerge,
  Globe,
  History,
  House,
  KeyRound,
  Network,
  Radar,
  Settings,
  Shapes,
  Table2,
} from 'lucide-react';

export type NavGroupId = 'explore' | 'assess' | 'act' | 'more';

export interface NavPage {
  to: string;
  /** Link text. Tests and screen readers find links by it: keep it short and stable. */
  label: string;
  icon: LucideIcon;
  /** The question the page answers, shown in tooltips, the palette and the help page. */
  question: string;
  /** Second key of the `g <key>` shortcut. */
  key: string;
  group: NavGroupId;
  /** Hidden from viewers (identity review is an operator / admin task). */
  operatorsOnly?: boolean;
  /** Extra words the palette matches on. */
  keywords?: string;
}

export const NAV_GROUPS: ReadonlyArray<{ id: NavGroupId; label: string }> = [
  { id: 'explore', label: 'Explore' },
  { id: 'assess', label: 'Assess' },
  { id: 'act', label: 'Act' },
  { id: 'more', label: 'More' },
];

export const NAV_PAGES: readonly NavPage[] = [
  {
    to: '/',
    label: 'Home',
    icon: House,
    question: 'What should I look at first? The key questions, answered live.',
    key: 'o',
    group: 'explore',
    keywords: 'start overview questions dashboard ask exposure',
  },
  {
    to: '/map',
    label: 'Map',
    icon: Network,
    question: 'How is the site built, and who talks to whom?',
    key: 'm',
    group: 'explore',
    keywords: 'graph topology zones overview',
  },
  {
    to: '/devices',
    label: 'Devices',
    icon: Table2,
    question: 'What is there? Every device, its identity and freshness.',
    key: 'd',
    group: 'explore',
    keywords: 'assets inventory plc hmi',
  },
  {
    to: '/flows',
    label: 'Flows',
    icon: Shapes,
    question: 'Which conversations happened, with which protocol and volume?',
    key: 'f',
    group: 'explore',
    keywords: 'conversations traffic protocols matrix',
  },
  {
    to: '/external',
    label: 'External',
    icon: Globe,
    question: 'What does the site reach outside, and what reaches in?',
    key: 'e',
    group: 'explore',
    keywords: 'internet domains endpoints outside',
  },
  {
    to: '/remote',
    label: 'Remote access',
    icon: KeyRound,
    question: 'Which third parties can reach what, and what did they do?',
    key: 'r',
    group: 'assess',
    keywords: 'vendor third party vpn teamviewer',
  },
  {
    to: '/coverage',
    label: 'Coverage',
    icon: Radar,
    question: 'Where is the map weak? Unwatched zones, loosely identified devices.',
    key: 'c',
    group: 'assess',
    keywords: 'collectors sensors visibility blind spots',
  },
  {
    to: '/changes',
    label: 'Changes',
    icon: History,
    question: 'What changed since I last looked? New devices, conversations and peers, with why they matter.',
    key: 'n',
    group: 'act',
    keywords: 'new since last visit history feed events alerts what changed unseen',
  },
  {
    to: '/review',
    label: 'Review',
    icon: GitMerge,
    question: 'Decisions the evidence cannot settle: duplicates and out-of-zone sightings.',
    key: 'v',
    group: 'act',
    operatorsOnly: true,
    keywords: 'merge duplicates quarantine queue',
  },
  {
    to: '/help',
    label: 'Help',
    icon: CircleHelp,
    question: 'Filter language, display conventions and shortcuts.',
    key: 'h',
    group: 'more',
    keywords: 'docs filter syntax keyboard',
  },
  {
    to: '/admin',
    label: 'Admin',
    icon: Settings,
    question: 'Sites, zones and policy; collectors, enrolment and jobs.',
    key: 'a',
    group: 'more',
    keywords: 'settings collectors sites zones jobs enrolment',
  },
];

export function visiblePages(canReview: boolean): NavPage[] {
  return NAV_PAGES.filter((p) => canReview || !p.operatorsOnly);
}

/** The rail entry for a location (detail pages such as `/devices/:id` belong to their list). */
export function pageFor(pathname: string): NavPage | undefined {
  return NAV_PAGES.find((p) => pathname === p.to || pathname.startsWith(`${p.to}/`));
}

export function groupLabel(id: NavGroupId): string {
  return NAV_GROUPS.find((g) => g.id === id)?.label ?? '';
}
