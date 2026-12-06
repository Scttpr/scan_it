/**
 * The questions the home page answers, as plain data: the page's cards and the command
 * palette ("Ask: …") both read this list, so a question asked in the palette lands on the
 * same view as the card's main action.
 */
export type QuestionId =
  'changes' | 'otInternet' | 'remote' | 'zoneModel' | 'monitoring' | 'inventory' | 'spof' | 'review';

export interface HomeQuestion {
  id: QuestionId;
  question: string;
  /** Where the palette sends it (the card's own action may be more precise). */
  to: string;
  keywords: string;
  operatorsOnly?: boolean;
}

export const HOME_QUESTIONS: readonly HomeQuestion[] = [
  {
    id: 'changes',
    question: 'What changed since I last looked?',
    to: '/changes?unseen=1',
    keywords: 'new since last visit history changes unseen appeared feed',
  },
  {
    id: 'otInternet',
    question: 'Is anything in OT talking to the internet or third parties?',
    to: '/map?lens=internet',
    keywords: 'exposure internet third party ot outside boundary',
  },
  {
    id: 'remote',
    question: 'Who can reach my controllers from outside?',
    to: '/remote?view=device',
    keywords: 'vendor third party remote access plc vpn',
  },
  {
    id: 'zoneModel',
    question: 'Does traffic respect the zone model?',
    to: '/flows?view=matrix',
    keywords: 'purdue segmentation matrix crossings violations',
  },
  {
    id: 'monitoring',
    question: 'Which zones are not monitored?',
    to: '/coverage',
    keywords: 'coverage blind spots collectors unwatched',
  },
  {
    id: 'spof',
    question: 'Which switch would cut the most devices off?',
    to: '/map?lens=cabling',
    keywords: 'single point of failure blast radius cabling impact',
  },
  {
    id: 'inventory',
    question: 'How many devices, and how well identified?',
    to: '/devices',
    keywords: 'inventory assets weakly identified provisional',
  },
  {
    id: 'review',
    question: 'What needs my review?',
    to: '/review',
    keywords: 'queue duplicates merge quarantine decisions',
    operatorsOnly: true,
  },
];
