import { screen, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';

import type { UseSince } from '@/lib/since';
import { renderApp } from '@/test/render';

import type { WhatsNewState } from './useWhatsNew';
import { summarizeChanges } from './whatsNew';
import { sinceHeading, WhatsNewStrip } from './WhatsNewStrip';

const since: UseSince = {
  spec: '7d',
  from: new Date(0),
  label: '7 d',
  fallback: false,
  lastVisit: null,
  setSince: () => {},
  markSeen: () => {},
  markingSeen: false,
  markError: null,
};

describe('What is new, at the caps', () => {
  it('never reads a capped 0 as "nothing new", and marks lower bounds', () => {
    const state: WhatsNewState = {
      status: 'ready',
      data: summarizeChanges([], []),
      severities: { critical: 0, warning: 0, notice: 0, info: 500 },
      severitiesCapped: { info: true },
      top: [],
      total: 10_000,
      totalCapped: true,
      read: 500,
      tiles: {
        devices: { count: 5_000, atLeast: false },
        crossings: { count: 0, atLeast: true },
        externals: { count: 12, atLeast: false },
        paths: { count: 0, atLeast: true },
      },
      fetching: false,
    };
    renderApp(<WhatsNewStrip since={since} state={state} />);
    const strip = screen.getByTestId('whats-new');
    expect(strip).not.toHaveAttribute('data-state', 'empty');
    expect(within(screen.getByTestId('new-devices')).getByRole('link')).toHaveAccessibleName(
      '5,000 new devices: show them',
    );
    const crossings = screen.getByTestId('new-crossings');
    expect(crossings).not.toHaveTextContent('0');
    expect(within(crossings).getByRole('link')).toHaveAccessibleName(
      'new zone crossings: not counted here, show them',
    );
    expect(screen.getByTestId('whats-new-sampled')).toHaveTextContent('newest 500 of 10,000+ changes');
  });

  it('says which window stands in for a first visit', () => {
    expect(sinceHeading({ spec: 'lastvisit', fallback: true, lastVisit: null, from: null }).detail).toMatch(
      /last 7 days/,
    );
  });
});
