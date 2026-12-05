/**
 * Home: the questions an OT / IT security engineer asks first, each answered live with a
 * verdict colour, one sentence of why, a picture of the evidence and one click to the view
 * that shows it. Nothing to learn before getting an answer; every answer is a way in.
 *
 * Answers are computed in the browser from the cheapest calls (see `useHomeAnswers`), in the
 * current site and time window, and share the cache with the pages they link to.
 */
import { Fingerprint, GitMerge, Globe, House, KeyRound, Network, Radar, Shapes, Unplug } from 'lucide-react';
import { Link } from 'react-router';

import type { User } from '@/api/backend';
import {
  CrossingList,
  InventoryBars,
  MiniMatrix,
  PathChips,
  ReviewSplit,
  SpofBars,
  ZoneWatchList,
} from '@/components/home/Evidence';
import type { VerdictTone } from '@/components/home/answers';
import { QuestionCard, useWithGlobal } from '@/components/home/QuestionCard';
import type { QuestionId } from '@/components/home/questions';
import { HOME_QUESTIONS } from '@/components/home/questions';
import type { CardState, HomeAnswers } from '@/components/home/useHomeAnswers';
import { useHomeAnswers } from '@/components/home/useHomeAnswers';
import { useWhatsNew } from '@/components/home/useWhatsNew';
import { WhatsNewStrip } from '@/components/home/WhatsNewStrip';
import { PageBody, PageFrame } from '@/components/page/PageFrame';
import { cn } from '@/lib/cn';
import { useSince } from '@/lib/since';
import { useSite } from '@/lib/site';
import { windowLabel } from '@/lib/time';
import { useTimeWindow } from '@/lib/url';

const Q = Object.fromEntries(HOME_QUESTIONS.map((q) => [q.id, q.question])) as Record<QuestionId, string>;

const SUMMARY: Array<{ tone: VerdictTone; one: string; many: string; className: string }> = [
  { tone: 'danger', one: 'risk', many: 'risks', className: 'bg-danger-soft text-danger' },
  { tone: 'warn', one: 'to check', many: 'to check', className: 'bg-warn-soft text-warn' },
  { tone: 'ok', one: 'fine', many: 'fine', className: 'bg-ok-soft text-ok' },
];

function Summary({ answers }: { answers: HomeAnswers }) {
  const states = Object.values(answers) as CardState[];
  const ready = states.flatMap((s) => (s.status === 'ready' ? [s.answer.tone] : []));
  const pending = states.filter((s) => s.status === 'loading').length;
  return (
    <p className="flex flex-wrap items-center gap-2 text-sm" aria-live="polite" data-testid="home-summary">
      <span className="text-muted">At a glance:</span>
      {SUMMARY.map((s) => {
        const n = ready.filter((t) => t === s.tone).length;
        return (
          <span
            key={s.tone}
            className={cn(
              'inline-flex h-6 items-center rounded-full px-2.5 font-medium tabular-nums',
              n ? s.className : 'bg-surface-3 text-muted',
            )}
          >
            {n} {n === 1 ? s.one : s.many}
          </span>
        );
      })}
      {pending > 0 && <span className="text-xs text-muted">· {pending} still loading…</span>}
    </p>
  );
}

function SectionTitle({ id, children }: { id: string; children: string }) {
  return (
    <h2 id={id} className="mb-2 text-2xs font-semibold tracking-wider text-muted uppercase">
      {children}
    </h2>
  );
}

export function HomePage({ user }: { user: User }) {
  const { site } = useSite();
  const window = useTimeWindow();
  const a = useHomeAnswers(user);
  const withGlobal = useWithGlobal();
  const since = useSince();
  const fresh = useWhatsNew(since.from);

  return (
    <PageFrame
      icon={<House />}
      title="Home"
      question={`What to look at first${site ? ` in ${site.name}` : ''} — answered for the ${windowLabel(window).toLowerCase()}.`}
      actions={
        <Link
          to={withGlobal('/map')}
          className="inline-flex h-7 items-center gap-1.5 rounded-md border border-border-strong bg-surface px-2 text-sm font-medium hover:bg-surface-2"
        >
          <Network size={14} aria-hidden /> Open the map
        </Link>
      }
    >
      <PageBody className="flex flex-col gap-5">
        <WhatsNewStrip since={since} state={fresh} />
        <Summary answers={a} />

        <section aria-labelledby="home-exposure">
          <SectionTitle id="home-exposure">Exposure</SectionTitle>
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2 2xl:grid-cols-3">
            <QuestionCard id="otInternet" icon={<Globe />} question={Q.otInternet} state={a.otInternet}>
              {(x) => <CrossingList a={x} />}
            </QuestionCard>
            <QuestionCard id="remote" icon={<KeyRound />} question={Q.remote} state={a.remote}>
              {(x) => <PathChips a={x} />}
            </QuestionCard>
            <QuestionCard
              id="zoneModel"
              icon={<Shapes />}
              question={Q.zoneModel}
              state={a.zoneModel}
              className="md:col-span-2 2xl:col-span-1"
            >
              {(x) => <MiniMatrix a={x} />}
            </QuestionCard>
          </div>
        </section>

        <section aria-labelledby="home-trust">
          <SectionTitle id="home-trust">Visibility and resilience</SectionTitle>
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2 2xl:grid-cols-4">
            <QuestionCard id="monitoring" icon={<Radar />} question={Q.monitoring} state={a.monitoring}>
              {(x) => <ZoneWatchList a={x} />}
            </QuestionCard>
            <QuestionCard id="spof" icon={<Unplug />} question={Q.spof} state={a.spof}>
              {(x) => <SpofBars a={x} />}
            </QuestionCard>
            <QuestionCard id="inventory" icon={<Fingerprint />} question={Q.inventory} state={a.inventory}>
              {(x) => <InventoryBars a={x} />}
            </QuestionCard>
            <QuestionCard id="review" icon={<GitMerge />} question={Q.review} state={a.review}>
              {(x) =>
                x.merges + x.quarantined > 0 ? (
                  <ReviewSplit merges={x.merges} quarantined={x.quarantined} />
                ) : null
              }
            </QuestionCard>
          </div>
        </section>
      </PageBody>
    </PageFrame>
  );
}
