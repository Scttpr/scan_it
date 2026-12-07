import { create } from '@bufbuild/protobuf';
import { createClient } from '@connectrpc/connect';
import { screen, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';

import type { Backend } from '@/api/backend';
import { JobKind, JobStatus } from '@/gen/scanit/v1/collector_pb';
import { AdminService, CollectorSchema, JobRecordSchema } from '@/gen/scanit/v1/query_pb';
import { msToTs } from '@/lib/format';
import { createMockServer } from '@/mock/server';
import { AdminPage } from '@/pages/AdminPage';
import { renderApp, TEST_NOW } from '@/test/render';

/** A mock backend with one more collector, in another site, that has a job. */
function twoSites() {
  const server = createMockServer(() => 'admin', TEST_NOW);
  server.dataset.collectors.push(
    create(CollectorSchema, { id: 'col-elsewhere', name: 'elsewhere-scanner', siteId: 'site-stress' }),
  );
  server.dataset.jobs.unshift(
    create(JobRecordSchema, {
      job: { id: 'job-elsewhere', kind: JobKind.HOST_INVENTORY },
      collectorId: 'col-elsewhere',
      status: JobStatus.PENDING,
      createdAt: msToTs(TEST_NOW),
    }),
  );
  const backend: Backend = {
    mock: true,
    transport: server.transport,
    auth: {
      me: async () => ({ subject: 'admin', email: '', role: 'admin' }),
      login: async () => {},
      logout: async () => {},
    },
  };
  return { server, backend };
}

describe('Jobs tab', () => {
  it('lists the jobs of the current site only', async () => {
    const { backend } = twoSites();
    renderApp(<AdminPage user={{ subject: 'admin', email: '', role: 'admin' }} />, {
      backend,
      route: '/admin?tab=jobs&site=site-lyon',
    });
    const table = await screen.findByRole('table', { name: 'Jobs' });
    expect(within(table).getByText('job-1007')).toBeInTheDocument();
    expect(within(table).queryByText('job-elsewhere')).toBeNull();
    expect(within(table).queryByText('elsewhere-scanner')).toBeNull();
  });

  it('asks the server for one site and gets collector names with the jobs', async () => {
    const { server } = twoSites();
    const admin = createClient(AdminService, server.transport);
    const res = await admin.listJobs({ siteId: 'site-stress', pageSize: 200 });
    expect(res.jobs.map((j) => j.job?.id)).toEqual(['job-elsewhere']);
    expect(res.jobs[0]!.collectorName).toBe('elsewhere-scanner');
  });
});
