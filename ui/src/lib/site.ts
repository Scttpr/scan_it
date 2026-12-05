import { useSearchParams } from 'react-router';

import { useSites } from '@/api/queries';

/** The current site: the `site` URL parameter when valid, else the first site. */
export function useSite() {
  const [params] = useSearchParams();
  const sites = useSites();
  const wanted = params.get('site');
  const site = sites.data?.find((s) => s.id === wanted) ?? sites.data?.[0];
  return { site, siteId: site?.id, sites };
}
