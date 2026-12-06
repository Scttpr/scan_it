import { useEffect } from 'react';
import { useSearchParams } from 'react-router';

import { useSites } from '@/api/queries';
import { loadJson, saveJson } from '@/lib/storage';

const LAST_SITE_KEY = 'site.last';

/**
 * The current site: the `site` URL parameter when valid, else the site this browser used last,
 * else the first site. Remembering the last one keeps a new site (which may sort first) from
 * changing everyone's default.
 */
export function useSite() {
  const [params] = useSearchParams();
  const sites = useSites();
  const wanted = params.get('site');
  const fromUrl = sites.data?.find((s) => s.id === wanted);
  const remembered = loadJson<string>(LAST_SITE_KEY, '');
  const site = fromUrl ?? sites.data?.find((s) => s.id === remembered) ?? sites.data?.[0];
  const chosen = fromUrl?.id;
  useEffect(() => {
    if (chosen) saveJson(LAST_SITE_KEY, chosen);
  }, [chosen]);
  /** True when the URL names the site: a link or the switcher chose it, not a default. */
  const explicit = !!fromUrl;
  return { site, siteId: site?.id, sites, explicit };
}
