import { useEffect } from 'react';

import { useDevice } from '@/api/queries';
import { Banner, Button } from '@/components/ui';
import { useSite } from '@/lib/site';
import { useUrlState } from '@/lib/url';

/**
 * A device opened by link may belong to another site than the current one. When the link
 * names no site, the view switches to the device's own site; when it names another one, the
 * mismatch is said, with a way to switch. Shares the device query with the panel.
 */
export function DeviceSite({ deviceId }: { deviceId: string }) {
  const device = useDevice(deviceId);
  const owner = device.data?.summary?.siteId;
  const { site, sites, explicit } = useSite();
  const { patch } = useUrlState();
  const ownerSite = sites.data?.find((s) => s.id === owner);
  const other = !!ownerSite && ownerSite.id !== site?.id;
  useEffect(() => {
    if (other && !explicit) patch({ site: ownerSite.id }, { replace: true });
  }, [other, explicit, ownerSite, patch]);
  if (!other || !explicit) return null;
  return (
    <Banner
      tone="warn"
      action={
        <Button size="sm" onClick={() => patch({ site: ownerSite.id })}>
          Switch to {ownerSite.name}
        </Button>
      }
    >
      This device belongs to site {ownerSite.name}, not {site?.name}: the lists and the map show {site?.name}.
    </Banner>
  );
}
