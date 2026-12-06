import { useEffect, useRef } from 'react';

import { useDevice } from '@/api/queries';
import { Banner, Button } from '@/components/ui';
import { useSite } from '@/lib/site';
import { useUrlState } from '@/lib/url';

/**
 * A device opened by link may belong to another site than the current one. When the link
 * names no site, the view switches to the device's own site; when it names another one, the
 * mismatch is said, with a way to switch. Shares the device query with the panel.
 *
 * The warning is an alert, and it takes the focus when it appears while the focus is on the
 * panel itself or nowhere (the panel opened by link): otherwise its button would sit behind
 * the whole table in the tab order.
 */
export function DeviceSite({ deviceId }: { deviceId: string }) {
  const device = useDevice(deviceId);
  const owner = device.data?.summary?.siteId;
  const { site, sites, explicit } = useSite();
  const { patch } = useUrlState();
  const ownerSite = sites.data?.find((s) => s.id === owner);
  const other = !!ownerSite && ownerSite.id !== site?.id;
  const button = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    if (other && !explicit) patch({ site: ownerSite.id }, { replace: true });
  }, [other, explicit, ownerSite, patch]);
  const shown = other && explicit;
  useEffect(() => {
    if (!shown) return;
    const el = button.current;
    const now = document.activeElement;
    const panel = el?.closest('aside');
    if (el && (!now || now === document.body || now === panel)) el.focus({ preventScroll: true });
  }, [shown, deviceId]);
  if (!shown) return null;
  return (
    <Banner
      tone="warn"
      role="alert"
      // Clear of the panel's close button (top right).
      className="pr-12"
      action={
        <Button ref={button} size="sm" className="shrink-0" onClick={() => patch({ site: ownerSite.id })}>
          Switch to {ownerSite.name}
        </Button>
      }
    >
      This device belongs to site {ownerSite.name}, not {site?.name}: the lists and the map show {site?.name}.
    </Banner>
  );
}
