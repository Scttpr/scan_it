import { ArrowLeft } from 'lucide-react';
import { Link, useNavigate, useParams } from 'react-router';

import { ConversationPanel } from '@/components/ConversationPanel';
import { DevicePanel } from '@/components/DevicePanel';
import { DeviceSite } from '@/components/DeviceSite';
import { SidePanel } from '@/components/SidePanel';
import { useGlobalSearch, useUrlState } from '@/lib/url';

/** Full-page device view with its own URL: /devices/:id */
export function DevicePage() {
  const { id = '' } = useParams();
  const navigate = useNavigate();
  const global = useGlobalSearch();
  const { params, patch } = useUrlState();
  const sel = params.get('sel') ?? '';
  const go = (deviceId: string) =>
    navigate({ pathname: `/devices/${encodeURIComponent(deviceId)}`, search: global });
  return (
    <div className="relative flex min-h-0 flex-1 flex-col">
      <h1 className="sr-only">Device</h1>
      <div className="border-b border-border bg-surface px-4 py-1.5">
        <Link
          to={{ pathname: '/devices', search: global }}
          className="inline-flex items-center gap-1 rounded text-sm text-muted hover:text-fg"
        >
          <ArrowLeft size={14} aria-hidden /> All devices
        </Link>
      </div>
      <DeviceSite deviceId={id} />
      <div className="mx-auto flex min-h-0 w-full max-w-[96rem] flex-1 flex-col border-x border-border bg-surface">
        <DevicePanel
          page
          deviceId={id}
          actions={{
            onOpenConversation: (c) => patch({ sel: `c:${c}` }),
            onOpenDevice: go,
            onOpenExternal: (x) =>
              navigate({
                pathname: '/external',
                search: `${global}${global ? '&' : '?'}sel=${encodeURIComponent(`x:${x}`)}`,
              }),
            onResolvedId: (d) =>
              navigate({ pathname: `/devices/${encodeURIComponent(d)}`, search: global }, { replace: true }),
            onShowOnMap: () =>
              navigate(`/map${global}${global ? '&' : '?'}sel=${encodeURIComponent(`d:${id}`)}`),
            back: (
              <Link
                to={{ pathname: '/devices', search: global }}
                className="inline-flex h-7 items-center gap-1.5 rounded-md border border-border px-2 text-sm font-medium text-fg hover:bg-surface-3"
              >
                <ArrowLeft size={14} aria-hidden /> Back to all devices
              </Link>
            ),
          }}
        />
      </div>
      {sel.startsWith('c:') && (
        <SidePanel label="Conversation details" onClose={() => patch({ sel: null })} panelKey={sel}>
          <ConversationPanel
            conversationId={sel.slice(2)}
            onOpenDevice={go}
            onOpenExternal={() => undefined}
          />
        </SidePanel>
      )}
    </div>
  );
}
