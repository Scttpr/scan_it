import type { LucideIcon } from 'lucide-react';
import {
  BrickWallFire,
  CircleHelp,
  CircuitBoard,
  Cpu,
  Database,
  Laptop,
  Monitor,
  MonitorCog,
  Network,
  Printer,
  Radio,
  Router,
  Server,
  ServerCog,
  Smartphone,
  Target,
  Wifi,
} from 'lucide-react';

import { deviceKindLabel } from '@/api/labels';
import { DeviceKind } from '@/gen/scanit/v1/model_pb';
import { cn } from '@/lib/cn';

const ICON: Partial<Record<DeviceKind, LucideIcon>> = {
  [DeviceKind.SERVER]: Server,
  [DeviceKind.WORKSTATION]: Laptop,
  [DeviceKind.SWITCH]: Network,
  [DeviceKind.UNKNOWN_SWITCH]: Network,
  [DeviceKind.ROUTER]: Router,
  [DeviceKind.FIREWALL]: BrickWallFire,
  [DeviceKind.ACCESS_POINT]: Wifi,
  [DeviceKind.PRINTER]: Printer,
  [DeviceKind.IOT]: Radio,
  [DeviceKind.PLC]: Cpu,
  [DeviceKind.HMI]: Monitor,
  [DeviceKind.RTU]: CircuitBoard,
  [DeviceKind.ENGINEERING_STATION]: MonitorCog,
  [DeviceKind.HISTORIAN]: Database,
  [DeviceKind.VIRTUAL_IP]: Target,
  [DeviceKind.MOBILE]: Smartphone,
  [DeviceKind.HYPERVISOR]: ServerCog,
};

/** A device kind as an icon; decorative unless `labelled` (then it carries the kind name). */
export function KindIcon({
  kind,
  size = 14,
  className,
  labelled,
}: {
  kind: DeviceKind;
  size?: number;
  className?: string;
  labelled?: boolean;
}) {
  const Icon = ICON[kind] ?? CircleHelp;
  return labelled ? (
    <Icon size={size} className={cn('shrink-0', className)} role="img" aria-label={deviceKindLabel(kind)} />
  ) : (
    <Icon size={size} className={cn('shrink-0', className)} aria-hidden />
  );
}
