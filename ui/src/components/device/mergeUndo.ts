import { toast } from '@/components/ui/toast';

/** What undoing a merge gives back, and what it cannot (docs/operations.md, "Undo"). */
export function undoDescription(merged: string, survivor: string): string {
  return (
    `"${merged}" becomes a separate device again with its identifiers, characteristics, interfaces, ` +
    `services, software, processes, evidence, cabling and the flows that moved with it; "${survivor}" ` +
    `gets back the characteristics the merge replaced. Flows both devices had with the same peer stay ` +
    `counted on "${survivor}", and what it learned after the merge stays with it. The pair goes back ` +
    `to the review queue, and the undo is recorded in the audit log.`
  );
}

/** The confirmation after an undo. */
export function toastUndone(name: string) {
  toast('Merge undone', `"${name}" is a separate device again. The pair is back in the review queue.`);
}
