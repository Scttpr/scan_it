/** Hook for the retention periods (`scanit.v1.RetentionService`, admin, read-only). */
import { useQuery } from '@tanstack/react-query';

import { useApi } from './context';

export function useRetention() {
  const { retention } = useApi();
  return useQuery({
    queryKey: ['retention'],
    queryFn: async () => (await retention.listRetention({})).classes,
    staleTime: 60_000,
  });
}
