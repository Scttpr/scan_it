import { act, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';

import { toastUndone } from '@/components/device/mergeUndo';

import { Toaster } from './toast';

describe('Toaster', () => {
  it('announces a confirmation and can be dismissed', async () => {
    const user = userEvent.setup();
    render(<Toaster />);
    act(() => toastUndone('nas-01'));
    const region = screen.getByRole('region', { name: 'Notifications' });
    expect(region).toHaveTextContent('Merge undone');
    expect(region).toHaveTextContent('"nas-01" is a separate device again');
    await user.click(screen.getByRole('button', { name: 'Dismiss' }));
    expect(region).not.toHaveTextContent('Merge undone');
  });
});
