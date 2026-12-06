/** One page crashing must not blank the app: the shell stays and other pages still work. */
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';

import { App } from '@/App';
import { mockBackend } from '@/test/render';

vi.mock('@/pages/HelpPage', () => ({
  HelpPage: () => {
    throw new Error('render bug in the help page');
  },
}));

describe('route error element', () => {
  it('shows the error inside the shell and recovers on navigation', async () => {
    const user = userEvent.setup();
    // React and the router log the caught error; that is expected here.
    const spy = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    window.history.pushState({}, '', '/help');
    render(<App backend={mockBackend('viewer')} />);
    const alert = await screen.findByRole('alert', {}, { timeout: 8000 });
    expect(alert).toHaveTextContent('This page failed to load');
    expect(alert).toHaveTextContent('render bug in the help page');
    expect(screen.getByRole('button', { name: 'Reload the page' })).toBeInTheDocument();
    // The shell is still there, and another page renders.
    await user.click(screen.getAllByRole('link', { name: 'Devices' })[0]!);
    expect(await screen.findByRole('table', { name: 'Devices' }, { timeout: 8000 })).toBeInTheDocument();
    expect(screen.queryByText('This page failed to load')).toBeNull();
    spy.mockRestore();
    warn.mockRestore();
  }, 20000);
});
