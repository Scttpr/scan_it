import './index.css';

import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';

import { loadBackend } from '@/api/backend';
import { initTheme } from '@/lib/theme';

import { App } from './App';

initTheme();

const root = createRoot(document.getElementById('root')!);
void loadBackend().then((backend) => {
  root.render(
    <StrictMode>
      <App backend={backend} />
    </StrictMode>,
  );
});
