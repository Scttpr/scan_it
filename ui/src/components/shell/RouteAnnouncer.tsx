/**
 * Document title per route, and a polite announcement when the page changes: a client-side
 * navigation is otherwise silent for screen-reader users (WCAG 2.4.2, 4.1.3).
 */
import { useEffect, useRef, useState } from 'react';
import { useLocation } from 'react-router';

import { pageFor } from './nav';

export const APP_NAME = 'scanit';

export function titleFor(pathname: string): string {
  const page = pageFor(pathname);
  if (!page) return 'Page not found';
  return pathname === page.to ? page.label : `Detail · ${page.label}`;
}

/** Sets `document.title` to "<title> · scanit". */
export function useDocumentTitle(title: string | undefined) {
  useEffect(() => {
    if (title) document.title = `${title} · ${APP_NAME}`;
  }, [title]);
}

export function RouteAnnouncer() {
  const { pathname } = useLocation();
  const title = titleFor(pathname);
  const [message, setMessage] = useState('');
  const first = useRef(true);
  useDocumentTitle(title);
  useEffect(() => {
    // The first page of the session is announced by the browser itself.
    if (first.current) {
      first.current = false;
      return;
    }
    setMessage(title);
  }, [title]);
  return (
    <div role="status" aria-live="polite" aria-atomic className="sr-only">
      {message}
    </div>
  );
}
