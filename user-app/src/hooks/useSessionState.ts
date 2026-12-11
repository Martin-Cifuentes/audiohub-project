import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';
import { useEffect, useState } from 'react';
import type { UiSessionState } from '../types/ipc';

export function useSessionState() {
  const [sessionState, setSessionState] = useState<UiSessionState | null>(null);

  useEffect(() => {
    let mounted = true;

    invoke<UiSessionState>('get_initial_state')
      .then((initial) => {
        if (mounted) setSessionState(initial);
      })
      .catch(() => {
        if (mounted) {
          setSessionState({
            status: 'unauthenticated',
            device_id_short: 'desconocido',
          });
        }
      });

    const unlistenPromise = listen<UiSessionState>(
      'session-state-changed',
      (event) => {
        if (mounted) {
          setSessionState(event.payload);
        }
      }
    );

    return () => {
      mounted = false;
      void unlistenPromise.then((unlisten) => unlisten());
    };
  }, []);

  return { sessionState, setSessionState };
}
