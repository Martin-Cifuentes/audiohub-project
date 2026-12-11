import { useSessionState } from './hooks/useSessionState';
import { AuthScreen } from './screens/AuthScreen';
import { LockedScreen } from './screens/LockedScreen';
import { MainScreen } from './screens/MainScreen';

export function App() {
  const { sessionState, setSessionState } = useSessionState();

  if (!sessionState) {
    return (
      <main className="container">
        <div className="card">
          <p className="muted">Iniciando verificación de licencia...</p>
        </div>
      </main>
    );
  }

  return (
    <main className="container">
      {sessionState.status === 'unauthenticated' && (
        <AuthScreen
          deviceIdShort={sessionState.device_id_short}
          onAuthenticated={setSessionState}
        />
      )}

      {sessionState.status === 'active' && (
        <MainScreen
          deviceIdShort={sessionState.device_id_short}
          remainingSeconds={sessionState.remaining_seconds}
          offlineMode={sessionState.offline_mode}
          onUnlinked={setSessionState}
        />
      )}

      {sessionState.status === 'locked' && (
        <LockedScreen
          deviceIdShort={sessionState.device_id_short}
          reason={sessionState.reason}
          message={sessionState.message}
          onStateChange={setSessionState}
        />
      )}
    </main>
  );
}

export default App;
