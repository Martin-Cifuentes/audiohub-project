import { invoke } from '@tauri-apps/api/core';
import { useEffect, useState } from 'react';
import { AdminLoginScreen } from './screens/AdminLoginScreen';
import { UsersDashboardScreen } from './screens/UsersDashboardScreen';

export function App() {
  const [authenticated, setAuthenticated] = useState<boolean | null>(null);

  useEffect(() => {
    invoke<boolean>('is_authenticated')
      .then(setAuthenticated)
      .catch(() => setAuthenticated(false));
  }, []);

  if (authenticated === null) {
    return <div className="login-wrap muted">Cargando consola...</div>;
  }

  if (!authenticated) {
    return <AdminLoginScreen onLoggedIn={() => setAuthenticated(true)} />;
  }

  return <UsersDashboardScreen onLogout={() => setAuthenticated(false)} />;
}

export default App;
