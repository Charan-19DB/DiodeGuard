import { useState } from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { getStoredUser, getToken } from './api/client';
import { useTheme } from './hooks/useTheme';
import { useWebSocket } from './hooks/useWebSocket';
import Layout from './components/Layout';
import LoginPage from './pages/LoginPage';
import DashboardPage from './pages/DashboardPage';
import AlertsPage from './pages/AlertsPage';
import FlowsPage from './pages/FlowsPage';
import ModelsPage from './pages/ModelsPage';
import SimulatorPage from './pages/SimulatorPage';

function ProtectedApp({ user, onLogout }) {
  const { dark, toggleTheme } = useTheme();
  const [latestEvent, setLatestEvent] = useState(null);
  const wsStatus = useWebSocket((msg) => setLatestEvent(msg));

  if (!getToken() || !user) {
    return <Navigate to="/login" replace />;
  }

  return (
    <Routes>
      <Route
        element={
          <Layout
            user={user}
            wsStatus={wsStatus}
            dark={dark}
            toggleTheme={toggleTheme}
            onLogout={onLogout}
          />
        }
      >
        <Route path="/" element={<DashboardPage latestEvent={latestEvent} />} />
        <Route path="/alerts" element={<AlertsPage latestEvent={latestEvent} />} />
        <Route path="/flows" element={<FlowsPage />} />
        <Route path="/models" element={<ModelsPage />} />
        <Route
          path="/simulator"
          element={
            user.role === 'admin' ? <SimulatorPage /> : <Navigate to="/" replace />
          }
        />
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}

export default function App() {
  const [user, setUser] = useState(() => getStoredUser());
  useTheme();

  return (
    <BrowserRouter>
      <Routes>
        <Route path="/login" element={<LoginPage onLogin={(u) => setUser(u)} />} />
        <Route
          path="/*"
          element={<ProtectedApp user={user} onLogout={() => setUser(null)} />}
        />
      </Routes>
    </BrowserRouter>
  );
}
