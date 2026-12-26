import { Navigate, Route, Routes } from 'react-router-dom';
import { AppShell } from './components/layout/AppShell';
import { DashboardPage } from './pages/DashboardPage';
import { PhishingPage } from './pages/PhishingPage';
import { SpamSmsPage } from './pages/SpamSmsPage';
import { FakeProfilePage } from './pages/FakeProfilePage';
import { ThreatMapPage } from './pages/ThreatMapPage';
import { ReportsPage } from './pages/ReportsPage';

export default function App() {
  return (
    <AppShell>
      <Routes>
        <Route path="/" element={<DashboardPage />} />
        <Route path="/phishing" element={<PhishingPage />} />
        <Route path="/spam-sms" element={<SpamSmsPage />} />
        <Route path="/fake-profile" element={<FakeProfilePage />} />
        <Route path="/threat-map" element={<ThreatMapPage />} />
        <Route path="/reports" element={<ReportsPage />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </AppShell>
  );
}
