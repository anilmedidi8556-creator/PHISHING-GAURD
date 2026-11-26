import React from 'react';
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import { AuthProvider } from './contexts/AuthContext';
import { ProtectedRoute } from './components/common/ProtectedRoute';

// Auth Pages
import { LoginPage } from './pages/auth/LoginPage';
import { RegisterPage } from './pages/auth/RegisterPage';
import { OTPVerificationPage } from './pages/auth/OTPVerificationPage';
import { ForgotPasswordPage } from './pages/auth/ForgotPasswordPage';
import { ResetPasswordPage } from './pages/auth/ResetPasswordPage';

// Dashboard Pages
import { DashboardPage } from './pages/dashboard/DashboardPage';
import { ProfilePage } from './pages/dashboard/ProfilePage';
import { SettingsPage } from './pages/dashboard/SettingsPage';

// Phase 2 Detection Suite Pages
import { EmailScannerPage } from './pages/dashboard/EmailScannerPage';
import { UrlScannerPage } from './pages/dashboard/UrlScannerPage';
import { AttachmentScannerPage } from './pages/dashboard/AttachmentScannerPage';
import { ModelPerformancePage } from './pages/dashboard/ModelPerformancePage';
import { ExplainabilityPage } from './pages/dashboard/ExplainabilityPage';
import { ThreatIntelPage } from './pages/dashboard/ThreatIntelPage';

// Phase 3 Email Gateway Pages
import { EmailGatewayPage } from './pages/dashboard/EmailGatewayPage';
import { QuarantinePage } from './pages/dashboard/QuarantinePage';
import { GatewaySettingsPage } from './pages/dashboard/GatewaySettingsPage';
import { EmailIntegrationsPage } from './pages/dashboard/EmailIntegrationsPage';

// Phase 4 Federated Learning Pages
import { FederatedLearningPage } from './pages/dashboard/FederatedLearningPage';

// Phase 6 Evaluation & Research Pages
import { ResearchDashboardPage } from './pages/dashboard/ResearchDashboardPage';

export const App: React.FC = () => {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Routes>
          {/* Public Auth Routes */}
          <Route path="/login" element={<LoginPage />} />
          <Route path="/register" element={<RegisterPage />} />
          <Route path="/verify-otp" element={<OTPVerificationPage />} />
          <Route path="/forgot-password" element={<ForgotPasswordPage />} />
          <Route path="/reset-password" element={<ResetPasswordPage />} />

          {/* Protected Dashboard Routes */}
          <Route
            path="/dashboard"
            element={
              <ProtectedRoute>
                <DashboardPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/profile"
            element={
              <ProtectedRoute>
                <ProfilePage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/settings"
            element={
              <ProtectedRoute>
                <SettingsPage />
              </ProtectedRoute>
            }
          />

          {/* Protected Phase 2 Detection Routes */}
          <Route
            path="/email-scan"
            element={
              <ProtectedRoute>
                <EmailScannerPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/email"
            element={
              <ProtectedRoute>
                <EmailScannerPage />
              </ProtectedRoute>
            }
          />

          <Route
            path="/url-scan"
            element={
              <ProtectedRoute>
                <UrlScannerPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/url"
            element={
              <ProtectedRoute>
                <UrlScannerPage />
              </ProtectedRoute>
            }
          />

          <Route
            path="/attachment-scan"
            element={
              <ProtectedRoute>
                <AttachmentScannerPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/attachment"
            element={
              <ProtectedRoute>
                <AttachmentScannerPage />
              </ProtectedRoute>
            }
          />

          <Route
            path="/models"
            element={
              <ProtectedRoute>
                <ModelPerformancePage />
              </ProtectedRoute>
            }
          />

          <Route
            path="/explainability"
            element={
              <ProtectedRoute>
                <ExplainabilityPage />
              </ProtectedRoute>
            }
          />

          <Route
            path="/threat-intel"
            element={
              <ProtectedRoute>
                <ThreatIntelPage />
              </ProtectedRoute>
            }
          />

          {/* Phase 3 Gateway Routes */}
          <Route
            path="/gateway"
            element={
              <ProtectedRoute>
                <EmailGatewayPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/gateway/integrations"
            element={
              <ProtectedRoute>
                <EmailIntegrationsPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/gmail"
            element={
              <ProtectedRoute>
                <EmailIntegrationsPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/integrations"
            element={
              <ProtectedRoute>
                <EmailIntegrationsPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/email-integrations"
            element={
              <ProtectedRoute>
                <EmailIntegrationsPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/email-accounts"
            element={
              <ProtectedRoute>
                <EmailIntegrationsPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/inbox-monitoring"
            element={
              <ProtectedRoute>
                <EmailIntegrationsPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/quarantine"
            element={
              <ProtectedRoute>
                <QuarantinePage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/gateway/settings"
            element={
              <ProtectedRoute>
                <GatewaySettingsPage />
              </ProtectedRoute>
            }
          />

          {/* Phase 4 Federated Learning Routes */}
          <Route
            path="/federated"
            element={
              <ProtectedRoute>
                <FederatedLearningPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/federated-learning"
            element={
              <ProtectedRoute>
                <FederatedLearningPage />
              </ProtectedRoute>
            }
          />

          {/* Phase 6 Research & Evaluation Routes */}
          <Route
            path="/dashboard/research"
            element={
              <ProtectedRoute>
                <ResearchDashboardPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/research"
            element={
              <ProtectedRoute>
                <ResearchDashboardPage />
              </ProtectedRoute>
            }
          />

          {/* Fallback routes */}
          <Route path="/" element={<Navigate to="/dashboard" replace />} />
          <Route path="*" element={<Navigate to="/dashboard" replace />} />
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  );
};

export default App;
