import React, { useState } from 'react';
import { motion } from 'framer-motion';
import {
  Bell,
  ShieldAlert,
  Key,
  AlertTriangle,
  Monitor,
  Check,
  ShieldCheck,
  Lock,
} from 'lucide-react';
import { Sidebar } from '../../components/layout/Sidebar';
import { TopNav } from '../../components/layout/TopNav';
import { Card, CardHeader, CardTitle, CardContent } from '../../components/ui/Card';
import { Button } from '../../components/ui/Button';
import { Badge } from '../../components/ui/Badge';
import { useAuth } from '../../hooks/useAuth';

export const SettingsPage: React.FC = () => {
  const { user } = useAuth();
  const [isMobileMenuOpen, setIsMobileMenuOpen] = useState(false);

  // Notification toggles state (UI toggles for Phase 1)
  const [emailAlerts, setEmailAlerts] = useState(true);
  const [threatDigest, setThreatDigest] = useState(false);
  const [loginAlerts, setLoginAlerts] = useState(true);
  const [twoFactorEnforce, setTwoFactorEnforce] = useState(true);

  return (
    <div className="flex min-h-screen bg-[#F4F8FF] text-[#172B4D]">
      <Sidebar
        isMobileOpen={isMobileMenuOpen}
        onMobileClose={() => setIsMobileMenuOpen(false)}
      />

      <div className="flex-1 flex flex-col min-w-0">
        <TopNav
          title="Platform Settings"
          subtitle="Configure system preferences, notifications, and security policies"
          onMobileMenuToggle={() => setIsMobileMenuOpen(!isMobileMenuOpen)}
        />

        <main className="flex-1 p-4 md:p-8 space-y-8 max-w-5xl mx-auto w-full">
          {/* Notifications Section */}
          <motion.div
            initial={{ opacity: 0, y: 15 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.3 }}
          >
            <Card className="border-[#DCE6F1] bg-white shadow-sm">
              <CardHeader>
                <div className="flex items-center gap-2">
                  <Bell className="w-5 h-5 text-[#2563EB]" />
                  <CardTitle className="text-base font-bold text-[#163B70]">
                    Notification Preferences
                  </CardTitle>
                </div>
                <p className="text-xs text-slate-500">
                  Manage how your security operations center (SOC) receives detection alerts.
                </p>
              </CardHeader>

              <CardContent className="space-y-4">
                <div className="flex items-center justify-between p-3.5 rounded-lg bg-[#F4F8FF] border border-[#DCE6F1]">
                  <div className="space-y-0.5">
                    <p className="text-sm font-semibold text-[#163B70]">
                      Critical Phishing Alerts
                    </p>
                    <p className="text-xs text-slate-500">
                      Instant email dispatch whenever high-risk zero-day phishing is detected.
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => setEmailAlerts(!emailAlerts)}
                    className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors duration-200 ease-in-out focus:outline-none ${
                      emailAlerts ? 'bg-[#2563EB]' : 'bg-slate-300'
                    }`}
                  >
                    <span
                      className={`pointer-events-none inline-block h-5 w-5 transform rounded-full bg-white shadow ring-0 transition duration-200 ease-in-out ${
                        emailAlerts ? 'translate-x-5' : 'translate-x-0'
                      }`}
                    />
                  </button>
                </div>

                <div className="flex items-center justify-between p-3.5 rounded-lg bg-[#F4F8FF] border border-[#DCE6F1]">
                  <div className="space-y-0.5">
                    <p className="text-sm font-semibold text-[#163B70]">
                      Suspicious Session & Login Alerts
                    </p>
                    <p className="text-xs text-slate-500">
                      Receive notifications when an authentication attempt occurs from an unrecognized device.
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => setLoginAlerts(!loginAlerts)}
                    className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors duration-200 ease-in-out focus:outline-none ${
                      loginAlerts ? 'bg-[#2563EB]' : 'bg-slate-300'
                    }`}
                  >
                    <span
                      className={`pointer-events-none inline-block h-5 w-5 transform rounded-full bg-white shadow ring-0 transition duration-200 ease-in-out ${
                        loginAlerts ? 'translate-x-5' : 'translate-x-0'
                      }`}
                    />
                  </button>
                </div>

                <div className="flex items-center justify-between p-3.5 rounded-lg bg-[#F4F8FF] border border-[#DCE6F1]">
                  <div className="space-y-0.5">
                    <p className="text-sm font-semibold text-[#163B70]">
                      Weekly Executive Intelligence Digest
                    </p>
                    <p className="text-xs text-slate-500">
                      Summary report of scan volumes, threat vector distribution, and employee resilience.
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => setThreatDigest(!threatDigest)}
                    className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors duration-200 ease-in-out focus:outline-none ${
                      threatDigest ? 'bg-[#2563EB]' : 'bg-slate-300'
                    }`}
                  >
                    <span
                      className={`pointer-events-none inline-block h-5 w-5 transform rounded-full bg-white shadow ring-0 transition duration-200 ease-in-out ${
                        threatDigest ? 'translate-x-5' : 'translate-x-0'
                      }`}
                    />
                  </button>
                </div>
              </CardContent>
            </Card>
          </motion.div>

          {/* Security & Active Session Section */}
          <motion.div
            initial={{ opacity: 0, y: 15 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.3, delay: 0.1 }}
          >
            <Card className="border-[#DCE6F1] bg-white shadow-sm">
              <CardHeader>
                <div className="flex items-center gap-2">
                  <ShieldCheck className="w-5 h-5 text-[#2563EB]" />
                  <CardTitle className="text-base font-bold text-[#163B70]">
                    Security & Session Policies
                  </CardTitle>
                </div>
                <p className="text-xs text-slate-500">
                  Active authentication session parameters and protocol enforcement.
                </p>
              </CardHeader>

              <CardContent className="space-y-4">
                <div className="p-4 rounded-lg bg-[#F4F8FF] border border-[#DCE6F1] space-y-3">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-2.5">
                      <Monitor className="w-4 h-4 text-[#2563EB]" />
                      <span className="text-xs font-semibold text-[#163B70]">Current Active Session</span>
                    </div>
                    <Badge variant="success" dot className="text-[10px]">
                      Active
                    </Badge>
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs text-slate-700 pt-2 border-t border-[#DCE6F1]">
                    <div>
                      <span className="text-[10px] text-slate-500 block uppercase">Client Device</span>
                      <span>Web Console (Chrome / Modern Browser)</span>
                    </div>
                    <div>
                      <span className="text-[10px] text-slate-500 block uppercase">IP Address</span>
                      <span className="font-mono text-[#2563EB]">127.0.0.1 (Localhost / Sandbox)</span>
                    </div>
                    <div>
                      <span className="text-[10px] text-slate-500 block uppercase">Auth Mechanism</span>
                      <span className="font-mono">Bearer JWT (In-Memory)</span>
                    </div>
                  </div>
                </div>

                <div className="p-4 rounded-lg bg-[#F4F8FF] border border-[#DCE6F1] flex items-center justify-between">
                  <div className="space-y-0.5">
                    <p className="text-sm font-semibold text-[#163B70]">
                      Two-Factor Authentication (Argon2 OTP)
                    </p>
                    <p className="text-xs text-slate-500">
                      Mandatory cryptographic 6-digit OTP verification on every login attempt.
                    </p>
                  </div>
                  <Badge variant="info">Enforced System-Wide</Badge>
                </div>
              </CardContent>
            </Card>
          </motion.div>

          {/* API Keys Section (Placeholder for Phase 2) */}
          <motion.div
            initial={{ opacity: 0, y: 15 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.3, delay: 0.15 }}
          >
            <Card className="border-2 border-dashed border-[#DCE6F1] bg-white shadow-sm">
              <CardHeader>
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <Key className="w-5 h-5 text-slate-400" />
                    <CardTitle className="text-base font-bold text-[#163B70]">
                      Enterprise API & SIEM Integration
                    </CardTitle>
                  </div>
                  <Badge variant="muted">Available in Phase 2</Badge>
                </div>
                <p className="text-xs text-slate-500">
                  Connect PhishGuard threat detection streams to Splunk, Microsoft Sentinel, and SOAR automation tools.
                </p>
              </CardHeader>

              <CardContent className="p-6">
                <div className="flex flex-col items-center justify-center text-center p-6 space-y-3">
                  <div className="w-12 h-12 rounded-xl bg-[#F4F8FF] border border-[#DCE6F1] flex items-center justify-center text-slate-500">
                    <Lock className="w-6 h-6" />
                  </div>
                  <p className="text-sm font-medium text-[#163B70]">
                    API Key Generation is Locked for Phase 1
                  </p>
                  <p className="text-xs text-slate-500 max-w-sm">
                    REST API endpoints and webhook dispatchers for automated quarantine and incident triage will be provisioned in Phase 2.
                  </p>
                  <div className="pt-2">
                    <Button variant="secondary" disabled className="text-xs">
                      Create Service Token (Phase 2)
                    </Button>
                  </div>
                </div>
              </CardContent>
            </Card>
          </motion.div>

          {/* Danger Zone (Delete Account Placeholder) */}
          <motion.div
            initial={{ opacity: 0, y: 15 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.3, delay: 0.2 }}
          >
            <Card className="border-red-200 bg-white shadow-sm">
              <CardHeader>
                <div className="flex items-center gap-2">
                  <AlertTriangle className="w-5 h-5 text-red-500" />
                  <CardTitle className="text-base font-bold text-red-600">
                    Danger Zone
                  </CardTitle>
                </div>
                <p className="text-xs text-slate-500">
                  Irreversible administrative operations for this account and organisation.
                </p>
              </CardHeader>

              <CardContent>
                <div className="flex flex-col sm:flex-row sm:items-center justify-between p-4 rounded-lg bg-red-50/50 border border-red-200 gap-4">
                  <div className="space-y-0.5">
                    <p className="text-sm font-semibold text-red-900">
                      Decommission Account
                    </p>
                    <p className="text-xs text-slate-600">
                      Permanently revoke security credentials, sessions, and telemetry audit trails.
                    </p>
                  </div>
                  <Button
                    variant="danger"
                    size="sm"
                    className="text-xs font-semibold whitespace-nowrap"
                    onClick={() => alert('Account deletion is restricted in Phase 1 environment.')}
                  >
                    Delete Account
                  </Button>
                </div>
              </CardContent>
            </Card>
          </motion.div>
        </main>
      </div>
    </div>
  );
};
