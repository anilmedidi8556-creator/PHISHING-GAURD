import React, { useState } from 'react';
import { motion } from 'framer-motion';
import {
  User as UserIcon,
  Mail,
  Building,
  Shield,
  ShieldCheck,
  Calendar,
  Key,
  Lock,
  Eye,
  EyeOff,
  CheckCircle2,
  AlertCircle,
  Save,
} from 'lucide-react';
import { useAuth } from '../../hooks/useAuth';
import { Sidebar } from '../../components/layout/Sidebar';
import { TopNav } from '../../components/layout/TopNav';
import { Card, CardHeader, CardTitle, CardContent } from '../../components/ui/Card';
import { Button } from '../../components/ui/Button';
import { Input } from '../../components/ui/Input';
import { Badge } from '../../components/ui/Badge';
import { getInitials, formatDate, getRoleDisplayName, cn } from '../../utils/helpers';
import api from '../../api/axios';

export const ProfilePage: React.FC = () => {
  const { user } = useAuth();
  const [isMobileMenuOpen, setIsMobileMenuOpen] = useState(false);

  // Change Password state
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showCurrent, setShowCurrent] = useState(false);
  const [showNew, setShowNew] = useState(false);
  const [showConfirm, setShowConfirm] = useState(false);

  const [passwordError, setPasswordError] = useState<string | null>(null);
  const [passwordSuccess, setPasswordSuccess] = useState<string | null>(null);
  const [isUpdatingPassword, setIsUpdatingPassword] = useState(false);

  const initials = getInitials(user?.full_name || 'PhishGuard User');

  // Password strength
  const hasMinLength = newPassword.length >= 8;
  const hasUpper = /[A-Z]/.test(newPassword);
  const hasLower = /[a-z]/.test(newPassword);
  const hasNumber = /[0-9]/.test(newPassword);
  const hasSpecial = /[^A-Za-z0-9]/.test(newPassword);
  const criteria = [hasMinLength, hasUpper, hasLower, hasNumber, hasSpecial].filter(Boolean).length;

  let strengthLabel = 'Weak';
  let strengthColor = 'bg-red-500';
  let strengthLevel = 1;

  if (newPassword.length > 0) {
    if (criteria <= 2) {
      strengthLevel = 1;
      strengthLabel = 'Weak';
      strengthColor = 'bg-red-500';
    } else if (criteria === 3) {
      strengthLevel = 2;
      strengthLabel = 'Fair';
      strengthColor = 'bg-amber-500';
    } else if (criteria === 4) {
      strengthLevel = 3;
      strengthLabel = 'Good';
      strengthColor = 'bg-blue-600';
    } else {
      strengthLevel = 4;
      strengthLabel = 'Strong';
      strengthColor = 'bg-emerald-600';
    }
  }

  const handlePasswordChange = async (e: React.FormEvent) => {
    e.preventDefault();
    setPasswordError(null);
    setPasswordSuccess(null);

    if (!currentPassword) {
      setPasswordError('Please provide your current password.');
      return;
    }
    if (!hasMinLength || criteria < 4) {
      setPasswordError('New password does not meet security complexity requirements.');
      return;
    }
    if (newPassword !== confirmPassword) {
      setPasswordError('New password and confirmation do not match.');
      return;
    }

    setIsUpdatingPassword(true);
    try {
      await api.post('/auth/change-password', {
        current_password: currentPassword,
        new_password: newPassword,
        confirm_password: confirmPassword,
      });

      setPasswordSuccess('Password successfully updated.');
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
    } catch (err: any) {
      const msg =
        err.response?.data?.detail ||
        err.response?.data?.message ||
        'Failed to change password. Please verify your current password.';
      setPasswordError(typeof msg === 'string' ? msg : 'Password change failed.');
    } finally {
      setIsUpdatingPassword(false);
    }
  };

  return (
    <div className="flex min-h-screen bg-[#F4F8FF] text-[#172B4D]">
      <Sidebar
        isMobileOpen={isMobileMenuOpen}
        onMobileClose={() => setIsMobileMenuOpen(false)}
      />

      <div className="flex-1 flex flex-col min-w-0">
        <TopNav
          title="Security Profile"
          subtitle="User identity, credentials, and verification status"
          onMobileMenuToggle={() => setIsMobileMenuOpen(!isMobileMenuOpen)}
        />

        <main className="flex-1 p-4 md:p-8 space-y-8 max-w-5xl mx-auto w-full">
          {/* Profile Overview Card */}
          <motion.div
            initial={{ opacity: 0, y: 15 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.3 }}
          >
            <Card className="border-[#DCE6F1] bg-white shadow-sm overflow-hidden">
              <div className="h-28 bg-gradient-to-r from-blue-50 via-indigo-50 to-blue-100 border-b border-[#DCE6F1] relative">
              </div>

              <CardContent className="px-6 pb-6 pt-0 relative">
                <div className="flex flex-col sm:flex-row items-start sm:items-end justify-between -mt-12 mb-6 gap-4">
                  <div className="flex items-end gap-4">
                    {/* Circle Avatar */}
                    <div className="w-24 h-24 rounded-2xl bg-[#2563EB] text-white font-bold text-2xl flex items-center justify-center border-4 border-white shadow-md">
                      {initials}
                    </div>

                    <div className="space-y-1 mb-1">
                      <div className="flex items-center gap-2">
                        <h2 className="text-xl md:text-2xl font-bold text-[#163B70]">
                          {user?.full_name || 'PhishGuard Analyst'}
                        </h2>
                        {user?.is_verified ? (
                          <Badge variant="success" className="text-xs gap-1">
                            <ShieldCheck className="w-3.5 h-3.5" />
                            <span>Verified</span>
                          </Badge>
                        ) : (
                          <Badge variant="warning" className="text-xs">
                            Verification Pending
                          </Badge>
                        )}
                      </div>
                      <p className="text-xs text-slate-500 font-mono">
                        {user?.email || 'analyst@enterprise.com'}
                      </p>
                    </div>
                  </div>

                  <Badge variant="info" className="text-xs py-1 px-3 uppercase tracking-wider">
                    {getRoleDisplayName(user?.role || 'organisation_user')}
                  </Badge>
                </div>

                {/* Profile Details Grid */}
                <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-4 pt-4 border-t border-[#DCE6F1]">
                  <div className="p-3.5 rounded-lg bg-[#F4F8FF] border border-[#DCE6F1] flex items-center gap-3">
                    <div className="w-9 h-9 rounded-lg bg-blue-100 flex items-center justify-center text-[#2563EB] shrink-0">
                      <Building className="w-4 h-4" />
                    </div>
                    <div>
                      <span className="text-[10px] text-slate-500 uppercase tracking-wider block">
                        Organisation
                      </span>
                      <span className="text-sm font-semibold text-[#163B70]">
                        {user?.organisation_name || 'Cyber Defense Org'}
                      </span>
                    </div>
                  </div>

                  <div className="p-3.5 rounded-lg bg-[#F4F8FF] border border-[#DCE6F1] flex items-center gap-3">
                    <div className="w-9 h-9 rounded-lg bg-blue-100 flex items-center justify-center text-[#2563EB] shrink-0">
                      <Shield className="w-4 h-4" />
                    </div>
                    <div>
                      <span className="text-[10px] text-slate-500 uppercase tracking-wider block">
                        Security Role
                      </span>
                      <span className="text-sm font-semibold text-[#163B70]">
                        {getRoleDisplayName(user?.role || 'organisation_user')}
                      </span>
                    </div>
                  </div>

                  <div className="p-3.5 rounded-lg bg-[#F4F8FF] border border-[#DCE6F1] flex items-center gap-3">
                    <div className="w-9 h-9 rounded-lg bg-blue-100 flex items-center justify-center text-[#2563EB] shrink-0">
                      <Calendar className="w-4 h-4" />
                    </div>
                    <div>
                      <span className="text-[10px] text-slate-500 uppercase tracking-wider block">
                        Account Created
                      </span>
                      <span className="text-sm font-semibold text-[#163B70]">
                        {formatDate(user?.created_at || new Date().toISOString())}
                      </span>
                    </div>
                  </div>
                </div>
              </CardContent>
            </Card>
          </motion.div>

          {/* Change Password Card */}
          <motion.div
            initial={{ opacity: 0, y: 15 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.3, delay: 0.1 }}
          >
            <Card className="border-[#DCE6F1] bg-white shadow-sm">
              <CardHeader>
                <div className="flex items-center gap-2">
                  <Key className="w-5 h-5 text-[#2563EB]" />
                  <CardTitle className="text-base font-bold text-[#163B70]">
                    Update Master Password
                  </CardTitle>
                </div>
                <p className="text-xs text-slate-500">
                  Ensure your new password contains uppercase, lowercase, numbers, and special symbols.
                </p>
              </CardHeader>

              <CardContent>
                {/* Success Message */}
                {passwordSuccess && (
                  <div className="mb-5 p-3.5 rounded-lg bg-emerald-50 border border-emerald-200 flex items-center gap-2.5 text-emerald-800 text-xs">
                    <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0" />
                    <span>{passwordSuccess}</span>
                  </div>
                )}

                {/* Error Message */}
                {passwordError && (
                  <div className="mb-5 p-3.5 rounded-lg bg-red-50 border border-red-200 flex items-center gap-2.5 text-red-800 text-xs">
                    <AlertCircle className="w-4 h-4 text-red-600 shrink-0" />
                    <span>{passwordError}</span>
                  </div>
                )}

                <form onSubmit={handlePasswordChange} className="space-y-4 max-w-xl">
                  <Input
                    label="Current Password"
                    type={showCurrent ? 'text' : 'password'}
                    placeholder="Enter current password"
                    value={currentPassword}
                    onChange={(e) => setCurrentPassword(e.target.value)}
                    leftIcon={<Lock className="w-4 h-4" />}
                    rightIcon={
                      <button
                        type="button"
                        onClick={() => setShowCurrent(!showCurrent)}
                        className="text-slate-400 hover:text-[#2563EB]"
                      >
                        {showCurrent ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                      </button>
                    }
                    required
                  />

                  <Input
                    label="New Password"
                    type={showNew ? 'text' : 'password'}
                    placeholder="Enter new strong password"
                    value={newPassword}
                    onChange={(e) => setNewPassword(e.target.value)}
                    leftIcon={<Lock className="w-4 h-4" />}
                    rightIcon={
                      <button
                        type="button"
                        onClick={() => setShowNew(!showNew)}
                        className="text-slate-400 hover:text-[#2563EB]"
                      >
                        {showNew ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                      </button>
                    }
                    required
                  />

                  {/* Password Strength Indicator */}
                  {newPassword.length > 0 && (
                    <div className="space-y-1.5">
                      <div className="flex items-center justify-between text-xs">
                        <span className="text-slate-500">Strength:</span>
                        <span className={cn('font-semibold font-mono text-[11px]', strengthColor)}>
                          {strengthLabel}
                        </span>
                      </div>
                      <div className="grid grid-cols-4 gap-1.5 h-1.5">
                        {[1, 2, 3, 4].map((level) => (
                          <div
                            key={level}
                            className={cn(
                              'rounded-full transition-all duration-300',
                              strengthLevel >= level ? strengthColor : 'bg-[#DCE6F1]'
                            )}
                          />
                        ))}
                      </div>
                    </div>
                  )}

                  <Input
                    label="Confirm New Password"
                    type={showConfirm ? 'text' : 'password'}
                    placeholder="Re-enter new password"
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                    leftIcon={<Lock className="w-4 h-4" />}
                    rightIcon={
                      <button
                        type="button"
                        onClick={() => setShowConfirm(!showConfirm)}
                        className="text-slate-400 hover:text-[#2563EB]"
                      >
                        {showConfirm ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                      </button>
                    }
                    required
                  />

                  <div className="pt-2">
                    <Button
                      type="submit"
                      className="px-6 h-10 text-xs font-semibold"
                      isLoading={isUpdatingPassword}
                      leftIcon={<Save className="w-3.5 h-3.5" />}
                    >
                      Update Password
                    </Button>
                  </div>
                </form>
              </CardContent>
            </Card>
          </motion.div>
        </main>
      </div>
    </div>
  );
};
