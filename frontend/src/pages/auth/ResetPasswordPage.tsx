import React, { useState } from 'react';
import { useLocation, useNavigate, Link } from 'react-router-dom';
import { motion } from 'framer-motion';
import {
  Key,
  Lock,
  Eye,
  EyeOff,
  CheckCircle2,
  XCircle,
  AlertCircle,
  ArrowRight,
  ArrowLeft,
} from 'lucide-react';
import { useAuth } from '../../hooks/useAuth';
import { Button } from '../../components/ui/Button';
import { Input } from '../../components/ui/Input';
import { Card, CardContent } from '../../components/ui/Card';
import { cn } from '../../utils/helpers';

export const ResetPasswordPage: React.FC = () => {
  const location = useLocation();
  const navigate = useNavigate();
  const { resetPassword } = useAuth();

  const query = new URLSearchParams(location.search);
  const emailParam = query.get('email') || '';
  const otpParam = query.get('otp') || '';

  const [email, setEmail] = useState(emailParam);
  const [otp, setOtp] = useState(otpParam);
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState(false);
  const [isLoading, setIsLoading] = useState(false);

  // Strength calculations
  const hasMinLength = newPassword.length >= 8;
  const hasUpperCase = /[A-Z]/.test(newPassword);
  const hasLowerCase = /[a-z]/.test(newPassword);
  const hasNumber = /[0-9]/.test(newPassword);
  const hasSpecial = /[^A-Za-z0-9]/.test(newPassword);

  const criteriaCount = [hasMinLength, hasUpperCase, hasLowerCase, hasNumber, hasSpecial].filter(
    Boolean
  ).length;

  let strengthLevel = 0;
  let strengthLabel = 'Weak';
  let strengthColor = 'bg-red-500';

  if (newPassword.length > 0) {
    if (criteriaCount <= 2) {
      strengthLevel = 1;
      strengthLabel = 'Weak';
      strengthColor = 'bg-red-500';
    } else if (criteriaCount === 3) {
      strengthLevel = 2;
      strengthLabel = 'Fair';
      strengthColor = 'bg-amber-500';
    } else if (criteriaCount === 4) {
      strengthLevel = 3;
      strengthLabel = 'Good';
      strengthColor = 'bg-cyan';
    } else if (criteriaCount === 5) {
      strengthLevel = 4;
      strengthLabel = 'Strong';
      strengthColor = 'bg-emerald-500';
    }
  }

  const validate = () => {
    if (!email) {
      setError('Email address is missing.');
      return false;
    }
    if (!otp) {
      setError('Verification code is missing.');
      return false;
    }
    if (!hasMinLength || criteriaCount < 4) {
      setError('Password must satisfy cybersecurity complexity requirements.');
      return false;
    }
    if (newPassword !== confirmPassword) {
      setError('New passwords do not match.');
      return false;
    }
    return true;
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    if (!validate()) return;

    setIsLoading(true);
    try {
      await resetPassword(email, otp, newPassword, confirmPassword);
      setSuccess(true);
      setTimeout(() => {
        navigate('/login', {
          state: { message: 'Password has been reset successfully. Please sign in.' },
        });
      }, 1800);
    } catch (err: any) {
      const msg =
        err.response?.data?.detail ||
        err.response?.data?.message ||
        'Failed to reset password. The code may be invalid or expired.';
      setError(typeof msg === 'string' ? msg : 'Password reset failed.');
    } finally {
      setIsLoading(false);
    }
  };

  return (
    <div className="min-h-screen w-full flex items-center justify-center bg-[#F4F8FF] px-4 py-12">
      <motion.div
        initial={{ opacity: 0, y: 15 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.4 }}
        className="w-full max-w-md relative z-10"
      >
        <Card className="border border-[#DCE6F1] bg-white shadow-lg rounded-2xl">
          <CardContent className="p-8">
            <div className="flex flex-col items-center text-center mb-6">
              <div className="w-14 h-14 rounded-2xl bg-[#EFF6FF] border border-[#DCE6F1] flex items-center justify-center mb-4 shadow-sm">
                <Key className="w-7 h-7 text-[#2563EB]" />
              </div>
              <h2 className="text-xl font-bold tracking-tight text-[#163B70]">
                Set New Master Password
              </h2>
              <p className="text-xs text-slate-500 mt-1">
                Enter your new zero-trust authentication password
              </p>
            </div>

            {/* Success toast banner */}
            {success && (
              <div className="mb-6 p-4 rounded-lg bg-emerald-50 border border-emerald-200 flex items-start gap-3 text-emerald-800 text-xs">
                <CheckCircle2 className="w-5 h-5 text-emerald-600 shrink-0 mt-0.5" />
                <div>
                  <p className="font-semibold text-emerald-700">Password Updated Successfully</p>
                  <p className="text-slate-600 mt-0.5">Redirecting you to the sign-in console...</p>
                </div>
              </div>
            )}

            {/* Error banner */}
            {error && (
              <div className="mb-6 p-3.5 rounded-lg bg-red-50 border border-red-200 flex items-start gap-2.5 text-red-700 text-xs">
                <AlertCircle className="w-4 h-4 text-red-600 shrink-0 mt-0.5" />
                <div className="font-medium">{error}</div>
              </div>
            )}

            {!success && (
              <form onSubmit={handleSubmit} className="space-y-4">
                {!emailParam && (
                  <Input
                    label="Email"
                    type="email"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    required
                  />
                )}

                {!otpParam && (
                  <Input
                    label="Verification Code (OTP)"
                    placeholder="6-digit code"
                    value={otp}
                    onChange={(e) => setOtp(e.target.value)}
                    required
                  />
                )}

                <Input
                  label="New Password"
                  type={showPassword ? 'text' : 'password'}
                  placeholder="Min 8 characters"
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  leftIcon={<Lock className="w-4 h-4" />}
                  rightIcon={
                    <button
                      type="button"
                      onClick={() => setShowPassword(!showPassword)}
                      className="text-slate-400 hover:text-[#2563EB] transition-colors"
                    >
                      {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                    </button>
                  }
                  required
                />

                {/* Password Strength Indicator */}
                {newPassword.length > 0 && (
                  <div className="space-y-1.5 pt-1">
                    <div className="flex items-center justify-between text-xs">
                      <span className="text-slate-500">Strength:</span>
                      <span
                        className={cn(
                          'font-semibold text-[11px]',
                          strengthLevel === 1 && 'text-red-600',
                          strengthLevel === 2 && 'text-amber-600',
                          strengthLevel === 3 && 'text-[#2563EB]',
                          strengthLevel === 4 && 'text-emerald-600'
                        )}
                      >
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
                  type={showConfirmPassword ? 'text' : 'password'}
                  placeholder="Re-enter password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  leftIcon={<Lock className="w-4 h-4" />}
                  rightIcon={
                    <button
                      type="button"
                      onClick={() => setShowConfirmPassword(!showConfirmPassword)}
                      className="text-slate-400 hover:text-[#2563EB] transition-colors"
                    >
                      {showConfirmPassword ? (
                        <EyeOff className="w-4 h-4" />
                      ) : (
                        <Eye className="w-4 h-4" />
                      )}
                    </button>
                  }
                  required
                />

                <div className="pt-2">
                  <Button
                    type="submit"
                    className="w-full h-11 text-sm font-semibold tracking-wide bg-[#2563EB] hover:bg-[#1D4ED8] text-white"
                    isLoading={isLoading}
                    rightIcon={<ArrowRight className="w-4 h-4" />}
                  >
                    Reset & Secure Account
                  </Button>
                </div>
              </form>
            )}

            <div className="mt-8 pt-6 border-t border-[#DCE6F1] text-center">
              <Link
                to="/login"
                className="inline-flex items-center gap-1.5 text-xs text-slate-500 hover:text-[#163B70] transition-colors font-medium"
              >
                <ArrowLeft className="w-3.5 h-3.5" />
                <span>Return to Sign In</span>
              </Link>
            </div>
          </CardContent>
        </Card>
      </motion.div>
    </div>
  );
};
