import React, { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { motion } from 'framer-motion';
import {
  Shield,
  User,
  Building,
  Mail,
  Lock,
  Eye,
  EyeOff,
  CheckCircle2,
  XCircle,
  AlertCircle,
  ArrowRight,
} from 'lucide-react';
import { useAuth } from '../../hooks/useAuth';
import { Button } from '../../components/ui/Button';
import { Input } from '../../components/ui/Input';
import { Card, CardContent } from '../../components/ui/Card';
import { cn } from '../../utils/helpers';

export const RegisterPage: React.FC = () => {
  const [fullName, setFullName] = useState('');
  const [organisationName, setOrganisationName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [existingAccountState, setExistingAccountState] = useState<'none' | 'pending_otp' | 'verified'>('none');
  const [isLoading, setIsLoading] = useState(false);

  const { register, logout } = useAuth();
  const navigate = useNavigate();

  // Clear any previous session when entering registration flow
  React.useEffect(() => {
    logout();
  }, [logout]);

  // Password requirements calculation
  const hasMinLength = password.length >= 8;
  const hasUpperCase = /[A-Z]/.test(password);
  const hasLowerCase = /[a-z]/.test(password);
  const hasNumber = /[0-9]/.test(password);
  const hasSpecial = /[^A-Za-z0-9]/.test(password);

  const criteriaCount = [hasMinLength, hasUpperCase, hasLowerCase, hasNumber, hasSpecial].filter(
    Boolean
  ).length;

  let strengthLevel = 0;
  let strengthLabel = 'Too Weak';
  let strengthColor = 'bg-red-500';

  if (password.length > 0) {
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
    if (!fullName.trim()) {
      setError('Full name is required.');
      return false;
    }
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!emailRegex.test(email.trim())) {
      setError('Please provide a valid Gmail / email address.');
      return false;
    }
    if (!hasMinLength || !hasUpperCase || !hasLowerCase || !hasNumber || !hasSpecial) {
      setError('Password must meet all requirements: 8+ characters, uppercase, lowercase, number, and special symbol.');
      return false;
    }
    if (password !== confirmPassword) {
      setError('Passwords do not match.');
      return false;
    }
    return true;
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setExistingAccountState('none');

    if (!validate()) return;

    setIsLoading(true);
    try {
      sessionStorage.setItem('pending_auth_email', email.trim());
      const response = await register({
        full_name: fullName.trim(),
        organisation_name: organisationName.trim() || 'Personal',
        email: email.trim(),
        password,
        confirm_password: confirmPassword,
      });

      const returnedEmail = response.email || email.trim();
      navigate(
        `/verify-otp?email=${encodeURIComponent(returnedEmail)}&raw_email=${encodeURIComponent(
          email.trim()
        )}&purpose=registration`
      );
    } catch (err: any) {
      console.error('Registration submission error:', err);
      let msg = '';
      if (err.response?.data?.detail) {
        msg = typeof err.response.data.detail === 'string'
          ? err.response.data.detail
          : JSON.stringify(err.response.data.detail);
      } else if (err.response?.data?.message) {
        msg = err.response.data.message;
      } else if (err.code === 'ECONNABORTED' || (err.message && err.message.includes('timeout'))) {
        msg = 'Connection timed out while sending verification email. Please check your network and try again.';
      } else if (!err.response && (err.message === 'Network Error' || err.message?.includes('Network'))) {
        msg = 'Unable to connect to PhishGuard backend API. Please verify the backend server is running and CORS is permitted.';
      } else if (err.message) {
        msg = err.message;
      } else {
        msg = 'Registration failed. Please try again.';
      }

      if (Array.isArray(msg)) {
        msg = msg.map((item: any) => item.msg || JSON.stringify(item)).join('; ');
      }

      if (err.response?.status === 409) {
        const lower = msg.toLowerCase();
        if (lower.includes('otp') || lower.includes('verification')) {
          setExistingAccountState('pending_otp');
        } else {
          setExistingAccountState('verified');
        }
      }

      setError(msg);
    } finally {
      setIsLoading(false);
    }
  };

  return (
    <div className="min-h-screen w-full flex items-center justify-center bg-[#F4F8FF] px-4 py-12">
      <motion.div
        initial={{ opacity: 0, y: 15 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.4, ease: 'easeOut' }}
        className="w-full max-w-lg relative z-10"
      >
        <Card className="border border-[#DCE6F1] bg-white shadow-lg rounded-2xl">
          <CardContent className="p-8">
            {/* Header */}
            <div className="flex flex-col items-center text-center mb-6">
              <div className="w-12 h-12 rounded-xl bg-[#EFF6FF] border border-[#DCE6F1] flex items-center justify-center mb-3 shadow-sm">
                <Shield className="w-6 h-6 text-[#2563EB]" />
              </div>
              <h2 className="text-xl font-bold tracking-tight text-[#163B70]">
                Create PhishGuard Account
              </h2>
              <p className="text-xs text-slate-500 mt-1">
                Protect your enterprise workforce from phishing threats
              </p>
            </div>

            {/* Error message */}
            {error && (
              <div className="mb-5 p-3.5 rounded-lg bg-red-50 border border-red-200 flex flex-col gap-2 text-red-700 text-xs">
                <div className="flex items-start gap-2.5">
                  <AlertCircle className="w-4 h-4 text-red-600 shrink-0 mt-0.5" />
                  <div className="flex-1 font-medium">{error}</div>
                </div>
                {existingAccountState === 'pending_otp' && (
                  <div className="pt-2 border-t border-red-200 flex items-center justify-between">
                    <span className="text-[11px] text-amber-800 font-medium">Ready to enter your verification code?</span>
                    <button
                      type="button"
                      onClick={() => {
                        sessionStorage.setItem('pending_auth_email', email.trim());
                        navigate(
                          `/verify-otp?email=${encodeURIComponent(email.trim())}&raw_email=${encodeURIComponent(
                            email.trim()
                          )}&purpose=registration`
                        );
                      }}
                      className="text-xs text-[#2563EB] hover:text-[#1D4ED8] underline font-bold flex items-center gap-1"
                    >
                      Verify OTP Code &rarr;
                    </button>
                  </div>
                )}
                {existingAccountState === 'verified' && (
                  <div className="pt-2 border-t border-red-200 flex items-center justify-between">
                    <span className="text-[11px] text-slate-700 font-medium">Already have an active account?</span>
                    <button
                      type="button"
                      onClick={() => navigate('/login')}
                      className="text-xs text-[#2563EB] hover:text-[#1D4ED8] underline font-bold flex items-center gap-1"
                    >
                      Sign In &rarr;
                    </button>
                  </div>
                )}
              </div>
            )}

            {/* Form */}
            <form onSubmit={handleSubmit} className="space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <Input
                  label="Full Name"
                  placeholder="Alex Mercer"
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  leftIcon={<User className="w-4 h-4" />}
                  required
                />
                <Input
                  label="Organisation (Optional)"
                  placeholder="Acme Cyber Corp or Personal"
                  value={organisationName}
                  onChange={(e) => setOrganisationName(e.target.value)}
                  leftIcon={<Building className="w-4 h-4" />}
                />
              </div>

              <Input
                label="Gmail Address"
                type="email"
                placeholder="yourname@gmail.com"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                leftIcon={<Mail className="w-4 h-4" />}
                required
              />

              <Input
                label="Master Password"
                type={showPassword ? 'text' : 'password'}
                placeholder="Minimum 8 characters"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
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
              {password.length > 0 && (
                <div className="space-y-1.5 pt-1">
                  <div className="flex items-center justify-between text-xs">
                    <span className="text-slate-500">Password Strength:</span>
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
                  {/* 4 segmented bars */}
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

              {/* Password Requirements Checklist */}
              <div className="p-3 rounded-lg bg-[#F4F8FF] border border-[#DCE6F1] space-y-1.5 text-[11px]">
                <span className="text-[#163B70] font-semibold block uppercase tracking-wider text-[10px]">
                  Password Requirements:
                </span>
                <div className="grid grid-cols-2 gap-1 text-[#172B4D]">
                  <div className="flex items-center gap-1.5">
                    {hasMinLength ? (
                      <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600" />
                    ) : (
                      <XCircle className="w-3.5 h-3.5 text-slate-400" />
                    )}
                    <span className={hasMinLength ? 'text-[#163B70] font-medium' : 'text-slate-500'}>
                      8+ characters
                    </span>
                  </div>
                  <div className="flex items-center gap-1.5">
                    {hasUpperCase ? (
                      <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600" />
                    ) : (
                      <XCircle className="w-3.5 h-3.5 text-slate-400" />
                    )}
                    <span className={hasUpperCase ? 'text-[#163B70] font-medium' : 'text-slate-500'}>
                      Uppercase letter
                    </span>
                  </div>
                  <div className="flex items-center gap-1.5">
                    {hasLowerCase ? (
                      <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600" />
                    ) : (
                      <XCircle className="w-3.5 h-3.5 text-slate-400" />
                    )}
                    <span className={hasLowerCase ? 'text-[#163B70] font-medium' : 'text-slate-500'}>
                      Lowercase letter
                    </span>
                  </div>
                  <div className="flex items-center gap-1.5">
                    {hasNumber && hasSpecial ? (
                      <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600" />
                    ) : (
                      <XCircle className="w-3.5 h-3.5 text-slate-400" />
                    )}
                    <span className={hasNumber && hasSpecial ? 'text-[#163B70] font-medium' : 'text-slate-500'}>
                      Number & Symbol
                    </span>
                  </div>
                </div>
              </div>

              <Input
                label="Confirm Password"
                type={showConfirmPassword ? 'text' : 'password'}
                placeholder="Re-enter master password"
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
                  Create Security Account
                </Button>
              </div>
            </form>

            {/* Back to Login */}
            <div className="mt-6 pt-5 border-t border-[#DCE6F1] text-center">
              <p className="text-xs text-slate-500">
                Already registered with PhishGuard?{' '}
                <Link
                  to="/login"
                  className="text-[#2563EB] hover:text-[#1D4ED8] hover:underline font-semibold transition-colors"
                >
                  Log in
                </Link>
              </p>
            </div>
          </CardContent>
        </Card>
      </motion.div>
    </div>
  );
};
