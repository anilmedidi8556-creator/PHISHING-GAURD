import React, { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { motion } from 'framer-motion';
import { Shield, Mail, Lock, Eye, EyeOff, AlertCircle, ArrowRight } from 'lucide-react';
import { useAuth } from '../../hooks/useAuth';
import { Button } from '../../components/ui/Button';
import { Input } from '../../components/ui/Input';
import { Card, CardContent } from '../../components/ui/Card';

export const LoginPage: React.FC = () => {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [rememberMe, setRememberMe] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [isUnverified, setIsUnverified] = useState(false);
  const [isLoading, setIsLoading] = useState(false);

  const { login, logout } = useAuth();
  const navigate = useNavigate();

  // Clear any stale session when arriving at login page
  React.useEffect(() => {
    logout();
  }, [logout]);

  const validate = () => {
    if (!email.trim()) {
      setError('Email address is required.');
      return false;
    }
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!emailRegex.test(email.trim())) {
      setError('Please provide a valid email address.');
      return false;
    }
    if (!password) {
      setError('Password is required.');
      return false;
    }
    return true;
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setIsUnverified(false);

    if (!validate()) return;

    setIsLoading(true);
    try {
      sessionStorage.setItem('pending_auth_email', email.trim());
      const response = await login(email.trim(), password);
      const returnedEmail = response.email || email.trim();
      navigate(`/verify-otp?email=${encodeURIComponent(returnedEmail)}&raw_email=${encodeURIComponent(email.trim())}&purpose=login`);
    } catch (err: any) {
      const msg =
        err.response?.data?.detail ||
        err.response?.data?.message ||
        'Invalid email or password. Please try again.';
      const detailStr = typeof msg === 'string' ? msg : 'Authentication failed.';
      if (err.response?.status === 403 && detailStr.toLowerCase().includes('not verified')) {
        setIsUnverified(true);
        sessionStorage.setItem('pending_auth_email', email.trim());
      }
      setError(detailStr);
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
        className="w-full max-w-md relative z-10"
      >
        <Card className="border border-[#DCE6F1] bg-white shadow-lg rounded-2xl">
          <CardContent className="p-8">
            {/* Logo and Brand */}
            <div className="flex flex-col items-center text-center mb-8">
              <div className="w-14 h-14 rounded-2xl bg-[#EFF6FF] border border-[#DCE6F1] flex items-center justify-center mb-4 shadow-sm">
                <Shield className="w-8 h-8 text-[#2563EB]" />
              </div>
              <h2 className="text-2xl font-bold tracking-tight text-[#163B70]">
                PHISH<span className="text-[#2563EB]">GUARD</span> AI
              </h2>
              <p className="text-xs uppercase tracking-widest text-slate-500 font-semibold mt-1">
                Zero-Trust Phishing Defense
              </p>
            </div>

            {/* Error Banner */}
            {error && (
              <div className="mb-6 p-3.5 rounded-lg bg-red-50 border border-red-200 flex flex-col gap-2.5 text-red-700 text-xs">
                <div className="flex items-start gap-3">
                  <AlertCircle className="w-4 h-4 text-red-600 shrink-0 mt-0.5" />
                  <div className="flex-1 font-medium">{error}</div>
                </div>
                {isUnverified && (
                  <div className="pt-2 border-t border-red-200 flex items-center justify-between">
                    <span className="text-[11px] text-amber-800 font-medium">Need to complete verification?</span>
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
                      Enter OTP Code &rarr;
                    </button>
                  </div>
                )}
              </div>
            )}

            {/* Login Form */}
            <form onSubmit={handleSubmit} className="space-y-4">
              <Input
                label="Corporate Email"
                type="email"
                placeholder="analyst@enterprise.com"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                leftIcon={<Mail className="w-4 h-4 text-slate-400" />}
                required
              />

              <div className="space-y-1.5">
                <Input
                  label="Password"
                  type={showPassword ? 'text' : 'password'}
                  placeholder="••••••••••••"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  leftIcon={<Lock className="w-4 h-4 text-slate-400" />}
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
              </div>

              {/* Remember Me and Forgot Password */}
              <div className="flex items-center justify-between text-xs pt-1">
                <label className="flex items-center gap-2 cursor-pointer text-[#172B4D] select-none">
                  <input
                    type="checkbox"
                    checked={rememberMe}
                    onChange={(e) => setRememberMe(e.target.checked)}
                    className="w-4 h-4 rounded border-[#DCE6F1] text-[#2563EB] focus:ring-[#2563EB] cursor-pointer"
                  />
                  <span>Remember me</span>
                </label>
                <Link
                  to="/forgot-password"
                  className="text-[#2563EB] hover:text-[#1D4ED8] hover:underline font-medium transition-colors"
                >
                  Forgot password?
                </Link>
              </div>

              {/* Login Button */}
              <div className="pt-2">
                <Button
                  type="submit"
                  className="w-full h-11 text-sm font-semibold tracking-wide bg-[#2563EB] hover:bg-[#1D4ED8] text-white"
                  isLoading={isLoading}
                  rightIcon={<ArrowRight className="w-4 h-4" />}
                >
                  Sign In to Console
                </Button>
              </div>
            </form>

            {/* Register Link */}
            <div className="mt-8 pt-6 border-t border-[#DCE6F1] text-center">
              <p className="text-xs text-slate-500">
                Don't have an enterprise account?{' '}
                <Link
                  to="/register"
                  className="text-[#2563EB] hover:text-[#1D4ED8] hover:underline font-semibold transition-colors"
                >
                  Register here
                </Link>
              </p>
            </div>
          </CardContent>
        </Card>
      </motion.div>
    </div>
  );
};
