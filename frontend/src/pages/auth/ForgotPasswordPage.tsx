import React, { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { motion } from 'framer-motion';
import { ShieldAlert, Mail, ArrowLeft, ArrowRight, CheckCircle2, AlertCircle } from 'lucide-react';
import { useAuth } from '../../hooks/useAuth';
import { Button } from '../../components/ui/Button';
import { Input } from '../../components/ui/Input';
import { Card, CardContent } from '../../components/ui/Card';

export const ForgotPasswordPage: React.FC = () => {
  const [email, setEmail] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState(false);
  const [isLoading, setIsLoading] = useState(false);

  const { forgotPassword } = useAuth();
  const navigate = useNavigate();

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!email.trim() || !emailRegex.test(email.trim())) {
      setError('Please provide a valid corporate email address.');
      return false;
    }

    setIsLoading(true);
    try {
      await forgotPassword(email.trim());
      setSuccess(true);
      // Brief pause for the user to read the banner before redirect
      setTimeout(() => {
        navigate(
          `/verify-otp?email=${encodeURIComponent(email.trim())}&raw_email=${encodeURIComponent(
            email.trim()
          )}&purpose=password_reset`
        );
      }, 1800);
    } catch (err: any) {
      // Security best practice: show confirmation even if endpoint fails or email is unknown
      setSuccess(true);
      setTimeout(() => {
        navigate(
          `/verify-otp?email=${encodeURIComponent(email.trim())}&raw_email=${encodeURIComponent(
            email.trim()
          )}&purpose=password_reset`
        );
      }, 1800);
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
                <ShieldAlert className="w-7 h-7 text-[#2563EB]" />
              </div>
              <h2 className="text-xl font-bold tracking-tight text-[#163B70]">
                Recover Credentials
              </h2>
              <p className="text-xs text-slate-500 mt-2 max-w-xs leading-relaxed">
                Enter your registered corporate email to initiate account recovery.
              </p>
            </div>

            {/* Success Banner */}
            {success && (
              <div className="mb-6 p-4 rounded-lg bg-emerald-50 border border-emerald-200 flex items-start gap-3 text-emerald-800 text-xs">
                <CheckCircle2 className="w-5 h-5 text-emerald-600 shrink-0 mt-0.5" />
                <div className="space-y-1">
                  <p className="font-semibold text-emerald-700">Recovery Code Dispatched</p>
                  <p className="text-slate-600">
                    If this email is registered, you will receive a reset code. Redirecting to verification...
                  </p>
                </div>
              </div>
            )}

            {/* Error Banner */}
            {error && (
              <div className="mb-6 p-3.5 rounded-lg bg-red-50 border border-red-200 flex items-start gap-2.5 text-red-700 text-xs">
                <AlertCircle className="w-4 h-4 text-red-600 shrink-0 mt-0.5" />
                <div className="font-medium">{error}</div>
              </div>
            )}

            {!success && (
              <form onSubmit={handleSubmit} className="space-y-4">
                <Input
                  label="Registered Email"
                  type="email"
                  placeholder="analyst@enterprise.com"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  leftIcon={<Mail className="w-4 h-4" />}
                  required
                />

                <Button
                  type="submit"
                  className="w-full h-11 text-sm font-semibold tracking-wide bg-[#2563EB] hover:bg-[#1D4ED8] text-white"
                  isLoading={isLoading}
                  rightIcon={<ArrowRight className="w-4 h-4" />}
                >
                  Send Recovery OTP
                </Button>
              </form>
            )}

            <div className="mt-8 pt-6 border-t border-[#DCE6F1] text-center">
              <Link
                to="/login"
                className="inline-flex items-center gap-1.5 text-xs text-slate-500 hover:text-[#163B70] font-medium transition-colors"
              >
                <ArrowLeft className="w-3.5 h-3.5" />
                <span>Back to Sign In</span>
              </Link>
            </div>
          </CardContent>
        </Card>
      </motion.div>
    </div>
  );
};
