import React, { useState, useEffect, useRef } from 'react';
import { useLocation, useNavigate, Link } from 'react-router-dom';
import { motion } from 'framer-motion';
import {
  ShieldCheck,
  RotateCcw,
  ArrowLeft,
  AlertCircle,
  CheckCircle2,
  Clock,
  KeyRound,
} from 'lucide-react';
import { useAuth } from '../../hooks/useAuth';
import { Button } from '../../components/ui/Button';
import { Card, CardContent } from '../../components/ui/Card';
import { maskEmail } from '../../utils/helpers';

export const OTPVerificationPage: React.FC = () => {
  const [otp, setOtp] = useState<string[]>(['', '', '', '', '', '']);
  const [countdown, setCountdown] = useState<number>(60);
  const [canResend, setCanResend] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [isResending, setIsResending] = useState<boolean>(false);

  const inputRefs = useRef<(HTMLInputElement | null)[]>([]);
  const location = useLocation();
  const navigate = useNavigate();
  const { verifyOTP, verifyRegistrationOTP, resendOTP } = useAuth();

  // Query parameters and fallback
  const query = new URLSearchParams(location.search);
  const emailParam = query.get('email') || '';
  const storedEmail = sessionStorage.getItem('pending_auth_email') || '';
  const initialRawEmail = query.get('raw_email') || (!emailParam.includes('***') && emailParam ? emailParam : storedEmail);
  const purpose = query.get('purpose') || 'registration';

  const [rawEmail, setRawEmail] = useState<string>(initialRawEmail);
  const [isEditingEmail, setIsEditingEmail] = useState<boolean>(!initialRawEmail);

  const displayEmail = emailParam.includes('***')
    ? emailParam
    : (rawEmail ? maskEmail(rawEmail) : '');

  // Timer countdown
  useEffect(() => {
    let timer: NodeJS.Timeout;
    if (countdown > 0) {
      timer = setTimeout(() => setCountdown((prev) => prev - 1), 1000);
      setCanResend(false);
    } else {
      setCanResend(true);
    }
    return () => clearTimeout(timer);
  }, [countdown]);

  // Focus first input on mount
  useEffect(() => {
    inputRefs.current[0]?.focus();
  }, []);

  const handleChange = (index: number, value: string) => {
    // Only accept numeric digit
    const cleaned = value.replace(/\D/g, '');
    if (!cleaned) {
      const newOtp = [...otp];
      newOtp[index] = '';
      setOtp(newOtp);
      return;
    }

    const digit = cleaned.slice(-1);
    const newOtp = [...otp];
    newOtp[index] = digit;
    setOtp(newOtp);

    // Auto-advance to next input
    if (index < 5 && digit) {
      inputRefs.current[index + 1]?.focus();
    }
  };

  const handleKeyDown = (index: number, e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Backspace') {
      if (!otp[index] && index > 0) {
        inputRefs.current[index - 1]?.focus();
      }
    }
  };

  const handlePaste = (e: React.ClipboardEvent<HTMLInputElement>) => {
    e.preventDefault();
    const pastedData = e.clipboardData.getData('text').replace(/\D/g, '').slice(0, 6);
    if (!pastedData) return;

    const newOtp = [...otp];
    for (let i = 0; i < 6; i++) {
      newOtp[i] = pastedData[i] || '';
    }
    setOtp(newOtp);

    // Focus last filled digit or 6th box
    const nextIndex = Math.min(pastedData.length, 5);
    inputRefs.current[nextIndex]?.focus();
  };

  const fullOtpString = otp.join('');

  const handleVerify = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    setError(null);

    const targetEmail = rawEmail.trim();
    if (!targetEmail) {
      setError('Please provide your Gmail address.');
      setIsEditingEmail(true);
      return;
    }

    if (fullOtpString.length !== 6) {
      setError('Please enter all 6 digits of the OTP code.');
      return;
    }

    setIsLoading(true);
    try {
      if (purpose === 'registration') {
        await verifyRegistrationOTP(targetEmail, fullOtpString);
        sessionStorage.removeItem('pending_auth_email');
        setSuccessMsg('Account verified successfully! Redirecting to dashboard...');
        setTimeout(() => {
          navigate('/dashboard');
        }, 1200);
      } else if (purpose === 'password_reset') {
        // Proceed to Reset Password screen with validated email & otp
        navigate(
          `/reset-password?email=${encodeURIComponent(
            targetEmail
          )}&otp=${encodeURIComponent(fullOtpString)}`
        );
      } else {
        // Default: login
        await verifyOTP(targetEmail, fullOtpString, purpose);
        sessionStorage.removeItem('pending_auth_email');
        setSuccessMsg('Authentication successful! Accessing threat console...');
        setTimeout(() => {
          navigate('/dashboard');
        }, 800);
      }
    } catch (err: any) {
      const msg =
        err.response?.data?.detail ||
        err.response?.data?.message ||
        'Verification failed. Invalid or expired OTP.';
      setError(typeof msg === 'string' ? msg : 'Invalid OTP code.');
    } finally {
      setIsLoading(false);
    }
  };

  const handleResend = async () => {
    if (!canResend || isResending) return;
    setError(null);

    const targetEmail = rawEmail.trim();
    if (!targetEmail) {
      setError('Please specify your Gmail address to resend.');
      setIsEditingEmail(true);
      return;
    }

    setIsResending(true);
    try {
      await resendOTP(targetEmail, purpose);
      setCountdown(60);
      setSuccessMsg('A new 6-digit verification code has been sent to your Gmail inbox.');
      setTimeout(() => setSuccessMsg(null), 4000);
    } catch (err: any) {
      const msg =
        err.response?.data?.detail ||
        err.response?.data?.message ||
        'Failed to resend OTP. Please wait before retrying.';
      setError(typeof msg === 'string' ? msg : 'Error resending code.');
    } finally {
      setIsResending(false);
    }
  };

  return (
    <div className="min-h-screen w-full flex items-center justify-center bg-[#F4F8FF] px-4 py-12">
      <motion.div
        initial={{ opacity: 0, scale: 0.98 }}
        animate={{ opacity: 1, scale: 1 }}
        transition={{ duration: 0.4 }}
        className="w-full max-w-md relative z-10"
      >
        <Card className="border border-[#DCE6F1] bg-white shadow-lg rounded-2xl">
          <CardContent className="p-8">
            {/* Header Icon */}
            <div className="flex flex-col items-center text-center mb-6">
              <div className="w-14 h-14 rounded-2xl bg-[#EFF6FF] border border-[#DCE6F1] flex items-center justify-center mb-4 shadow-sm">
                <KeyRound className="w-7 h-7 text-[#2563EB]" />
              </div>
              <h2 className="text-xl font-bold tracking-tight text-[#163B70]">
                {purpose === 'registration' ? 'Email Verification' : 'Two-Factor Authentication'}
              </h2>
              <p className="text-xs text-slate-600 mt-2 max-w-xs leading-relaxed">
                {purpose === 'registration'
                  ? 'Enter the 6-digit verification code sent to your Gmail inbox to activate your account:'
                  : 'Enter the 6-digit authentication code sent to your Gmail inbox:'}
              </p>
              {!isEditingEmail && (displayEmail || rawEmail) ? (
                <div className="mt-2 flex items-center gap-2">
                  <div className="px-3 py-1 rounded bg-[#F4F8FF] border border-[#DCE6F1] text-[#2563EB] font-mono text-xs font-semibold">
                    {displayEmail || rawEmail}
                  </div>
                  <button
                    type="button"
                    onClick={() => setIsEditingEmail(true)}
                    className="text-[11px] text-slate-500 hover:text-[#2563EB] underline"
                  >
                    Edit
                  </button>
                </div>
              ) : (
                <div className="mt-3 w-full max-w-xs">
                  <input
                    type="email"
                    placeholder="yourname@gmail.com"
                    value={rawEmail}
                    onChange={(e) => setRawEmail(e.target.value)}
                    className="w-full px-3 py-1.5 rounded-lg bg-white border border-[#DCE6F1] text-[#172B4D] text-xs font-mono placeholder-slate-400 focus:outline-none focus:border-[#2563EB] text-center"
                  />
                </div>
              )}
            </div>

            {/* Error Message */}
            {error && (
              <div className="mb-5 p-3 rounded-lg bg-red-50 border border-red-200 flex items-start gap-2.5 text-red-700 text-xs">
                <AlertCircle className="w-4 h-4 text-red-600 shrink-0 mt-0.5" />
                <div className="flex-1 font-medium">{error}</div>
              </div>
            )}

            {/* Success Message */}
            {successMsg && (
              <div className="mb-5 p-3 rounded-lg bg-emerald-50 border border-emerald-200 flex items-start gap-2.5 text-emerald-700 text-xs">
                <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0 mt-0.5" />
                <div className="flex-1 font-medium">{successMsg}</div>
              </div>
            )}

            {/* 6 Individual Digit Input Boxes */}
            <form onSubmit={handleVerify} className="space-y-6">
              <div className="flex items-center justify-center gap-2 sm:gap-2.5">
                {otp.map((digit, index) => (
                  <input
                    key={index}
                    ref={(el) => (inputRefs.current[index] = el)}
                    type="text"
                    inputMode="numeric"
                    pattern="[0-9]*"
                    maxLength={1}
                    value={digit}
                    onChange={(e) => handleChange(index, e.target.value)}
                    onKeyDown={(e) => handleKeyDown(index, e)}
                    onPaste={handlePaste}
                    className="w-12 h-12 text-center text-xl font-bold font-mono rounded-lg bg-white border border-[#DCE6F1] text-[#163B70] transition-colors outline-none focus:border-[#2563EB] focus:ring-2 focus:ring-[#2563EB]/20 shadow-sm"
                  />
                ))}
              </div>

              {/* Expiry and Countdown indicator */}
              <div className="space-y-2">
                <div className="flex items-center justify-between text-xs text-slate-500">
                  <div className="flex items-center gap-1.5">
                    <Clock className="w-3.5 h-3.5 text-slate-400" />
                    <span>Expires in 5 minutes</span>
                  </div>
                  <div className="font-mono text-[#2563EB] font-semibold">
                    {countdown > 0 ? (
                      <span>Resend in {countdown}s</span>
                    ) : (
                      <span className="text-emerald-600">Ready to resend</span>
                    )}
                  </div>
                </div>

                {/* Animated countdown progress bar */}
                <div className="w-full bg-[#F4F8FF] border border-[#DCE6F1] h-1.5 rounded-full overflow-hidden">
                  <motion.div
                    className="h-full bg-[#2563EB]"
                    initial={{ width: '100%' }}
                    animate={{ width: `${(countdown / 60) * 100}%` }}
                    transition={{ duration: 1, ease: 'linear' }}
                  />
                </div>
              </div>

              {/* Verify Button */}
              <Button
                type="submit"
                className="w-full h-11 text-sm font-semibold tracking-wide bg-[#2563EB] hover:bg-[#1D4ED8] text-white"
                isLoading={isLoading}
                disabled={fullOtpString.length !== 6}
                leftIcon={<ShieldCheck className="w-4 h-4" />}
              >
                Verify & Authorize
              </Button>
            </form>

            {/* Resend Action */}
            <div className="mt-6 flex flex-col items-center gap-4 text-center">
              <button
                type="button"
                onClick={handleResend}
                disabled={!canResend || isResending}
                className="inline-flex items-center gap-1.5 text-xs text-[#2563EB] hover:text-[#1D4ED8] disabled:text-slate-400 disabled:pointer-events-none transition-colors font-semibold"
              >
                <RotateCcw className={`w-3.5 h-3.5 ${isResending ? 'animate-spin' : ''}`} />
                <span>Resend Security Code</span>
              </button>

              <div className="w-full pt-4 border-t border-[#DCE6F1]">
                <Link
                  to="/login"
                  className="inline-flex items-center gap-1.5 text-xs text-slate-500 hover:text-[#163B70] transition-colors"
                >
                  <ArrowLeft className="w-3.5 h-3.5" />
                  <span>Return to Sign In</span>
                </Link>
              </div>
            </div>
          </CardContent>
        </Card>
      </motion.div>
    </div>
  );
};
