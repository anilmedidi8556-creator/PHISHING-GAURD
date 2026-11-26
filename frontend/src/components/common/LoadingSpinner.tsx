import React from 'react';
import { Shield } from 'lucide-react';
import { cn } from '../../utils/helpers';

interface LoadingSpinnerProps {
  size?: 'sm' | 'md' | 'lg' | 'screen';
  label?: string;
  className?: string;
}

export const LoadingSpinner: React.FC<LoadingSpinnerProps> = ({
  size = 'md',
  label = 'Loading PhishGuard AI...',
  className,
}) => {
  if (size === 'screen') {
    return (
      <div className="fixed inset-0 z-50 flex flex-col items-center justify-center bg-white/90 backdrop-blur-sm">
        <div className="relative flex items-center justify-center">
          <div className="w-16 h-16 rounded-full border-2 border-[#DCE6F1] border-t-[#2563EB] animate-spin" />
          <Shield className="w-7 h-7 text-[#2563EB] absolute" />
        </div>
        {label && (
          <p className="mt-4 text-sm font-semibold tracking-wide text-[#163B70]">
            {label}
          </p>
        )}
      </div>
    );
  }

  const sizeClasses = {
    sm: 'w-4 h-4 border-2',
    md: 'w-8 h-8 border-2',
    lg: 'w-12 h-12 border-3',
  };

  return (
    <div className={cn('flex flex-col items-center justify-center gap-2 p-4', className)}>
      <div
        className={cn(
          'rounded-full border-[#DCE6F1] border-t-[#2563EB] animate-spin',
          sizeClasses[size]
        )}
      />
      {label && <span className="text-xs text-slate-500 font-medium">{label}</span>}
    </div>
  );
};
