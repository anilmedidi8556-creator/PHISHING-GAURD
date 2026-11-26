import { type ClassValue, clsx } from 'clsx';
import { twMerge } from 'tailwind-merge';

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

/**
 * Masks an email address: 'user@domain.com' → 'us***@domain.com'
 */
export function maskEmail(email: string): string {
  if (!email || !email.includes('@')) return email || '';
  const [localPart, domain] = email.split('@');
  if (localPart.length <= 2) {
    return `${localPart}***@${domain}`;
  }
  const visible = localPart.slice(0, 2);
  return `${visible}***@${domain}`;
}

/**
 * Returns initials from full name: 'John Doe' → 'JD'
 */
export function getInitials(name: string): string {
  if (!name) return 'PG';
  const parts = name.trim().split(/\s+/);
  if (parts.length === 1) {
    return parts[0].substring(0, 2).toUpperCase();
  }
  return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
}

/**
 * Formats ISO date to readable string: 'Nov 13, 2026'
 */
export function formatDate(isoString: string): string {
  if (!isoString) return '—';
  try {
    const date = new Date(isoString);
    if (isNaN(date.getTime())) return isoString;
    return new Intl.DateTimeFormat('en-US', {
      month: 'short',
      day: 'numeric',
      year: 'numeric',
    }).format(date);
  } catch {
    return isoString;
  }
}

/**
 * Formats role into user friendly display name
 * 'organisation_user' → 'Organisation User'
 */
export function getRoleDisplayName(role: string): string {
  if (!role) return 'User';
  switch (role) {
    case 'admin':
      return 'Administrator';
    case 'security_analyst':
      return 'Security Analyst';
    case 'organisation_user':
      return 'Organisation User';
    default:
      return role
        .split('_')
        .map((word) => word.charAt(0).toUpperCase() + word.slice(1).toLowerCase())
        .join(' ');
  }
}
