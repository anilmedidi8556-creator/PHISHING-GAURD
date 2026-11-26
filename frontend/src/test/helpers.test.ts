import { describe, it, expect } from 'vitest';
import { maskEmail, getInitials, getRoleDisplayName } from '../utils/helpers';

describe('Helper Utilities', () => {
  it('masks email properly', () => {
    expect(maskEmail('user@domain.com')).toBe('us***@domain.com');
    expect(maskEmail('alex@cyber.org')).toBe('al***@cyber.org');
  });

  it('generates initials properly', () => {
    expect(getInitials('John Doe')).toBe('JD');
    expect(getInitials('PhishGuard')).toBe('PH');
    expect(getInitials('Alex Mercer Smith')).toBe('AS');
  });

  it('formats role display name', () => {
    expect(getRoleDisplayName('admin')).toBe('Administrator');
    expect(getRoleDisplayName('security_analyst')).toBe('Security Analyst');
    expect(getRoleDisplayName('organisation_user')).toBe('Organisation User');
  });
});
