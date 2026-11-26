import React, { useState, useRef, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Bell,
  User as UserIcon,
  Settings,
  LogOut,
  Menu,
  Shield,
  ChevronDown,
} from 'lucide-react';
import { useAuth } from '../../hooks/useAuth';
import { getInitials, getRoleDisplayName } from '../../utils/helpers';
import { Badge } from '../ui/Badge';

interface TopNavProps {
  title: string;
  subtitle?: string;
  onMobileMenuToggle?: () => void;
}

export const TopNav: React.FC<TopNavProps> = ({
  title,
  subtitle,
  onMobileMenuToggle,
}) => {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const [dropdownOpen, setDropdownOpen] = useState(false);
  const [notificationOpen, setNotificationOpen] = useState(false);
  const dropdownRef = useRef<HTMLDivElement>(null);
  const notificationRef = useRef<HTMLDivElement>(null);

  // Close dropdowns on outside click
  useEffect(() => {
    const handleClickOutside = (event: MouseEvent) => {
      if (
        dropdownRef.current &&
        !dropdownRef.current.contains(event.target as Node)
      ) {
        setDropdownOpen(false);
      }
      if (
        notificationRef.current &&
        !notificationRef.current.contains(event.target as Node)
      ) {
        setNotificationOpen(false);
      }
    };
    document.addEventListener('mousedown', handleClickOutside);
    return () => document.removeEventListener('mousedown', handleClickOutside);
  }, []);

  const handleLogout = () => {
    logout();
    navigate('/login');
  };

  const initials = getInitials(user?.full_name || 'PhishGuard User');

  return (
    <header className="sticky top-0 z-20 h-16 w-full bg-white border-b border-[#DCE6F1] px-4 md:px-8 flex items-center justify-between shadow-sm">
      {/* Left: Mobile hamburger & Page Title */}
      <div className="flex items-center gap-3">
        {onMobileMenuToggle && (
          <button
            onClick={onMobileMenuToggle}
            className="md:hidden p-2 rounded-lg text-slate-600 hover:text-[#163B70] hover:bg-[#F4F8FF] transition-colors"
          >
            <Menu className="w-5 h-5" />
          </button>
        )}
        <div>
          <h1 className="text-lg md:text-xl font-bold tracking-tight text-[#163B70] flex items-center gap-2">
            {title}
          </h1>
          {subtitle && (
            <p className="text-xs text-slate-500 hidden sm:block">{subtitle}</p>
          )}
        </div>
      </div>

      {/* Right: Security Status, Notification Bell & User Dropdown */}
      <div className="flex items-center gap-4">
        {/* Security Status Tag */}
        <div className="hidden lg:flex items-center gap-2 px-3 py-1.5 rounded-full bg-[#F4F8FF] border border-[#DCE6F1]">
          <Shield className="w-3.5 h-3.5 text-[#2563EB]" />
          <span className="text-xs text-[#172B4D]">
            Org: <strong className="text-[#163B70] font-semibold">{user?.organisation_name || 'PhishGuard'}</strong>
          </span>
        </div>

        {/* Notification Bell */}
        <div className="relative" ref={notificationRef}>
          <button
            onClick={() => setNotificationOpen(!notificationOpen)}
            className="relative p-2 rounded-lg text-slate-600 hover:text-[#163B70] hover:bg-[#F4F8FF] transition-colors"
            title="Notifications"
          >
            <Bell className="w-5 h-5" />
            <span className="absolute top-1.5 right-1.5 w-2 h-2 rounded-full bg-[#2563EB]" />
          </button>

          {/* Notifications Dropdown */}
          {notificationOpen && (
            <div className="absolute right-0 mt-2 w-80 rounded-xl bg-white border border-[#DCE6F1] shadow-lg z-50 p-4 animate-in fade-in zoom-in-95 duration-150">
              <div className="flex items-center justify-between pb-3 border-b border-[#DCE6F1]">
                <span className="text-xs font-bold text-[#163B70] uppercase tracking-wider">
                  Notifications
                </span>
                <Badge variant="info">1 New</Badge>
              </div>
              <div className="py-3 space-y-3">
                <div className="p-3 rounded-lg bg-[#F4F8FF] border border-[#DCE6F1] text-xs space-y-1">
                  <div className="flex items-center justify-between text-[#2563EB] font-semibold">
                    <span>Defense Services Active</span>
                    <span className="text-[10px] text-slate-400">Online</span>
                  </div>
                  <p className="text-[#172B4D]">
                    PhishGuard Authentication & Email Gateway monitoring services are operational.
                  </p>
                </div>
              </div>
            </div>
          )}
        </div>

        {/* User Profile Dropdown */}
        <div className="relative" ref={dropdownRef}>
          <button
            onClick={() => setDropdownOpen(!dropdownOpen)}
            className="flex items-center gap-2.5 p-1.5 rounded-lg hover:bg-[#F4F8FF] transition-all border border-transparent hover:border-[#DCE6F1]"
          >
            <div className="w-8 h-8 rounded-full bg-[#2563EB] text-white font-bold text-xs flex items-center justify-center shadow-sm">
              {initials}
            </div>
            <div className="hidden md:flex flex-col text-left">
              <span className="text-xs font-semibold text-[#163B70] leading-tight">
                {user?.full_name || 'Analyst'}
              </span>
              <span className="text-[10px] text-slate-500 font-medium leading-tight">
                {getRoleDisplayName(user?.role || 'organisation_user')}
              </span>
            </div>
            <ChevronDown className="w-3.5 h-3.5 text-slate-400" />
          </button>

          {/* Dropdown Menu */}
          {dropdownOpen && (
            <div className="absolute right-0 mt-2 w-56 rounded-xl bg-white border border-[#DCE6F1] shadow-lg z-50 py-1.5 animate-in fade-in zoom-in-95 duration-150">
              <div className="px-4 py-2.5 border-b border-[#DCE6F1]">
                <p className="text-xs font-bold text-[#163B70] truncate">
                  {user?.full_name || 'Security Analyst'}
                </p>
                <p className="text-[11px] text-slate-500 truncate">
                  {user?.email || 'user@example.com'}
                </p>
              </div>

              <div className="py-1">
                <button
                  onClick={() => {
                    setDropdownOpen(false);
                    navigate('/profile');
                  }}
                  className="flex items-center gap-2.5 w-full px-4 py-2 text-xs text-[#172B4D] hover:bg-[#F4F8FF] hover:text-[#2563EB] transition-colors"
                >
                  <UserIcon className="w-4 h-4 text-slate-400" />
                  <span>View Profile</span>
                </button>
                <button
                  onClick={() => {
                    setDropdownOpen(false);
                    navigate('/settings');
                  }}
                  className="flex items-center gap-2.5 w-full px-4 py-2 text-xs text-[#172B4D] hover:bg-[#F4F8FF] hover:text-[#2563EB] transition-colors"
                >
                  <Settings className="w-4 h-4 text-slate-400" />
                  <span>Settings</span>
                </button>
              </div>

              <div className="border-t border-[#DCE6F1] pt-1">
                <button
                  onClick={() => {
                    setDropdownOpen(false);
                    handleLogout();
                  }}
                  className="flex items-center gap-2.5 w-full px-4 py-2 text-xs text-red-600 hover:bg-red-50 transition-colors"
                >
                  <LogOut className="w-4 h-4" />
                  <span>Sign Out</span>
                </button>
              </div>
            </div>
          )}
        </div>
      </div>
    </header>
  );
};
