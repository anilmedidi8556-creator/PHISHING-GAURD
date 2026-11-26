import React, { useState } from 'react';
import { NavLink, useNavigate } from 'react-router-dom';
import {
  Shield,
  LayoutDashboard,
  User,
  Settings,
  Link as LinkIcon,
  Mail,
  Paperclip,
  Cpu,
  Sparkles,
  LogOut,
  ChevronLeft,
  ChevronRight,
  X,
  Inbox,
  ShieldAlert,
  Sliders,
  Network,
  Activity,
} from 'lucide-react';
import { useAuth } from '../../hooks/useAuth';
import { cn } from '../../utils/helpers';

interface SidebarProps {
  isMobileOpen?: boolean;
  onMobileClose?: () => void;
}

export const Sidebar: React.FC<SidebarProps> = ({ isMobileOpen = false, onMobileClose }) => {
  const [collapsed, setCollapsed] = useState(false);
  const { logout } = useAuth();
  const navigate = useNavigate();

  const handleLogout = () => {
    logout();
    navigate('/login');
  };

  const coreNavItems = [
    { name: 'Dashboard', path: '/dashboard', icon: LayoutDashboard },
    { name: 'Profile', path: '/profile', icon: User },
    { name: 'Settings', path: '/settings', icon: Settings },
  ];

  const gatewaySuiteItems = [
    { name: 'Email Gateway', path: '/gateway', icon: Inbox },
    { name: 'Gmail Integration', path: '/gateway/integrations', icon: Mail },
    { name: 'Quarantine Vault', path: '/quarantine', icon: ShieldAlert },
    { name: 'Gateway Policies', path: '/gateway/settings', icon: Sliders },
  ];

  const federatedSuiteItems = [
    { name: 'Federated Hub', path: '/federated', icon: Network },
  ];

  const ctiSuiteItems = [
    { name: 'Threat Intel Hub (CTI)', path: '/threat-intel', icon: Shield },
  ];

  const evaluationSuiteItems = [
    { name: 'Research & Evaluation', path: '/dashboard/research', icon: Activity },
  ];

  const detectionSuiteItems = [
    { name: 'Email Scanner', path: '/email-scan', icon: Mail },
    { name: 'URL Scanner', path: '/url-scan', icon: LinkIcon },
    { name: 'Attachment Scanner', path: '/attachment-scan', icon: Paperclip },
    { name: 'Model Hub & ML', path: '/models', icon: Cpu },
    { name: 'Explainable AI', path: '/explainability', icon: Sparkles },
  ];

  const renderNavGroup = (title: string | null, items: typeof coreNavItems) => (
    <div>
      {title && !collapsed && (
        <div className="pt-4 pb-2 px-3">
          <span className="text-[11px] font-bold tracking-wider text-[#163B70] uppercase">
            {title}
          </span>
        </div>
      )}
      <div className="space-y-1">
        {items.map((item) => {
          const Icon = item.icon;
          return (
            <NavLink
              key={item.path}
              to={item.path}
              onClick={() => onMobileClose && onMobileClose()}
              className={({ isActive }) =>
                cn(
                  'flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition-colors group relative',
                  isActive
                    ? 'bg-[#F4F8FF] text-[#2563EB] font-bold border-l-4 border-[#2563EB] shadow-sm'
                    : 'text-[#172B4D] hover:bg-[#F4F8FF] hover:text-[#163B70]'
                )
              }
              title={collapsed ? item.name : undefined}
            >
              <Icon className="w-5 h-5 shrink-0 transition-transform group-hover:scale-105" />
              {!collapsed && <span>{item.name}</span>}
            </NavLink>
          );
        })}
      </div>
    </div>
  );

  const sidebarContent = (
    <div className="flex flex-col h-full bg-white border-r border-[#DCE6F1]">
      {/* Brand Header */}
      <div className="flex items-center justify-between h-16 px-4 border-b border-[#DCE6F1]">
        <div className="flex items-center space-x-3 overflow-hidden">
          <div className="w-9 h-9 rounded-lg bg-[#EFF6FF] border border-[#DCE6F1] flex items-center justify-center shrink-0">
            <Shield className="w-5 h-5 text-[#2563EB]" />
          </div>
          {!collapsed && (
            <div className="flex flex-col">
              <span className="font-bold text-base tracking-wider text-[#163B70]">
                PHISH<span className="text-[#2563EB]">GUARD</span>
              </span>
              <span className="text-[10px] tracking-widest text-slate-500 uppercase font-semibold">
                AI Defense Platform
              </span>
            </div>
          )}
        </div>

        {/* Desktop Collapse toggle button */}
        <button
          onClick={() => setCollapsed(!collapsed)}
          className="hidden md:flex p-1.5 rounded-lg text-slate-400 hover:text-[#163B70] hover:bg-[#F4F8FF] transition-colors"
          title={collapsed ? 'Expand Sidebar' : 'Collapse Sidebar'}
        >
          {collapsed ? <ChevronRight className="w-4 h-4" /> : <ChevronLeft className="w-4 h-4" />}
        </button>

        {/* Mobile close button */}
        {onMobileClose && (
          <button
            onClick={onMobileClose}
            className="md:hidden p-1.5 rounded-lg text-slate-400 hover:text-[#163B70] hover:bg-[#F4F8FF]"
          >
            <X className="w-5 h-5" />
          </button>
        )}
      </div>

      {/* Navigation Links */}
      <div className="flex-1 py-3 px-3 space-y-2 overflow-y-auto">
        {renderNavGroup(null, coreNavItems)}
        <div className="border-t border-[#DCE6F1] my-2" />
        {renderNavGroup('Email Gateway', gatewaySuiteItems)}
        <div className="border-t border-[#DCE6F1] my-2" />
        {renderNavGroup('Federated Learning', federatedSuiteItems)}
        <div className="border-t border-[#DCE6F1] my-2" />
        {renderNavGroup('Threat Intelligence', ctiSuiteItems)}
        <div className="border-t border-[#DCE6F1] my-2" />
        {renderNavGroup('Research & Eval', evaluationSuiteItems)}
        <div className="border-t border-[#DCE6F1] my-2" />
        {renderNavGroup('Detection Engines', detectionSuiteItems)}
      </div>

      {/* System Status and Logout at Bottom */}
      <div className="p-3 border-t border-[#DCE6F1] bg-[#F4F8FF] space-y-2">
        {!collapsed && (
          <div className="px-3 py-2 rounded-lg bg-white border border-[#DCE6F1] flex items-center justify-between shadow-sm">
            <div className="flex items-center space-x-2">
              <div className="w-2 h-2 rounded-full bg-emerald-500" />
              <span className="text-xs text-[#172B4D] font-medium">Defense Online</span>
            </div>
            <span className="text-[11px] text-[#2563EB] font-bold">v7.2</span>
          </div>
        )}

        <button
          onClick={handleLogout}
          className={cn(
            'flex items-center w-full gap-3 px-3 py-2 rounded-lg text-sm font-medium text-red-600 hover:bg-red-50 hover:text-red-700 transition-colors',
            collapsed && 'justify-center'
          )}
          title="Sign Out"
        >
          <LogOut className="w-5 h-5 shrink-0" />
          {!collapsed && <span>Sign Out</span>}
        </button>
      </div>
    </div>
  );

  return (
    <>
      {/* Desktop Persistent Sidebar */}
      <aside
        className={cn(
          'hidden md:block transition-all duration-300 ease-in-out shrink-0 sticky top-0 h-screen z-30',
          collapsed ? 'w-20' : 'w-64'
        )}
      >
        {sidebarContent}
      </aside>

      {/* Mobile Drawer Backdrop */}
      {isMobileOpen && (
        <div
          onClick={onMobileClose}
          className="fixed inset-0 bg-slate-900/40 backdrop-blur-sm z-40 md:hidden"
        />
      )}

      {/* Mobile Drawer */}
      <div
        className={cn(
          'fixed inset-y-0 left-0 w-64 z-50 transform transition-transform duration-300 ease-in-out md:hidden',
          isMobileOpen ? 'translate-x-0' : '-translate-x-full'
        )}
      >
        {sidebarContent}
      </div>
    </>
  );
};
