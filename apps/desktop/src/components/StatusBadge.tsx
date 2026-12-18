import React from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  HelpCircle,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from 'lucide-react';

interface StatusBadgeProps {
  value: string;
  variant?: 'default' | 'severity' | 'scope' | 'validation';
}

export const StatusBadge: React.FC<StatusBadgeProps> = ({ value, variant = 'default' }) => {
  const norm = value.toLowerCase();

  let classes = 'border-[#2A3339] bg-[#1B2228] text-[#EDE7DC]';
  let Icon = Clock;

  if (variant === 'scope') {
    if (norm === 'in_scope') {
      classes = 'border-[#2E6B72] bg-[#2E6B72]/20 text-[#86D1DA]';
      Icon = ShieldCheck;
    } else if (norm === 'excluded' || norm === 'out_of_scope') {
      classes = 'border-[#E05D5D]/60 bg-[#E05D5D]/15 text-[#F29B9B]';
      Icon = ShieldAlert;
    } else {
      classes = 'border-[#8A969E]/40 bg-[#1B2228] text-[#8A969E]';
      Icon = HelpCircle;
    }
  } else if (variant === 'severity') {
    if (norm === 'critical' || norm === 'high') {
      classes = 'border-[#E05D5D]/60 bg-[#E05D5D]/15 text-[#F59B9B]';
      Icon = AlertTriangle;
    } else if (norm === 'medium') {
      classes = 'border-[#E8913C]/60 bg-[#E8913C]/15 text-[#F2B576]';
      Icon = AlertTriangle;
    } else {
      classes = 'border-[#2E6B72]/60 bg-[#2E6B72]/15 text-[#86D1DA]';
      Icon = ShieldCheck;
    }
  } else if (variant === 'validation') {
    if (norm === 'confirmed') {
      classes = 'border-[#4AA37A]/60 bg-[#4AA37A]/15 text-[#8EE0B8]';
      Icon = CheckCircle2;
    } else if (norm === 'rejected') {
      classes = 'border-[#8A969E]/50 bg-[#1B2228] text-[#8A969E]';
      Icon = XCircle;
    } else {
      classes = 'border-[#E8913C]/60 bg-[#E8913C]/15 text-[#F2B576]';
      Icon = HelpCircle;
    }
  } else {
    if (norm === 'active' || norm === 'ok' || norm === 'ready' || norm === 'verified') {
      classes = 'border-[#4AA37A]/60 bg-[#4AA37A]/15 text-[#8EE0B8]';
      Icon = CheckCircle2;
    } else if (norm === 'archived' || norm === 'closed' || norm === 'done') {
      classes = 'border-[#8A969E]/50 bg-[#1B2228] text-[#8A969E]';
      Icon = CheckCircle2;
    } else if (norm === 'paused' || norm === 'planned') {
      classes = 'border-[#E8913C]/60 bg-[#E8913C]/15 text-[#F2B576]';
      Icon = Clock;
    }
  }

  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded text-xs font-medium border ${classes}`}
    >
      <Icon className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
      <span>{value.replace(/_/g, ' ')}</span>
    </span>
  );
};
