'use client';

import * as React from 'react';
import { Button } from '@/components/ui/button';
import { Settings, Eye, FileText, BarChart3 } from 'lucide-react';

interface AssessmentActionsDropdownProps {
  onViewDetails: () => void;
  onExportReport: (format: 'pdf' | 'html' | 'xlsx') => void;
  t: (key: string) => string;
}

export function AssessmentActionsDropdown({ onViewDetails, onExportReport, t }: AssessmentActionsDropdownProps) {
  const [open, setOpen] = React.useState(false);
  const [anchorEl, setAnchorEl] = React.useState<HTMLElement | null>(null);

  const handleClick = (event: React.MouseEvent<HTMLElement>) => {
    setAnchorEl(event.currentTarget);
    setOpen(true);
  };

  const handleClose = () => {
    setOpen(false);
    setAnchorEl(null);
  };

  const handleExport = (format: 'pdf' | 'html' | 'xlsx') => {
    handleClose();
    onExportReport(format);
  };

  const handleView = () => {
    handleClose();
    onViewDetails();
  };

  return (
    <div>
      <Button variant="ghost" size="icon" onClick={handleClick} ref={setAnchorEl}>
        <Settings className="h-4 w-4" />
      </Button>
      {open && anchorEl && (
        <div
          style={{
            position: 'absolute',
            top: anchorEl.getBoundingClientRect().bottom + window.scrollY + 4,
            left: anchorEl.getBoundingClientRect().left + window.scrollX - 160,
            zIndex: 50,
            minWidth: '8rem',
            background: 'var(--popover)',
            border: '1px solid var(--border)',
            borderRadius: '0.5rem',
            padding: '0.5rem',
            boxShadow: '0 10px 15px -3px rgb(0 0 0 / 0.1)',
          }}
          onClick={handleClose}
        >
          <button
            onClick={handleView}
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: '0.5rem',
              width: '100%',
              padding: '0.5rem 1rem',
              background: 'transparent',
              border: 'none',
              cursor: 'pointer',
              fontSize: '0.875rem',
              color: 'var(--popover-foreground)',
            }}
          >
            <Eye className="h-4 w-4" />
            {t('actions.viewDetails')}
          </button>
          <hr style={{ borderColor: 'var(--muted)', margin: '0.5rem 0' }} />
          <button
            onClick={() => handleExport('pdf')}
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: '0.5rem',
              width: '100%',
              padding: '0.5rem 1rem',
              background: 'transparent',
              border: 'none',
              cursor: 'pointer',
              fontSize: '0.875rem',
              color: 'var(--popover-foreground)',
            }}
          >
            <FileText className="h-4 w-4" />
            {t('actions.exportPdf')}
          </button>
          <button
            onClick={() => handleExport('html')}
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: '0.5rem',
              width: '100%',
              padding: '0.5rem 1rem',
              background: 'transparent',
              border: 'none',
              cursor: 'pointer',
              fontSize: '0.875rem',
              color: 'var(--popover-foreground)',
            }}
          >
            <FileText className="h-4 w-4" />
            {t('actions.exportHtml')}
          </button>
          <button
            onClick={() => handleExport('xlsx')}
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: '0.5rem',
              width: '100%',
              padding: '0.5rem 1rem',
              background: 'transparent',
              border: 'none',
              cursor: 'pointer',
              fontSize: '0.875rem',
              color: 'var(--popover-foreground)',
            }}
          >
            <BarChart3 className="h-4 w-4" />
            {t('actions.exportXlsx')}
          </button>
        </div>
      )}
    </div>
  );
}