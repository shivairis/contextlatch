'use client';

import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogDescription, DialogFooter } from '@/components/ui/dialog';
import { Button } from '@/components/ui/button';
import {
  Select,
  SelectTrigger,
  SelectValue,
  SelectContent,
  SelectItem,
} from '@/components/ui/select';
import { Framework } from './ComplianceContent';

interface AssessmentDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onSubmit: () => void;
  frameworks: Framework[];
  t: (key: string) => string;
  runningAssessment: boolean;
}

export function AssessmentDialog({ open, onOpenChange, onSubmit, frameworks, t, runningAssessment }: AssessmentDialogProps) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t('assessments.runTitle')}</DialogTitle>
          <DialogDescription>{t('assessments.runDesc')}</DialogDescription>
        </DialogHeader>
        <form onSubmit={(e) => { e.preventDefault(); onSubmit(); }} className="space-y-4">
          <Select defaultValue="org-1">
            <SelectTrigger>
              <SelectValue placeholder={t('assessments.organization')} />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="org-1">Organization 1</SelectItem>
              <SelectItem value="org-2">Organization 2</SelectItem>
            </SelectContent>
          </Select>
          <Select defaultValue="soc2">
            <SelectTrigger>
              <SelectValue placeholder={t('assessments.framework')} />
            </SelectTrigger>
            <SelectContent>
              {frameworks.map((f) => (
                <SelectItem key={f.id} value={f.id}>{f.name} v{f.version}</SelectItem>
              ))}
            </SelectContent>
          </Select>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
              {t('common.cancel')}
            </Button>
            <Button type="submit" loading={runningAssessment}>
              {runningAssessment ? t('assessments.running') : t('runAssessment')}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}