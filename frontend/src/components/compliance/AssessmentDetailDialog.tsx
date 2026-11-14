'use client';

import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogDescription, DialogFooter } from '@/components/ui/dialog';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import { FileText, BarChart3 } from 'lucide-react';
import { Assessment } from './ComplianceContent';

interface AssessmentDetailDialogProps {
  assessment: Assessment;
  onClose: () => void;
  onExportReport: (assessmentId: string, format: 'pdf' | 'html' | 'xlsx') => void;
  t: (key: string) => string;
}

export function AssessmentDetailDialog({ assessment, onClose, onExportReport, t }: AssessmentDetailDialogProps) {
  return (
    <Dialog open={true} onOpenChange={onClose}>
      <DialogContent className="max-w-3xl max-h-[80vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>{assessment.framework} Assessment</DialogTitle>
          <DialogDescription>Organization: {assessment.organization_id}</DialogDescription>
        </DialogHeader>
        <div className="space-y-4">
          <div className="grid grid-cols-4 gap-4">
            <Card>
              <CardContent className="text-center">
                <p className="text-3xl font-bold text-success">{assessment.score || 0}%</p>
                <p className="text-sm text-muted-foreground">{t('assessments.score')}</p>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="text-center">
                <p className="text-3xl font-bold text-success">{assessment.passed_controls || 0}</p>
                <p className="text-sm text-muted-foreground">{t('assessments.passed')}</p>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="text-center">
                <p className="text-3xl font-bold text-destructive">{assessment.failed_controls || 0}</p>
                <p className="text-sm text-muted-foreground">{t('assessments.failed')}</p>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="text-center">
                <p className="text-3xl font-bold">{assessment.total_controls || 0}</p>
                <p className="text-sm text-muted-foreground">{t('assessments.total')}</p>
              </CardContent>
            </Card>
          </div>
          <div className="flex gap-2">
            <Button variant="outline" onClick={() => onExportReport(assessment.id, 'pdf')}>
              <FileText className="h-4 w-4 mr-1" />
              {t('actions.exportPdf')}
            </Button>
            <Button variant="outline" onClick={() => onExportReport(assessment.id, 'html')}>
              <FileText className="h-4 w-4 mr-1" />
              {t('actions.exportHtml')}
            </Button>
            <Button variant="outline" onClick={() => onExportReport(assessment.id, 'xlsx')}>
              <BarChart3 className="h-4 w-4 mr-1" />
              {t('actions.exportXlsx')}
            </Button>
          </div>
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>{t('common.close')}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}