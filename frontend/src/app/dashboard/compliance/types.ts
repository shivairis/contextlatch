export interface Framework {
  id: string;
  name: string;
  version: string;
  description: string;
  control_count: number;
}

export interface Assessment {
  id: string;
  framework: string;
  organization_id: string;
  status: 'pending' | 'running' | 'completed' | 'failed';
  score?: number;
  passed_controls?: number;
  failed_controls?: number;
  total_controls?: number;
  started_at: string;
  completed_at?: string;
}

export interface Control {
  id: string;
  framework: string;
  title: string;
  description: string;
  requirement: string;
  status: 'pass' | 'fail' | 'not_applicable' | 'not_tested';
  evidence_count: number;
}

export const assessmentSchema = {
  organization_id: 'string',
  framework: 'string',
} as const;

export type AssessmentForm = {
  organization_id: string;
  framework: string;
};