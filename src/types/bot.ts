export type PhotoLookupStage =
  | 'idle'
  | 'queued'
  | 'awaiting_payment'
  | 'starting'
  | 'opening'
  | 'login'
  | 'verifying_login'
  | 'update_profile'
  | 'submitting_nida'
  | 'extracting_photo'
  | 'completed';

export interface ExtractedPhoto {
  base64Png: string;
  width: number;
  height: number;
  filename: string;
  sourceHint: string;
}

export interface FetchPhotoResponse {
  photo?: ExtractedPhoto;
  error?: string;
}

export type StreamProgressEvent =
  | { type: 'progress'; percent: number; stage: Exclude<PhotoLookupStage, 'idle'> }
  | { type: 'result'; photo: ExtractedPhoto }
  | { type: 'error'; error: string };

export interface ApiKeyItem {
  id: string;
  maskedKey: string;
  clientName: string;
  dailyLimit: number;
  dailyUsed: number;
  dailyRemaining: number | null;
  dailyDate: string;
  active: boolean;
  source: 'env' | 'dashboard';
  createdAt: number;
  lastSeenAt: number | null;
  requestCount: number;
  successCount: number;
  blockedAttempts: number;
}

export interface ApiAuditItem {
  id: string;
  at: string;
  event: string;
  clientName: string;
  maskedKey: string;
  ip: string;
  systemId: string;
  detail: string;
}

export interface StorageStatus {
  provider: 'supabase' | 'local';
  mode: 'connected' | 'needs_table' | 'unconfigured' | 'error';
  missingEnvVars: string[];
  errorMessage?: string;
  sqlSetup?: string;
}

