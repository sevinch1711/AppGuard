export enum PermissionLevel {
  NORMAL = 'NORMAL',
  DANGEROUS = 'DANGEROUS',
  SIGNATURE = 'SIGNATURE',
}

export interface Permission {
  id: string;
  name: string;
  description: string;
  level: PermissionLevel;
}

export enum RiskLevel {
  SAFE = 'SAFE',
  MODERATE = 'MODERATE',
  HIGH = 'HIGH',
  CRITICAL = 'CRITICAL',
}

export type Language = 'en' | 'ru' | 'uz';

export interface DetectedMetadata {
  name: string;
  category: string;
  developer: string;
  downloads?: string;
  rating?: string;
  permissions: string[];
}

export interface PermissionClarification {
  permission: string;
  explanation: string;
}

export interface SecurityAnalysisResult {
  riskScore: number; // 0-100
  riskLevel: RiskLevel;
  verdict: string;
  
  // New deep analysis fields
  developerAnalysis: {
    credibility: "LOW" | "MEDIUM" | "HIGH";
    notes: string;
  };
  descriptionAnalysis: {
    isMisleading: boolean;
    notes: string;
  };
  userSentiment?: {
    sentiment: "NEGATIVE" | "NEUTRAL" | "POSITIVE";
    commonComplaints: string[];
  };

  analysisPoints: string[];
  dangerousCombinations: string[];
  permissionClarifications: PermissionClarification[]; // New field for explanations
  recommendation: string;
  detectedMetadata?: DetectedMetadata;
  
  // VirusTotal Integration
  virusTotalUrl?: string;

  // Grounding
  groundingUrls?: string[];
}

export interface AppProfile {
  appName: string;
  developerName: string; // New
  description: string;   // New
  category: string;
  selectedPermissions: string[];
}