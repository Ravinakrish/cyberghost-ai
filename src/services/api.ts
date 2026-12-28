import {
  PhishingScanResult,
  ProfileComparisonResult,
  ProfileSnapshot,
  SmsScanResult,
} from '../types/threat';

const DEFAULT_API_BASE_URL = 'https://cyberghost-ai.onrender.com';
const rawBaseUrl = import.meta.env.VITE_API_BASE_URL?.trim() || DEFAULT_API_BASE_URL;
export const API_BASE_URL = rawBaseUrl.replace(/\/+$/, '');

export interface HealthCheckResponse {
  status: string;
  message: string;
}

/**
 * Reusable HTTP GET helper with timeout and error handling.
 */
export async function apiGet<T>(path: string, timeoutMs = 8000): Promise<T> {
  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetch(`${API_BASE_URL}${path}`, {
      method: 'GET',
      headers: {
        Accept: 'application/json',
      },
      signal: controller.signal,
    });

    if (!response.ok) {
      throw new Error(`HTTP ${response.status} ${response.statusText}`);
    }

    return (await response.json()) as T;
  } catch (error) {
    if (error instanceof Error && error.name === 'AbortError') {
      throw new Error('Backend request timed out');
    }
    throw error;
  } finally {
    window.clearTimeout(timer);
  }
}

/**
 * Reusable HTTP POST helper with timeout and error handling.
 */
export async function apiPost<TReq, TRes>(
  path: string,
  body: TReq,
  timeoutMs = 15000
): Promise<TRes> {
  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetch(`${API_BASE_URL}${path}`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify(body),
      signal: controller.signal,
    });

    if (!response.ok) {
      let detail = `HTTP ${response.status} ${response.statusText}`;
      try {
        const errBody = (await response.json()) as { detail?: string };
        if (errBody?.detail) {
          detail = errBody.detail;
        }
      } catch {
        // Ignore JSON parse errors on error responses
      }
      throw new Error(detail);
    }

    return (await response.json()) as TRes;
  } catch (error) {
    if (error instanceof Error && error.name === 'AbortError') {
      throw new Error('Backend request timed out');
    }
    throw error;
  } finally {
    window.clearTimeout(timer);
  }
}

const HEALTH_CHECK_TIMEOUT_MS = 30000;
const HEALTH_CHECK_RETRY_DELAY_MS = 1500;

function isTemporaryError(error: unknown): boolean {
  if (!(error instanceof Error)) return true;

  // Timeout thrown by apiGet
  if (error.message === 'Backend request timed out' || error.name === 'AbortError') {
    return true;
  }

  // Browser network failure (e.g. "Failed to fetch", connection reset while waking up)
  if (error.name === 'TypeError') {
    return true;
  }

  // Temporary gateway errors returned briefly during Render cold starts
  if (/^HTTP (502|503|504)\b/.test(error.message)) {
    return true;
  }

  return false;
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => window.setTimeout(resolve, ms));
}

/**
 * Checks whether the FastAPI backend (/api/health) is reachable and healthy.
 * Uses a 30s timeout and one safe automatic retry for Render Free Tier cold starts.
 */
export async function checkBackendHealth(): Promise<HealthCheckResponse> {
  try {
    return await apiGet<HealthCheckResponse>('/api/health', HEALTH_CHECK_TIMEOUT_MS);
  } catch (error) {
    if (!isTemporaryError(error)) {
      throw error;
    }

    await delay(HEALTH_CHECK_RETRY_DELAY_MS);
    return apiGet<HealthCheckResponse>('/api/health', HEALTH_CHECK_TIMEOUT_MS);
  }
}

/**
 * Sends a URL to the FastAPI backend for real phishing security analysis.
 */
export async function analyzePhishingUrl(
  url: string
): Promise<PhishingScanResult> {
  return apiPost<{ url: string }, PhishingScanResult>(
    '/api/phishing/analyze',
    { url }
  );
}

/**
 * Sends an SMS sender and message to the FastAPI backend for rule-based scam analysis.
 */
export async function analyzeSmsMessage(
  sender: string,
  message: string
): Promise<SmsScanResult> {
  return apiPost<{ sender: string; message: string }, SmsScanResult>(
    '/api/sms/analyze',
    { sender, message }
  );
}

export interface ProfileCompareRequestPayload {
  official: ProfileSnapshot;
  suspect: ProfileSnapshot;
  avatarSimilarity: number | null;
}

/**
 * Compares an official reference profile against a suspect profile via the FastAPI backend.
 * Pass null for avatarSimilarity when no visual estimate is available.
 */
export async function compareProfiles(
  official: ProfileSnapshot,
  suspect: ProfileSnapshot,
  avatarSimilarity: number | null = null
): Promise<ProfileComparisonResult> {
  return apiPost<ProfileCompareRequestPayload, ProfileComparisonResult>(
    '/api/profile/analyze',
    { official, suspect, avatarSimilarity }
  );
}
