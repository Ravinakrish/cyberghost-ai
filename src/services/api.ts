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
 * Checks whether the FastAPI backend (/api/health) is reachable and healthy.
 */
export async function checkBackendHealth(): Promise<HealthCheckResponse> {
  return apiGet<HealthCheckResponse>('/api/health');
}
