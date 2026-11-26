import axios, { AxiosError, InternalAxiosRequestConfig } from 'axios';

// In-memory token storage (XSS safe)
let inMemoryToken: string | null = null;
let logoutHandler: (() => void) | null = null;

export const setAuthToken = (token: string | null) => {
  inMemoryToken = token;
};

export const getAuthToken = (): string | null => {
  if (inMemoryToken) return inMemoryToken;
  try {
    const stored =
      sessionStorage.getItem('phishguard_token') ||
      localStorage.getItem('phishguard_token');
    if (stored) {
      inMemoryToken = stored;
      return stored;
    }
  } catch {
    // Ignore storage access errors
  }
  return null;
};

export const clearAuthTokens = () => {
  inMemoryToken = null;
  try {
    sessionStorage.removeItem('phishguard_token');
    sessionStorage.removeItem('phishguard_user');
    sessionStorage.removeItem('pending_auth_email');
    localStorage.removeItem('phishguard_token');
    localStorage.removeItem('phishguard_user');
    localStorage.removeItem('pending_auth_email');
    localStorage.removeItem('token');
    localStorage.removeItem('user');
  } catch {
    // Ignore storage access errors
  }
};

export const registerLogoutHandler = (handler: () => void) => {
  logoutHandler = handler;
};

const API_URL = import.meta.env.VITE_API_URL || 'http://localhost:8000/api/v1';

export const api = axios.create({
  baseURL: API_URL,
  timeout: 30000,
  headers: {
    'Content-Type': 'application/json',
  },
});

// Request Interceptor: add Authorization Bearer token from memory or storage
api.interceptors.request.use(
  (config: InternalAxiosRequestConfig) => {
    const token = getAuthToken();
    if (token) {
      config.headers.Authorization = `Bearer ${token}`;
    } else {
      delete config.headers.Authorization;
    }
    return config;
  },
  (error) => {
    return Promise.reject(error);
  }
);

// Response Interceptor: 401 -> logout + redirect /login
api.interceptors.response.use(
  (response) => response,
  (error: AxiosError) => {
    if (error.response && error.response.status === 401) {
      clearAuthTokens();
      if (logoutHandler) {
        logoutHandler();
      }
      if (
        window.location.pathname !== '/login' &&
        !window.location.pathname.startsWith('/verify-otp') &&
        window.location.pathname !== '/register'
      ) {
        window.location.href = '/login';
      }
    }
    return Promise.reject(error);
  }
);

export default api;
