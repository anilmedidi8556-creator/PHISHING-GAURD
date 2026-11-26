import React, { createContext, useContext, useState, useEffect, useCallback } from 'react';
import api, { setAuthToken, clearAuthTokens, registerLogoutHandler } from '../api/axios';
import { User, RegisterData, AuthResponse, OTPResponse } from '../types/auth';

const USER_STORAGE_KEY = 'phishguard_user';
const TOKEN_STORAGE_KEY = 'phishguard_token';

export interface AuthContextType {
  user: User | null;
  accessToken: string | null;
  isAuthenticated: boolean;
  isLoading: boolean;
  login: (email: string, password: string) => Promise<{ email: string }>;
  verifyOTP: (email: string, otp: string, purpose?: string) => Promise<void>;
  logout: () => void;
  register: (data: RegisterData) => Promise<{ email: string }>;
  verifyRegistrationOTP: (email: string, otp: string) => Promise<void>;
  resendOTP: (email: string, purpose: string) => Promise<void>;
  forgotPassword: (email: string) => Promise<void>;
  resetPassword: (
    email: string,
    otp: string,
    newPassword: string,
    confirmPassword: string
  ) => Promise<void>;
  updateUser: (updatedUser: Partial<User>) => void;
}

const AuthContext = createContext<AuthContextType | undefined>(undefined);

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [user, setUser] = useState<User | null>(null);
  const [accessToken, setAccessTokenState] = useState<string | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(true);

  // Sync token with axios module memory
  const updateToken = useCallback((token: string | null) => {
    setAccessTokenState(token);
    setAuthToken(token);
  }, []);

  const logout = useCallback(() => {
    setUser(null);
    updateToken(null);
    clearAuthTokens();
  }, [updateToken]);

  // Register logout handler for axios 401 interceptor
  useEffect(() => {
    registerLogoutHandler(() => {
      logout();
    });
  }, [logout]);

  // Restore user from storage on mount and validate
  useEffect(() => {
    const initializeAuth = async () => {
      try {
        const storedToken =
          sessionStorage.getItem(TOKEN_STORAGE_KEY) ||
          localStorage.getItem(TOKEN_STORAGE_KEY);
        if (storedToken) {
          updateToken(storedToken);
        }

        const storedUser =
          sessionStorage.getItem(USER_STORAGE_KEY) ||
          localStorage.getItem(USER_STORAGE_KEY);
        if (storedUser && storedToken) {
          const parsedUser: User = JSON.parse(storedUser);
          setUser(parsedUser);

          // Validate active session token with /auth/me
          try {
            const res = await api.get('/auth/me');
            if (res.data) {
              setUser(res.data);
              sessionStorage.setItem(USER_STORAGE_KEY, JSON.stringify(res.data));
            }
          } catch (meErr: any) {
            if (meErr.response && meErr.response.status === 401) {
              logout();
            }
          }
        } else if (!storedToken) {
          logout();
        }
      } catch (err) {
        console.error('Error restoring session:', err);
        logout();
      } finally {
        setIsLoading(false);
      }
    };

    initializeAuth();
  }, [updateToken, logout]);

  const login = async (email: string, password: string): Promise<{ email: string }> => {
    // Clear any lingering session from another account before initiating login
    logout();
    const response = await api.post<OTPResponse>('/auth/login', {
      email,
      password,
    });
    return { email: response.data.email || email };
  };

  const verifyOTP = async (
    email: string,
    otp: string,
    purpose: string = 'login'
  ): Promise<void> => {
    // Clear old session before setting verified credentials
    logout();
    const response = await api.post<AuthResponse>('/auth/verify-otp', {
      email,
      otp,
      purpose,
    });

    const { access_token, user: userData } = response.data;
    updateToken(access_token);
    setUser(userData);
    sessionStorage.setItem(USER_STORAGE_KEY, JSON.stringify(userData));
    sessionStorage.setItem(TOKEN_STORAGE_KEY, access_token);
  };

  const register = async (data: RegisterData): Promise<{ email: string }> => {
    // Clear any prior authenticated session before creating a new account
    logout();
    const response = await api.post<OTPResponse>('/auth/register', data);
    return { email: response.data.email || data.email };
  };

  const verifyRegistrationOTP = async (email: string, otp: string): Promise<void> => {
    // Clear prior session before binding new registered account
    logout();
    const response = await api.post<AuthResponse>('/auth/verify-registration-otp', {
      email,
      otp,
    });

    const { access_token, user: userData } = response.data;
    updateToken(access_token);
    setUser(userData);
    sessionStorage.setItem(USER_STORAGE_KEY, JSON.stringify(userData));
    sessionStorage.setItem(TOKEN_STORAGE_KEY, access_token);
  };

  const resendOTP = async (email: string, purpose: string): Promise<void> => {
    await api.post('/auth/resend-otp', {
      email,
      purpose,
    });
  };

  const forgotPassword = async (email: string): Promise<void> => {
    await api.post('/auth/forgot-password', { email });
  };

  const resetPassword = async (
    email: string,
    otp: string,
    newPassword: string,
    confirmPassword: string
  ): Promise<void> => {
    await api.post('/auth/reset-password', {
      email,
      otp,
      new_password: newPassword,
      confirm_password: confirmPassword,
    });
  };

  const updateUser = (updated: Partial<User>) => {
    if (user) {
      const merged = { ...user, ...updated };
      setUser(merged);
      sessionStorage.setItem(USER_STORAGE_KEY, JSON.stringify(merged));
    }
  };

  const isAuthenticated = Boolean(user && (accessToken || sessionStorage.getItem(USER_STORAGE_KEY)));

  return (
    <AuthContext.Provider
      value={{
        user,
        accessToken,
        isAuthenticated,
        isLoading,
        login,
        verifyOTP,
        logout,
        register,
        verifyRegistrationOTP,
        resendOTP,
        forgotPassword,
        resetPassword,
        updateUser,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
};

export const useAuth = (): AuthContextType => {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
};
