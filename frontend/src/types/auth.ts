export type UserRole = 'admin' | 'security_analyst' | 'organisation_user';

export interface User {
  id: string;
  email: string;
  full_name: string;
  organisation_name: string;
  role: UserRole;
  is_verified: boolean;
  created_at: string;
}

export interface RegisterData {
  full_name: string;
  organisation_name: string;
  email: string;
  password: string;
  confirm_password: string;
}

export interface AuthResponse {
  access_token: string;
  token_type: string;
  refresh_token?: string;
  user: User;
}

export interface OTPResponse {
  message: string;
  email: string;
}

export interface ApiResponse<T = any> {
  data?: T;
  message?: string;
  detail?: string | { msg: string }[];
}
