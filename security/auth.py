# backend/auth.py
"""
Authentication Module for Yasai Platform
Handles user authentication, authorization, password management, and security utilities
"""

from flask import request, jsonify, g, session
from functools import wraps
from datetime import datetime, timedelta
import jwt
import bcrypt
import re
import secrets
import string
from bson.objectid import ObjectId
from bson.json_util import dumps

# Import configurations and models
from backend.config import Config
from database.models import db, User, Session as UserSession, ActivityLog, IntrusionDetection
from backend.email_service import EmailService
from .captcha import ReCaptcha
from .security import PasswordValidator, InputValidator, JWTAuth


# ----------------------------------------------------------------------
# Decorators for Authentication & Authorization
# ----------------------------------------------------------------------

def login_required(f):
    """
    Decorator to require valid JWT token for route access
    Usage: @login_required
    """
    @wraps(f)
    def decorated_function(*args, **kwargs):
        auth_header = request.headers.get('Authorization')
        
        if not auth_header or not auth_header.startswith('Bearer '):
            return jsonify({
                'success': False,
                'error': 'Authentication required',
                'message': 'Missing or invalid authorization header'
            }), 401
        
        token = auth_header.split(' ')[1]
        payload = UserSession.verify_token(token)
        
        if not payload:
            return jsonify({
                'success': False,
                'error': 'Invalid or expired token',
                'message': 'Please login again'
            }), 401
        
        # Set user info in Flask global context
        g.user_id = payload.get('user_id')
        g.username = payload.get('username')
        g.email = payload.get('email')
        g.roles = payload.get('roles', [])
        g.token = token
        
        return f(*args, **kwargs)
    
    return decorated_function


def role_required(required_roles):
    """
    Decorator to require specific user roles
    Usage: @role_required(['farmer', 'admin'])
    """
    def decorator(f):
        @wraps(f)
        @login_required
        def decorated_function(*args, **kwargs):
            user_roles = g.roles
            
            # Check if user has any of the required roles
            if not any(role in user_roles for role in required_roles):
                return jsonify({
                    'success': False,
                    'error': 'Access denied',
                    'message': f'Required roles: {", ".join(required_roles)}'
                }), 403
            
            return f(*args, **kwargs)
        return decorated_function
    return decorator


def admin_required(f):
    """Decorator for admin-only routes"""
    @wraps(f)
    @role_required(['admin'])
    def decorated_function(*args, **kwargs):
        return f(*args, **kwargs)
    return decorated_function


def farmer_required(f):
    """Decorator for farmer-only routes"""
    @wraps(f)
    @role_required(['farmer'])
    def decorated_function(*args, **kwargs):
        return f(*args, **kwargs)
    return decorated_function


def buyer_required(f):
    """Decorator for buyer-only routes"""
    @wraps(f)
    @role_required(['buyer', 'user'])
    def decorated_function(*args, **kwargs):
        return f(*args, **kwargs)
    return decorated_function


def refresh_token_required(f):
    """
    Decorator to validate refresh token
    Separate from access token validation
    """
    @wraps(f)
    def decorated_function(*args, **kwargs):
        auth_header = request.headers.get('Authorization')
        
        if not auth_header or not auth_header.startswith('Bearer '):
            return jsonify({
                'success': False,
                'error': 'Refresh token required'
            }), 401
        
        token = auth_header.split(' ')[1]
        
        try:
            payload = jwt.decode(
                token, 
                Config.JWT_SECRET_KEY, 
                algorithms=['HS256']
            )
            
            # Verify it's a refresh token
            if payload.get('type') != 'refresh':
                return jsonify({
                    'success': False,
                    'error': 'Invalid token type',
                    'message': 'Refresh token required'
                }), 401
            
            g.user_id = payload.get('user_id')
            g.token_type = 'refresh'
            
            return f(*args, **kwargs)
            
        except jwt.ExpiredSignatureError:
            return jsonify({
                'success': False,
                'error': 'Refresh token expired',
                'message': 'Please login again'
            }), 401
        except jwt.InvalidTokenError:
            return jsonify({
                'success': False,
                'error': 'Invalid refresh token'
            }), 401
    
    return decorated_function


def csrf_protect(f):
    """
    CSRF protection for state-changing operations
    Requires CSRF token in request headers
    """
    @wraps(f)
    def decorated_function(*args, **kwargs):
        csrf_token = request.headers.get('X-CSRF-Token')
        session_token = session.get('csrf_token')
        
        from .security import CSRFProtection
        if not csrf_token or not CSRFProtection.validate_token(csrf_token, session_token):
            return jsonify({
                'success': False,
                'error': 'CSRF validation failed',
                'message': 'Invalid or missing CSRF token'
            }), 403
        
        return f(*args, **kwargs)
    
    return decorated_function


# ----------------------------------------------------------------------
# Authentication Helper Functions
# ----------------------------------------------------------------------

class AuthHelper:
    """Helper functions for authentication flows"""
    
    @staticmethod
    def generate_secure_password(length=12):
        """
        Generate a cryptographically secure random password
        Used for password reset functionality
        """
        alphabet = string.ascii_letters + string.digits + "!@#$%^&*"
        password = ''.join(secrets.choice(alphabet) for _ in range(length))
        return password
    
    @staticmethod
    def validate_login_input(username_or_email, password):
        """
        Validate login input before processing
        Returns: (is_valid, error_message)
        """
        if not username_or_email or not username_or_email.strip():
            return False, "Username or email is required"
        
        if not password or not password.strip():
            return False, "Password is required"
        
        if len(password) < 8:
            return False, "Password must be at least 8 characters"
        
        return True, None
    
    @staticmethod
    def validate_registration_input(data):
        """
        Validate registration input comprehensively
        Returns: (is_valid, errors_dict)
        """
        errors = {}
        
        # Email validation
        email = data.get('email', '').strip()
        if not email:
            errors['email'] = "Email is required"
        elif not InputValidator.validate_email(email):
            errors['email'] = "Invalid email format"
        
        # Username validation
        username = data.get('username', '').strip()
        if not username:
            errors['username'] = "Username is required"
        elif not InputValidator.validate_username(username):
            errors['username'] = "Username must be 3-20 characters (letters, numbers, underscore only)"
        
        # Password validation
        password = data.get('password', '')
        if not password:
            errors['password'] = "Password is required"
        else:
            password_check = PasswordValidator.check_strength(password)
            if not password_check['valid']:
                errors['password'] = password_check['messages'][0] if password_check['messages'] else "Password is too weak"
        
        # Full name validation
        full_name = data.get('full_name', '').strip()
        if not full_name:
            errors['full_name'] = "Full name is required"
        elif len(full_name) < 2:
            errors['full_name'] = "Full name must be at least 2 characters"
        
        # Phone validation (optional but must be valid if provided)
        phone = data.get('phone', '').strip()
        if phone and not InputValidator.validate_phone(phone):
            errors['phone'] = "Invalid Indian phone number (should start with 6-9 and be 10 digits)"
        
        # Role validation
        role = data.get('role', 'user')
        valid_roles = ['user', 'buyer', 'farmer']
        if role not in valid_roles:
            errors['role'] = f"Invalid role. Must be one of: {', '.join(valid_roles)}"
        
        return len(errors) == 0, errors
    
    @staticmethod
    def get_client_ip():
        """Get real client IP address behind proxies"""
        if request.headers.get('X-Forwarded-For'):
            return request.headers.get('X-Forwarded-For').split(',')[0].strip()
        return request.remote_addr
    
    @staticmethod
    def get_user_agent():
        """Get user agent string"""
        return request.headers.get('User-Agent', 'Unknown')
    
    @staticmethod
    def is_rate_limited(identifier, limit=5, window=300):
        """
        Check if an identifier (IP, username) is rate limited
        Uses Redis if available, otherwise in-memory cache
        """
        try:
            from .intrusion_detection import RateLimiter
            is_limited, count, limit = RateLimiter.is_rate_limited(identifier, limit, window)
            return is_limited
        except ImportError:
            # Fallback to simple in-memory rate limiting
            # This is not persistent across server restarts
            from collections import defaultdict
            import time
            
            if not hasattr(AuthHelper, '_rate_cache'):
                AuthHelper._rate_cache = defaultdict(list)
            
            now = time.time()
            cutoff = now - window
            
            # Clean old entries
            AuthHelper._rate_cache[identifier] = [
                ts for ts in AuthHelper._rate_cache[identifier] if ts > cutoff
            ]
            
            # Check limit
            if len(AuthHelper._rate_cache[identifier]) >= limit:
                return True
            
            # Add current attempt
            AuthHelper._rate_cache[identifier].append(now)
            return False


# ----------------------------------------------------------------------
# Main Authentication Service Class
# ----------------------------------------------------------------------

class AuthService:
    """
    Main authentication service handling all auth operations
    Integrates with MongoDB, JWT, bcrypt, email, and reCAPTCHA
    """
    
    # ------------------------------------------------------------------
    # Registration Flow
    # ------------------------------------------------------------------
    
    @staticmethod
    def register(data):
        """
        Complete registration process with validation, password hashing,
        and email OTP generation
        """
        # Validate input
        is_valid, errors = AuthHelper.validate_registration_input(data)
        if not is_valid:
            return {
                'success': False,
                'errors': errors,
                'status_code': 400
            }
        
        # Sanitize inputs
        email = InputValidator.sanitize_string(data.get('email')).lower()
        username = InputValidator.sanitize_string(data.get('username')).lower()
        full_name = InputValidator.sanitize_string(data.get('full_name'))
        phone = InputValidator.sanitize_string(data.get('phone', ''))
        role = data.get('role', 'user')
        
        # Check if user exists
        if User.find_by_email(email):
            return {
                'success': False,
                'errors': {'email': 'Email already registered'},
                'status_code': 409
            }
        
        if User.find_by_username(username):
            return {
                'success': False,
                'errors': {'username': 'Username already taken'},
                'status_code': 409
            }
        
        # Prepare user data
        user_data = {
            'email': email,
            'username': username,
            'full_name': full_name,
            'phone': phone,
            'roles': [role],
            'email_verified': False,
            'phone_verified': False,
            'is_active': True,
            'is_locked': False,
            'login_count': 0,
            'failed_login_attempts': 0,
            'last_login': None,
            'last_password_change': None,
            'created_at': datetime.utcnow(),
            'updated_at': datetime.utcnow(),
            'profile_complete': False,
            'preferences': {
                'notifications': True,
                'email_updates': True,
                'language': 'en'
            }
        }
        
        # Hash password
        user_data['password'] = User.hash_password(data.get('password'))
        
        try:
            # Create user in database
            user_id = User.create(user_data)
            
            # Generate and send OTP for email verification
            otp_sent = EmailService.send_otp_email(email)
            
            # Log registration activity
            ActivityLog.log(
                user_id=user_id,
                action='USER_REGISTERED',
                details={
                    'email': email,
                    'role': role,
                    'otp_sent': otp_sent
                },
                ip_address=AuthHelper.get_client_ip(),
                user_agent=AuthHelper.get_user_agent()
            )
            
            # Return success response
            return {
                'success': True,
                'data': {
                    'user_id': user_id,
                    'email': email,
                    'username': username,
                    'role': role,
                    'email_verified': False,
                    'message': 'Registration successful. Please verify your email with the OTP sent.',
                    'requires_verification': True
                },
                'status_code': 201
            }
            
        except Exception as e:
            return {
                'success': False,
                'error': f'Registration failed: {str(e)}',
                'status_code': 500
            }
    
    # ------------------------------------------------------------------
    # Email Verification Flow
    # ------------------------------------------------------------------
    
    @staticmethod
    def verify_email(email, otp):
        """
        Verify user email with OTP
        """
        if not email or not otp:
            return {
                'success': False,
                'error': 'Email and OTP are required',
                'status_code': 400
            }
        
        from database.models import OTPVerification
        
        # Verify OTP
        if OTPVerification.verify(email, otp):
            # Find and update user
            user = User.find_by_email(email)
            if user:
                from bson.objectid import ObjectId
                db.users.update_one(
                    {'_id': user['_id']},
                    {
                        '$set': {
                            'email_verified': True,
                            'updated_at': datetime.utcnow()
                        }
                    }
                )
                
                # Log verification
                ActivityLog.log(
                    user_id=str(user['_id']),
                    action='EMAIL_VERIFIED',
                    details={'email': email},
                    ip_address=AuthHelper.get_client_ip()
                )
                
                # Generate JWT tokens for auto-login
                tokens = JWTAuth.generate_tokens(str(user['_id']), user)
                
                return {
                    'success': True,
                    'data': {
                        'message': 'Email verified successfully',
                        'email_verified': True,
                        'tokens': tokens
                    },
                    'status_code': 200
                }
        
        return {
            'success': False,
            'error': 'Invalid or expired OTP',
            'status_code': 400
        }
    
    @staticmethod
    def resend_otp(email):
        """
        Resend verification OTP
        """
        if not email:
            return {
                'success': False,
                'error': 'Email is required',
                'status_code': 400
            }
        
        # Check rate limiting (prevent OTP spam)
        ip = AuthHelper.get_client_ip()
        if AuthHelper.is_rate_limited(f'otp:{ip}', limit=3, window=600):
            return {
                'success': False,
                'error': 'Too many OTP requests. Please try again later.',
                'status_code': 429
            }
        
        # Check if email exists
        user = User.find_by_email(email)
        if not user:
            return {
                'success': False,
                'error': 'Email not registered',
                'status_code': 404
            }
        
        # Check if already verified
        if user.get('email_verified', False):
            return {
                'success': False,
                'error': 'Email already verified',
                'status_code': 400
            }
        
        # Send new OTP
        if EmailService.send_otp_email(email):
            return {
                'success': True,
                'data': {'message': 'OTP resent successfully'},
                'status_code': 200
            }
        else:
            return {
                'success': False,
                'error': 'Failed to send OTP. Please try again.',
                'status_code': 500
            }
    
    # ------------------------------------------------------------------
    # Login Flow
    # ------------------------------------------------------------------
    
    @staticmethod
    def login(credentials, recaptcha_token=None):
        """
        Complete login flow with validation, rate limiting,
        anomaly detection, and JWT generation
        """
        username_or_email = credentials.get('username', '').strip()
        password = credentials.get('password', '')
        remember_me = credentials.get('remember_me', False)
        
        ip_address = AuthHelper.get_client_ip()
        user_agent = AuthHelper.get_user_agent()
        
        # Validate input
        is_valid, error_msg = AuthHelper.validate_login_input(username_or_email, password)
        if not is_valid:
            return {
                'success': False,
                'error': error_msg,
                'status_code': 400
            }
        
        # Check IP block
        from database.models import IntrusionDetection
        if IntrusionDetection.is_blocked(ip_address):
            block_record = db.blocked_ips.find_one({'ip_address': ip_address})
            unblock_at = block_record.get('unblock_at') if block_record else None
            
            return {
                'success': False,
                'error': 'Access denied',
                'message': 'Your IP has been temporarily blocked due to suspicious activity',
                'data': {'unblock_at': unblock_at},
                'status_code': 403
            }
        
        # Rate limiting by IP
        if AuthHelper.is_rate_limited(f'login_ip:{ip_address}', limit=10, window=300):
            return {
                'success': False,
                'error': 'Too many login attempts. Please try again later.',
                'status_code': 429
            }
        
        # Find user
        user = None
        if '@' in username_or_email:
            user = User.find_by_email(username_or_email)
        else:
            user = User.find_by_username(username_or_email)
        
        if not user:
            # Record failed attempt for username enumeration protection
            IntrusionDetection.record_failed_attempt(ip_address, username_or_email)
            
            # Return generic error message
            return {
                'success': False,
                'error': 'Invalid credentials',
                'status_code': 401
            }
        
        # Rate limiting by username
        if AuthHelper.is_rate_limited(f'login_user:{user.get("username")}', limit=5, window=300):
            return {
                'success': False,
                'error': 'Too many login attempts. Account temporarily locked.',
                'status_code': 429
            }
        
        # Check if account is locked
        if user.get('is_locked', False):
            return {
                'success': False,
                'error': 'Account is locked. Please contact support.',
                'status_code': 403
            }
        
        # Verify password
        if not User.verify_password(password, user['password']):
            # Record failed attempt
            IntrusionDetection.record_failed_attempt(ip_address, user.get('username'))
            
            # Increment failed login counter
            db.users.update_one(
                {'_id': user['_id']},
                {'$inc': {'failed_login_attempts': 1}}
            )
            
            # Log failed login
            ActivityLog.log(
                user_id=str(user['_id']),
                action='LOGIN_FAILED',
                details={'reason': 'Invalid password'},
                ip_address=ip_address,
                user_agent=user_agent
            )
            
            # Lock account after too many failures
            failed_attempts = user.get('failed_login_attempts', 0) + 1
            if failed_attempts >= 5:
                db.users.update_one(
                    {'_id': user['_id']},
                    {'$set': {'is_locked': True}}
                )
                
                # Send account locked notification
                EmailService.send_account_locked_email(
                    user['email'],
                    user.get('username'),
                    ip_address
                )
                
                return {
                    'success': False,
                    'error': 'Account locked due to too many failed attempts. Please reset your password.',
                    'status_code': 403
                }
            
            return {
                'success': False,
                'error': 'Invalid credentials',
                'status_code': 401
            }
        
        # Check if email is verified
        if not user.get('email_verified', False):
            return {
                'success': False,
                'error': 'Email not verified',
                'message': 'Please verify your email address',
                'data': {'requires_verification': True, 'email': user['email']},
                'status_code': 403
            }
        
        # Check if account is active
        if not user.get('is_active', True):
            return {
                'success': False,
                'error': 'Account is deactivated',
                'status_code': 403
            }
        
        # --- Successful login ---
        
        # Update user stats
        db.users.update_one(
            {'_id': user['_id']},
            {
                '$set': {
                    'last_login': datetime.utcnow(),
                    'last_login_ip': ip_address,
                    'last_login_user_agent': user_agent
                },
                '$inc': {'login_count': 1},
                '$set': {'failed_login_attempts': 0, 'is_locked': False}
            }
        )
        
        # Generate JWT tokens
        tokens = JWTAuth.generate_tokens(str(user['_id']), user)
        
        # Set token expiry based on remember_me
        if remember_me:
            tokens['expires_in'] = timedelta(days=30).total_seconds()
        
        # Detect anomalous login
        from .activity_logger import SecurityMonitor
        is_anomaly, reason = SecurityMonitor.detect_anomalous_login(
            str(user['_id']),
            ip_address,
            user_agent
        )
        
        if is_anomaly:
            # Log anomalous login
            ActivityLog.log(
                user_id=str(user['_id']),
                action='ANOMALOUS_LOGIN',
                details={'reason': reason, 'ip': ip_address},
                ip_address=ip_address,
                user_agent=user_agent
            )
            
            # Send security alert email
            EmailService.send_login_alert_email(
                user['email'],
                user.get('username'),
                ip_address,
                user_agent
            )
        
        # Log successful login
        ActivityLog.log(
            user_id=str(user['_id']),
            action='LOGIN_SUCCESS',
            details={
                'is_anomaly': is_anomaly,
                'reason': reason if is_anomaly else 'Normal',
                'remember_me': remember_me
            },
            ip_address=ip_address,
            user_agent=user_agent
        )
        
        # Clear failed attempts for this IP
        IntrusionDetection.clear_failed_attempts(ip_address)
        
        # Prepare user data (exclude sensitive fields)
        user_data = {
            'id': str(user['_id']),
            'username': user.get('username'),
            'full_name': user.get('full_name'),
            'email': user.get('email'),
            'phone': user.get('phone'),
            'roles': user.get('roles', []),
            'email_verified': user.get('email_verified', False),
            'profile_complete': user.get('profile_complete', False),
            'created_at': user.get('created_at'),
            'last_login': user.get('last_login')
        }
        
        return {
            'success': True,
            'data': {
                'tokens': tokens,
                'user': user_data,
                'anomalous_login': is_anomaly,
                'anomaly_reason': reason if is_anomaly else None
            },
            'status_code': 200
        }
    
    # ------------------------------------------------------------------
    # Logout Flow
    # ------------------------------------------------------------------
    
    @staticmethod
    def logout(token):
        """
        Logout user by revoking token
        """
        if token:
            UserSession.revoke_token(token)
            
            # Log logout activity if user is in context
            if hasattr(g, 'user_id'):
                ActivityLog.log(
                    user_id=g.user_id,
                    action='LOGOUT',
                    details={'method': 'explicit'},
                    ip_address=AuthHelper.get_client_ip(),
                    user_agent=AuthHelper.get_user_agent()
                )
        
        return {
            'success': True,
            'data': {'message': 'Logged out successfully'},
            'status_code': 200
        }
    
    @staticmethod
    def logout_all(user_id):
        """
        Logout from all devices by revoking all user tokens
        """
        if user_id:
            UserSession.revoke_all_user_tokens(user_id)
            
            ActivityLog.log(
                user_id=user_id,
                action='LOGOUT_ALL',
                details={},
                ip_address=AuthHelper.get_client_ip(),
                user_agent=AuthHelper.get_user_agent()
            )
            
            return {
                'success': True,
                'data': {'message': 'Logged out from all devices'},
                'status_code': 200
            }
        
        return {
            'success': False,
            'error': 'User ID required',
            'status_code': 400
        }
    
    # ------------------------------------------------------------------
    # Token Management
    # ------------------------------------------------------------------
    
    @staticmethod
    def refresh_token(refresh_token):
        """
        Generate new access token using refresh token
        """
        if not refresh_token:
            return {
                'success': False,
                'error': 'Refresh token required',
                'status_code': 400
            }
        
        new_access_token = JWTAuth.refresh_access_token(refresh_token)
        
        if not new_access_token:
            return {
                'success': False,
                'error': 'Invalid or expired refresh token',
                'status_code': 401
            }
        
        return {
            'success': True,
            'data': {
                'access_token': new_access_token,
                'token_type': 'Bearer',
                'expires_in': Config.JWT_ACCESS_TOKEN_EXPIRES.total_seconds()
            },
            'status_code': 200
        }
    
    @staticmethod
    def verify_token(token):
        """
        Verify and decode JWT token
        """
        payload = UserSession.verify_token(token)
        
        if payload:
            return {
                'success': True,
                'data': {'valid': True, 'payload': payload},
                'status_code': 200
            }
        else:
            return {
                'success': False,
                'error': 'Invalid or expired token',
                'status_code': 401
            }
    
    # ------------------------------------------------------------------
    # Password Management
    # ------------------------------------------------------------------
    
    @staticmethod
    def change_password(user_id, current_password, new_password):
        """
        Change user password (authenticated user)
        """
        if not current_password or not new_password:
            return {
                'success': False,
                'error': 'Current password and new password are required',
                'status_code': 400
            }
        
        # Get user
        user = User.find_by_id(user_id)
        if not user:
            return {
                'success': False,
                'error': 'User not found',
                'status_code': 404
            }
        
        # Verify current password
        if not User.verify_password(current_password, user['password']):
            return {
                'success': False,
                'error': 'Current password is incorrect',
                'status_code': 401
            }
        
        # Validate new password
        password_check = PasswordValidator.check_strength(new_password)
        if not password_check['valid']:
            return {
                'success': False,
                'error': 'New password is too weak',
                'data': password_check,
                'status_code': 400
            }
        
        # Prevent password reuse
        if User.verify_password(new_password, user['password']):
            return {
                'success': False,
                'error': 'New password must be different from current password',
                'status_code': 400
            }
        
        # Update password
        from bson.objectid import ObjectId
        db.users.update_one(
            {'_id': ObjectId(user_id)},
            {
                '$set': {
                    'password': User.hash_password(new_password),
                    'password_updated_at': datetime.utcnow(),
                    'updated_at': datetime.utcnow()
                }
            }
        )
        
        # Revoke all sessions (force re-login)
        UserSession.revoke_all_user_tokens(user_id)
        
        # Log activity
        ActivityLog.log(
            user_id=user_id,
            action='PASSWORD_CHANGED',
            details={},
            ip_address=AuthHelper.get_client_ip(),
            user_agent=AuthHelper.get_user_agent()
        )
        
        # Send confirmation email
        EmailService.send_password_changed_email(
            user['email'],
            user.get('username'),
            AuthHelper.get_client_ip()
        )
        
        return {
            'success': True,
            'data': {'message': 'Password changed successfully. Please login again.'},
            'status_code': 200
        }
    
    @staticmethod
    def forgot_password(email):
        """
        Initiate password reset flow
        Sends password reset link via email
        """
        if not email:
            return {
                'success': False,
                'error': 'Email is required',
                'status_code': 400
            }
        
        # Rate limiting
        ip = AuthHelper.get_client_ip()
        if AuthHelper.is_rate_limited(f'forgot_password:{ip}', limit=3, window=3600):
            return {
                'success': False,
                'error': 'Too many requests. Please try again later.',
                'status_code': 429
            }
        
        # Check if email exists
        user = User.find_by_email(email)
        if not user:
            # Return success even if email doesn't exist (prevents email enumeration)
            return {
                'success': True,
                'data': {'message': 'If the email exists, a password reset link has been sent'},
                'status_code': 200
            }
        
        # Generate password reset token
        reset_token = secrets.token_urlsafe(32)
        expiry = datetime.utcnow() + timedelta(hours=1)
        
        # Store reset token in database
        db.password_resets.update_one(
            {'user_id': str(user['_id'])},
            {
                '$set': {
                    'user_id': str(user['_id']),
                    'email': email,
                    'token': reset_token,
                    'expires_at': expiry,
                    'used': False,
                    'created_at': datetime.utcnow(),
                    'ip_address': ip
                }
            },
            upsert=True
        )
        
        # Send reset email
        EmailService.send_password_reset_email(email, user.get('username'), reset_token)
        
        # Log activity
        ActivityLog.log(
            user_id=str(user['_id']),
            action='PASSWORD_RESET_REQUESTED',
            details={},
            ip_address=ip,
            user_agent=AuthHelper.get_user_agent()
        )
        
        return {
            'success': True,
            'data': {'message': 'Password reset link has been sent to your email'},
            'status_code': 200
        }
    
    @staticmethod
    def reset_password(token, new_password):
        """
        Complete password reset using token
        """
        if not token or not new_password:
            return {
                'success': False,
                'error': 'Token and new password are required',
                'status_code': 400
            }
        
        # Find valid reset token
        reset_record = db.password_resets.find_one({
            'token': token,
            'expires_at': {'$gt': datetime.utcnow()},
            'used': False
        })
        
        if not reset_record:
            return {
                'success': False,
                'error': 'Invalid or expired password reset token',
                'status_code': 400
            }
        
        # Validate new password
        password_check = PasswordValidator.check_strength(new_password)
        if not password_check['valid']:
            return {
                'success': False,
                'error': 'Password is too weak',
                'data': password_check,
                'status_code': 400
            }
        
        # Get user
        user_id = reset_record.get('user_id')
        user = User.find_by_id(user_id)
        
        if not user:
            return {
                'success': False,
                'error': 'User not found',
                'status_code': 404
            }
        
        # Update password
        from bson.objectid import ObjectId
        db.users.update_one(
            {'_id': ObjectId(user_id)},
            {
                '$set': {
                    'password': User.hash_password(new_password),
                    'password_updated_at': datetime.utcnow(),
                    'updated_at': datetime.utcnow(),
                    'is_locked': False,
                    'failed_login_attempts': 0
                }
            }
        )
        
        # Mark token as used
        db.password_resets.update_one(
            {'_id': reset_record['_id']},
            {'$set': {'used': True, 'used_at': datetime.utcnow()}}
        )
        
        # Revoke all sessions
        UserSession.revoke_all_user_tokens(user_id)
        
        # Log activity
        ActivityLog.log(
            user_id=user_id,
            action='PASSWORD_RESET_COMPLETED',
            details={},
            ip_address=AuthHelper.get_client_ip(),
            user_agent=AuthHelper.get_user_agent()
        )
        
        # Send confirmation email
        EmailService.send_password_reset_confirmation_email(
            user['email'],
            user.get('username'),
            AuthHelper.get_client_ip()
        )
        
        return {
            'success': True,
            'data': {'message': 'Password reset successfully. Please login with your new password.'},
            'status_code': 200
        }
    
    # ------------------------------------------------------------------
    # User Profile & Account Management
    # ------------------------------------------------------------------
    
    @staticmethod
    def get_profile(user_id):
        """
        Get user profile (exclude sensitive data)
        """
        user = User.find_by_id(user_id)
        
        if not user:
            return {
                'success': False,
                'error': 'User not found',
                'status_code': 404
            }
        
        # Remove sensitive fields
        if '_id' in user:
            user['_id'] = str(user['_id'])
        if 'password' in user:
            del user['password']
        
        return {
            'success': True,
            'data': {'user': user},
            'status_code': 200
        }
    
    @staticmethod
    def update_profile(user_id, profile_data):
        """
        Update user profile information
        """
        # Allowed fields to update
        allowed_fields = [
            'full_name', 'phone', 'address', 'city', 'state', 
            'pincode', 'profile_picture', 'bio', 'farm_name',
            'farm_size', 'farm_location', 'farming_since',
            'certifications', 'languages', 'preferences'
        ]
        
        update_data = {}
        
        for field in allowed_fields:
            if field in profile_data and profile_data[field] is not None:
                value = profile_data[field]
                
                # Validate specific fields
                if field == 'phone' and value:
                    if not InputValidator.validate_phone(str(value)):
                        return {
                            'success': False,
                            'error': 'Invalid phone number',
                            'status_code': 400
                        }
                    value = InputValidator.sanitize_string(str(value))
                
                elif field == 'pincode' and value:
                    if not InputValidator.validate_pincode(str(value)):
                        return {
                            'success': False,
                            'error': 'Invalid PIN code',
                            'status_code': 400
                        }
                    value = InputValidator.sanitize_string(str(value))
                
                elif field in ['full_name', 'address', 'city', 'state', 'farm_name', 'farm_location']:
                    value = InputValidator.sanitize_string(str(value))
                
                elif field == 'farm_size':
                    try:
                        value = float(value)
                    except ValueError:
                        return {
                            'success': False,
                            'error': 'Invalid farm size',
                            'status_code': 400
                        }
                
                update_data[field] = value
        
        if not update_data:
            return {
                'success': False,
                'error': 'No valid fields to update',
                'status_code': 400
            }
        
        # Add updated timestamp
        update_data['updated_at'] = datetime.utcnow()
        
        # Check if profile is now complete
        user = User.find_by_id(user_id)
        if user:
            required_fields = ['full_name', 'phone', 'address', 'city', 'state']
            if user.get('roles') and 'farmer' in user.get('roles'):
                required_fields.extend(['farm_name', 'farm_size', 'farm_location'])
            
            is_complete = all(
                update_data.get(field, user.get(field)) 
                for field in required_fields
            )
            
            if is_complete:
                update_data['profile_complete'] = True
        
        # Update database
        from bson.objectid import ObjectId
        db.users.update_one(
            {'_id': ObjectId(user_id)},
            {'$set': update_data}
        )
        
        # Log activity
        ActivityLog.log(
            user_id=user_id,
            action='PROFILE_UPDATED',
            details={'fields': list(update_data.keys())},
            ip_address=AuthHelper.get_client_ip(),
            user_agent=AuthHelper.get_user_agent()
        )
        
        return {
            'success': True,
            'data': {
                'message': 'Profile updated successfully',
                'updated_fields': list(update_data.keys()),
                'profile_complete': update_data.get('profile_complete', False)
            },
            'status_code': 200
        }
    
    @staticmethod
    def deactivate_account(user_id, password):
        """
        Deactivate user account
        """
        if not password:
            return {
                'success': False,
                'error': 'Password is required',
                'status_code': 400
            }
        
        user = User.find_by_id(user_id)
        
        if not user:
            return {
                'success': False,
                'error': 'User not found',
                'status_code': 404
            }
        
        # Verify password
        if not User.verify_password(password, user['password']):
            return {
                'success': False,
                'error': 'Invalid password',
                'status_code': 401
            }
        
        # Deactivate account
        from bson.objectid import ObjectId
        db.users.update_one(
            {'_id': ObjectId(user_id)},
            {
                '$set': {
                    'is_active': False,
                    'deactivated_at': datetime.utcnow(),
                    'updated_at': datetime.utcnow()
                }
            }
        )
        
        # Revoke all sessions
        UserSession.revoke_all_user_tokens(user_id)
        
        # Log activity
        ActivityLog.log(
            user_id=user_id,
            action='ACCOUNT_DEACTIVATED',
            details={},
            ip_address=AuthHelper.get_client_ip(),
            user_agent=AuthHelper.get_user_agent()
        )
        
        # Send confirmation email
        EmailService.send_account_deactivated_email(
            user['email'],
            user.get('username')
        )
        
        return {
            'success': True,
            'data': {'message': 'Account deactivated successfully'},
            'status_code': 200
        }
    
    @staticmethod
    def reactivate_account(email, password):
        """
        Reactivate previously deactivated account
        """
        if not email or not password:
            return {
                'success': False,
                'error': 'Email and password are required',
                'status_code': 400
            }
        
        user = User.find_by_email(email)
        
        if not user:
            return {
                'success': False,
                'error': 'Account not found',
                'status_code': 404
            }
        
        # Verify password
        if not User.verify_password(password, user['password']):
            return {
                'success': False,
                'error': 'Invalid password',
                'status_code': 401
            }
        
        # Reactivate account
        from bson.objectid import ObjectId
        db.users.update_one(
            {'_id': user['_id']},
            {
                '$set': {
                    'is_active': True,
                    'reactivated_at': datetime.utcnow(),
                    'updated_at': datetime.utcnow()
                }
            }
        )
        
        # Log activity
        ActivityLog.log(
            user_id=str(user['_id']),
            action='ACCOUNT_REACTIVATED',
            details={},
            ip_address=AuthHelper.get_client_ip(),
            user_agent=AuthHelper.get_user_agent()
        )
        
        return {
            'success': True,
            'data': {'message': 'Account reactivated successfully. You can now login.'},
            'status_code': 200
        }
    
    # ------------------------------------------------------------------
    # Session Management
    # ------------------------------------------------------------------
    
    @staticmethod
    def get_active_sessions(user_id):
        """
        Get all active sessions for a user
        """
        sessions = list(db.sessions.find(
            {'user_id': str(user_id)},
            {'token': 0}  # Don't return the actual token
        ).sort('created_at', -1))
        
        for session in sessions:
            session['_id'] = str(session['_id'])
            session['created_at'] = session.get('created_at')
            session['expires_at'] = session.get('expires_at')
        
        return {
            'success': True,
            'data': {'sessions': sessions, 'count': len(sessions)},
            'status_code': 200
        }
    
    @staticmethod
    def revoke_session(user_id, session_id):
        """
        Revoke a specific session
        """
        from bson.objectid import ObjectId
        
        result = db.sessions.delete_one({
            '_id': ObjectId(session_id),
            'user_id': str(user_id)
        })
        
        if result.deleted_count > 0:
            ActivityLog.log(
                user_id=user_id,
                action='SESSION_REVOKED',
                details={'session_id': session_id},
                ip_address=AuthHelper.get_client_ip()
            )
            
            return {
                'success': True,
                'data': {'message': 'Session revoked successfully'},
                'status_code': 200
            }
        else:
            return {
                'success': False,
                'error': 'Session not found',
                'status_code': 404
            }


# ----------------------------------------------------------------------
# Flask Route Handlers (to be imported in app.py)
# ----------------------------------------------------------------------

def register_routes(app):
    """
    Register authentication routes with Flask app
    This function should be called from app.py
    """
    
    @app.route('/api/auth/register', methods=['POST'])
    def auth_register():
        """User registration endpoint"""
        data = request.get_json()
        result = AuthService.register(data)
        return jsonify(result), result['status_code']
    
    @app.route('/api/auth/verify-email', methods=['POST'])
    def auth_verify_email():
        """Email verification endpoint"""
        data = request.get_json()
        result = AuthService.verify_email(
            data.get('email'),
            data.get('otp')
        )
        return jsonify(result), result['status_code']
    
    @app.route('/api/auth/resend-otp', methods=['POST'])
    def auth_resend_otp():
        """Resend OTP endpoint"""
        data = request.get_json()
        result = AuthService.resend_otp(data.get('email'))
        return jsonify(result), result['status_code']
    
    @app.route('/api/auth/login', methods=['POST'])
    def auth_login():
        """User login endpoint"""
        data = request.get_json()
        recaptcha_token = data.get('recaptcha_token')
        
        # Verify reCAPTCHA
        if Config.RECAPTCHA_SECRET_KEY and recaptcha_token:
            from captcha import ReCaptcha
            verification = ReCaptcha.verify_v2(recaptcha_token)
            if not verification['success']:
                return jsonify({
                    'success': False,
                    'error': 'CAPTCHA verification failed',
                    'error_codes': verification.get('error_codes')
                }), 400
        
        result = AuthService.login(data, recaptcha_token)
        return jsonify(result), result['status_code']
    
    @app.route('/api/auth/logout', methods=['POST'])
    @login_required
    def auth_logout():
        """User logout endpoint"""
        token = request.headers.get('Authorization', '').replace('Bearer ', '')
        result = AuthService.logout(token)
        return jsonify(result), result['status_code']
    
    @app.route('/api/auth/logout-all', methods=['POST'])
    @login_required
    def auth_logout_all():
        """Logout from all devices"""
        result = AuthService.logout_all(g.user_id)
        return jsonify(result), result['status_code']
    
    @app.route('/api/auth/refresh', methods=['POST'])
    def auth_refresh():
        """Refresh access token"""
        data = request.get_json()
        result = AuthService.refresh_token(data.get('refresh_token'))
        return jsonify(result), result['status_code']
    
    @app.route('/api/auth/verify-token', methods=['POST'])
    def auth_verify_token():
        """Verify JWT token"""
        data = request.get_json()
        result = AuthService.verify_token(data.get('token'))
        return jsonify(result), result['status_code']
    
    @app.route('/api/auth/change-password', methods=['POST'])
    @login_required
    def auth_change_password():
        """Change password"""
        data = request.get_json()
        result = AuthService.change_password(
            g.user_id,
            data.get('current_password'),
            data.get('new_password')
        )
        return jsonify(result), result['status_code']
    
    @app.route('/api/auth/forgot-password', methods=['POST'])
    def auth_forgot_password():
        """Forgot password request"""
        data = request.get_json()
        result = AuthService.forgot_password(data.get('email'))
        return jsonify(result), result['status_code']
    
    @app.route('/api/auth/reset-password', methods=['POST'])
    def auth_reset_password():
        """Reset password with token"""
        data = request.get_json()
        result = AuthService.reset_password(
            data.get('token'),
            data.get('new_password')
        )
        return jsonify(result), result['status_code']
    
    @app.route('/api/user/profile', methods=['GET'])
    @login_required
    def user_get_profile():
        """Get user profile"""
        result = AuthService.get_profile(g.user_id)
        return jsonify(result), result['status_code']
    
    @app.route('/api/user/profile', methods=['PUT'])
    @login_required
    def user_update_profile():
        """Update user profile"""
        data = request.get_json()
        result = AuthService.update_profile(g.user_id, data)
        return jsonify(result), result['status_code']
    
    @app.route('/api/user/sessions', methods=['GET'])
    @login_required
    def user_get_sessions():
        """Get active sessions"""
        result = AuthService.get_active_sessions(g.user_id)
        return jsonify(result), result['status_code']
    
    @app.route('/api/user/sessions/<session_id>', methods=['DELETE'])
    @login_required
    def user_revoke_session(session_id):
        """Revoke specific session"""
        result = AuthService.revoke_session(g.user_id, session_id)
        return jsonify(result), result['status_code']
    
    @app.route('/api/user/deactivate', methods=['POST'])
    @login_required
    def user_deactivate():
        """Deactivate account"""
        data = request.get_json()
        result = AuthService.deactivate_account(
            g.user_id,
            data.get('password')
        )
        return jsonify(result), result['status_code']
    
    @app.route('/api/user/reactivate', methods=['POST'])
    def user_reactivate():
        """Reactivate account"""
        data = request.get_json()
        result = AuthService.reactivate_account(
            data.get('email'),
            data.get('password')
        )
        return jsonify(result), result['status_code']
    
    return app


# ----------------------------------------------------------------------
# Utility Functions for Other Modules
# ----------------------------------------------------------------------

def get_current_user():
    """Get current authenticated user from request context"""
    if hasattr(g, 'user_id'):
        return User.find_by_id(g.user_id)
    return None


def has_role(role):
    """Check if current user has specific role"""
    if hasattr(g, 'roles'):
        return role in g.roles
    return False


def is_authenticated():
    """Check if user is authenticated"""
    return hasattr(g, 'user_id')


def get_user_id():
    """Get current user ID"""
    if hasattr(g, 'user_id'):
        return g.user_id
    return None


# Export commonly used functions
__all__ = [
    'login_required',
    'role_required',
    'admin_required',
    'farmer_required',
    'buyer_required',
    'refresh_token_required',
    'csrf_protect',
    'AuthService',
    'AuthHelper',
    'register_routes',
    'get_current_user',
    'has_role',
    'is_authenticated',
    'get_user_id'
]
