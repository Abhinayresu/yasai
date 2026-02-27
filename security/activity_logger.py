# backend/activity_logger.py
from datetime import datetime, timedelta
from functools import wraps
from flask import request, g
from database.models import ActivityLog, db

def log_activity(action=None):
    """
    Decorator to log user activities
    Usage: @log_activity('USER_LOGIN')
    """
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            # Get user ID from session or token
            user_id = None
            if hasattr(g, 'user_id'):
                user_id = g.user_id
            
            # Execute the function
            result = f(*args, **kwargs)
            
            # Log the activity
            ActivityLog.log(
                user_id=user_id,
                action=action or f.__name__.upper(),
                details={
                    'method': request.method,
                    'path': request.path,
                    'args': request.args.to_dict(),
                    'status_code': getattr(result, 'status_code', 200)
                },
                ip_address=request.remote_addr,
                user_agent=request.headers.get('User-Agent')
            )
            
            return result
        return decorated_function
    return decorator

class SecurityMonitor:
    """Monitor for suspicious activities"""
    
    @staticmethod
    def check_brute_force(ip_address, username=None):
        """Check for brute force attempts"""
        from database.models import IntrusionDetection
        
        # Record failed attempt
        IntrusionDetection.record_failed_attempt(ip_address, username)
        
        # Check if IP should be blocked
        is_blocked = IntrusionDetection.check_and_block(ip_address)
        
        if is_blocked:
            # Log IP block
            ActivityLog.log(
                user_id=None,
                action='IP_BLOCKED',
                details={
                    'ip_address': ip_address,
                    'reason': 'Exceeded maximum login attempts'
                },
                ip_address=ip_address
            )
        
        return is_blocked
    
    @staticmethod
    def detect_anomalous_login(user_id, ip_address, user_agent):
        """
        Detect if login is from new location/device
        Returns: is_anomaly, reason
        """
        # Get user's recent login locations
        recent_logins = list(db.activity_logs.find({
            'user_id': str(user_id),
            'action': 'LOGIN_SUCCESS',
            'timestamp': {'$gte': datetime.utcnow() - timedelta(days=30)}
        }).sort('timestamp', -1).limit(10))
        
        if not recent_logins:
            return False, "First login"
        
        # Check if IP is new
        known_ips = set(login.get('ip_address') for login in recent_logins)
        if ip_address not in known_ips:
            return True, "New IP address"
        
        # Check if User-Agent is new
        known_agents = set(login.get('user_agent') for login in recent_logins)
        if user_agent not in known_agents:
            return True, "New device/browser"
        
        return False, "Normal login"
    
    @staticmethod
    def get_security_score(user_id):
        """Calculate user's security score (0-100)"""
        score = 100
        deductions = []
        
        user = db.users.find_one({'_id': user_id})
        
        # Email verified
        if not user.get('email_verified', False):
            score -= 20
            deductions.append("Email not verified")
        
        # Password age (recommended change every 90 days)
        if 'password_updated_at' in user:
            password_age = (datetime.utcnow() - user['password_updated_at']).days
            if password_age > 90:
                score -= 15
                deductions.append(f"Password {password_age} days old")
        
        # 2FA enabled
        if not user.get('two_factor_enabled', False):
            score -= 10
            deductions.append("Two-factor authentication not enabled")
        
        # Login from new devices
        recent_anomalies = db.activity_logs.count_documents({
            'user_id': str(user_id),
            'action': 'ANOMALOUS_LOGIN',
            'timestamp': {'$gte': datetime.utcnow() - timedelta(days=7)}
        })
        
        if recent_anomalies > 0:
            score -= recent_anomalies * 5
            deductions.append(f"{recent_anomalies} suspicious logins in 7 days")
        
        # Failed login attempts
        failed_attempts = db.activity_logs.count_documents({
            'user_id': str(user_id),
            'action': 'LOGIN_FAILED',
            'timestamp': {'$gte': datetime.utcnow() - timedelta(days=7)}
        })
        
        if failed_attempts > 0:
            score -= min(failed_attempts * 2, 20)
            deductions.append(f"{failed_attempts} failed login attempts")
        
        return {
            'score': max(score, 0),
            'deductions': deductions,
            'level': 'Excellent' if score >= 80 else 'Good' if score >= 60 else 'Fair' if score >= 40 else 'Poor'
        }
