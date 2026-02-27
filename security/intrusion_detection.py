# backend/intrusion_detection.py
from functools import wraps
from datetime import datetime, timedelta
from flask import request, jsonify, g
from database.models import IntrusionDetection, ActivityLog, db
from backend.config import Config
import redis
import json

# Redis connection for rate limiting
redis_client = redis.from_url(
    Config.REDIS_URL,
    socket_timeout=2,
    socket_connect_timeout=2,
    retry_on_timeout=False
)

class RateLimiter:
    """Rate limiting with Redis (fallback to in-memory)"""
    _in_memory_cache = {}

    @staticmethod
    def is_rate_limited(key, limit=100, window=60):
        """
        Check if key (IP/user) is rate limited
        Returns: (is_limited, current_count, limit)
        """
        redis_key = f"rate_limit:{key}"
        
        try:
            current = redis_client.get(redis_key)
            if current is None:
                redis_client.setex(redis_key, window, 1)
                return False, 1, limit
            else:
                current_count = int(current)
                if current_count >= limit:
                    return True, current_count, limit
                else:
                    redis_client.incr(redis_key)
                    return False, current_count + 1, limit
        except Exception:
            # Fallback to in-memory if Redis fails
            now = datetime.utcnow().timestamp()
            if redis_key not in RateLimiter._in_memory_cache:
                RateLimiter._in_memory_cache[redis_key] = {'count': 1, 'expiry': now + window}
                return False, 1, limit
            
            record = RateLimiter._in_memory_cache[redis_key]
            if now > record['expiry']:
                RateLimiter._in_memory_cache[redis_key] = {'count': 1, 'expiry': now + window}
                return False, 1, limit
            
            record['count'] += 1
            if record['count'] > limit:
                return True, record['count'], limit
            return False, record['count'], limit
    
    @staticmethod
    def get_remaining_requests(key):
        """Get remaining requests for key"""
        redis_key = f"rate_limit:{key}"
        current = redis_client.get(redis_key)
        
        if current is None:
            return Config.RATE_LIMIT
        else:
            return Config.RATE_LIMIT - int(current)

def rate_limit(limit=100, window=60, by_ip=True, by_user=False):
    """
    Decorator for rate limiting
    Usage: @rate_limit(limit=5, window=60, by_ip=True)
    """
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            keys = []
            
            if by_ip:
                keys.append(f"ip:{request.remote_addr}")
            
            if by_user and hasattr(g, 'user_id'):
                keys.append(f"user:{g.user_id}")
            
            # Check each key
            for key in keys:
                is_limited, count, _ = RateLimiter.is_rate_limited(key, limit, window)
                if is_limited:
                    # Log rate limit exceeded
                    ActivityLog.log(
                        user_id=g.user_id if hasattr(g, 'user_id') else None,
                        action='RATE_LIMIT_EXCEEDED',
                        details={
                            'limit_key': key,
                            'limit': limit,
                            'window': window
                        },
                        ip_address=request.remote_addr
                    )
                    
                    return jsonify({
                        'error': 'Rate limit exceeded',
                        'message': f'Too many requests. Please try again in {window} seconds.',
                        'limit': limit,
                        'window': window
                    }), 429
            
            return f(*args, **kwargs)
        return decorated_function
    return decorator

class IPBlocker:
    """IP blocking management"""
    
    @staticmethod
    def is_blocked(ip_address):
        """Check if IP is blocked"""
        return IntrusionDetection.is_blocked(ip_address)
    
    @staticmethod
    def block_ip(ip_address, reason="Manual block", duration_minutes=1440):
        """Manually block an IP"""
        db.blocked_ips.update_one(
            {'ip_address': ip_address},
            {
                '$set': {
                    'ip_address': ip_address,
                    'blocked_at': datetime.utcnow(),
                    'unblock_at': datetime.utcnow() + timedelta(minutes=duration_minutes),
                    'reason': reason,
                    'blocked_by': 'admin'
                }
            },
            upsert=True
        )
        
        # Log the block
        ActivityLog.log(
            user_id=None,
            action='IP_MANUALLY_BLOCKED',
            details={
                'ip_address': ip_address,
                'reason': reason,
                'duration': duration_minutes
            },
            ip_address=ip_address
        )
    
    @staticmethod
    def unblock_ip(ip_address):
        """Unblock an IP"""
        db.blocked_ips.delete_one({'ip_address': ip_address})
        
        # Clear failed attempts
        IntrusionDetection.clear_failed_attempts(ip_address)
        
        # Log unblock
        ActivityLog.log(
            user_id=None,
            action='IP_UNBLOCKED',
            details={'ip_address': ip_address},
            ip_address=ip_address
        )
    
    @staticmethod
    def get_blocked_ips(active_only=True):
        """Get list of blocked IPs"""
        query = {}
        if active_only:
            query['unblock_at'] = {'$gt': datetime.utcnow()}
        
        return list(db.blocked_ips.find(query).sort('blocked_at', -1))

def require_captcha(f):
    """Decorator to require reCAPTCHA validation"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        from .captcha import ReCaptcha
        
        recaptcha_response = request.json.get('recaptcha_token') if request.is_json else \
                             request.form.get('g-recaptcha-response')
        
        if not recaptcha_response:
            return jsonify({
                'error': 'CAPTCHA required',
                'message': 'Please complete the CAPTCHA verification'
            }), 400
        
        from backend.config import Config
        if Config.DEBUG:
            return f(*args, **kwargs)
            
        verification = ReCaptcha.verify_v2(recaptcha_response)
        
        if not verification['success']:
            return jsonify({
                'error': 'CAPTCHA verification failed',
                'message': 'Invalid CAPTCHA. Please try again.',
                'error_codes': verification['error_codes']
            }), 400
        
        return f(*args, **kwargs)
    return decorated_function

def check_ip_blocked(f):
    """Decorator to check if IP is blocked"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        ip_address = request.remote_addr
        
        if IPBlocker.is_blocked(ip_address):
            return jsonify({
                'error': 'Access denied',
                'message': 'Your IP has been temporarily blocked due to suspicious activity',
                'unblock_at': db.blocked_ips.find_one({'ip_address': ip_address}).get('unblock_at')
            }), 403
        
        return f(*args, **kwargs)
    return decorated_function
