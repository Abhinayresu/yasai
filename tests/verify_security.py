# backend/verify_security.py
import unittest
from unittest.mock import MagicMock, patch
from datetime import datetime, timedelta
import sys
import os

# Add parent directory to path to import backend modules
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

# Mock missing libraries
import types
sys.modules['bleach'] = types.ModuleType('bleach')
sys.modules['bleach'].clean = lambda text, **kwargs: text
sys.modules['redis'] = types.ModuleType('redis')
sys.modules['redis'].from_url = lambda url: MagicMock()
sys.modules['dotenv'] = types.ModuleType('dotenv')
sys.modules['dotenv'].load_dotenv = lambda: None
sys.modules['requests'] = types.ModuleType('requests')
sys.modules['requests'].post = lambda *args, **kwargs: MagicMock()
sys.modules['flask_cors'] = types.ModuleType('flask_cors')
sys.modules['flask_cors'].CORS = lambda *args, **kwargs: None
sys.modules['bcrypt'] = types.ModuleType('bcrypt')
sys.modules['bcrypt'].gensalt = lambda: b'salt'
sys.modules['bcrypt'].hashpw = lambda p, s: b'hashed'
sys.modules['jwt'] = types.ModuleType('jwt')
sys.modules['jwt'].encode = lambda p, k, **kwargs: 'token'
sys.modules['jwt'].decode = lambda t, k, **kwargs: {'user_id': '123'}
sys.modules['pymongo'] = types.ModuleType('pymongo')
sys.modules['pymongo'].MongoClient = lambda *args, **kwargs: MagicMock()

from security import PasswordValidator, JWTAuth
from intrusion_detection import RateLimiter
from activity_logger import SecurityMonitor
from config import Config

class TestSecurityFeatures(unittest.TestCase):

    def test_password_strength(self):
        """Test password complexity validation"""
        print("\nTesting Password Complexity...")
        
        # Too short
        res = PasswordValidator.check_strength("Short1!")
        print(f"DEBUG: 'Short1!' -> valid={res['valid']}, score={res['score']}, messages={res['messages']}")
        self.assertFalse(res['valid'])
        print("PASS: Rejected short password")

        # No uppercase
        res = PasswordValidator.check_strength("lowercase123!")
        self.assertFalse(res['valid'])
        print("PASS: Rejected password without uppercase")

        # No special char (Config usually requires it)
        res = PasswordValidator.check_strength("Uppercase123")
        # Depending on Config.PASSWORD_REQUIRE_SPECIAL value
        if Config.PASSWORD_REQUIRE_SPECIAL:
            self.assertFalse(res['valid'])
            print("PASS: Rejected password without special character")

        # Strong password
        res = PasswordValidator.check_strength("Yasai@2024_Secure")
        print(f"DEBUG: 'Yasai@2024_Secure' -> valid={res['valid']}, score={res['score']}, strength={res['strength']}")
        self.assertTrue(res['valid'])
        self.assertEqual(res['strength'], "Very Strong")
        print("PASS: Accepted strong password")

    def test_brute_force_logic(self):
        """Test brute force detection logic (Mocked DB)"""
        print("\nTesting Brute Force Logic...")
        
        with patch('models.db') as mock_db:
            # Mock count_documents to return 5 (MAX_LOGIN_ATTEMPTS)
            mock_db.failed_attempts.count_documents.return_value = 5
            
            from intrusion_detection import IntrusionDetection
            is_blocked = IntrusionDetection.check_and_block("127.0.0.1")
            
            self.assertTrue(is_blocked)
            mock_db.blocked_ips.update_one.assert_called()
            print("PASS: IP blocked after max failed attempts")

    def test_rate_limiter_fallback(self):
        """Test RateLimiter with both Redis and Fallback"""
        print("\nTesting Rate Limiter Fallback...")
        
        # Force Redis failure by mocking redis_client to raise exception
        with patch('intrusion_detection.redis_client') as mock_redis:
            mock_redis.get.side_effect = Exception("Redis Down")
            
            # Key should not be limited initially
            is_limited, count, limit = RateLimiter.is_rate_limited("test_key", limit=2, window=10)
            self.assertFalse(is_limited)
            self.assertEqual(count, 1)
            
            # Second request
            is_limited, count, limit = RateLimiter.is_rate_limited("test_key", limit=2, window=10)
            self.assertFalse(is_limited)
            self.assertEqual(count, 2)
            
            # Third request (should be limited)
            is_limited, count, limit = RateLimiter.is_rate_limited("test_key", limit=2, window=10)
            self.assertTrue(is_limited)
            print("PASS: In-memory rate limiting works when Redis is down")

    def test_anomalous_login_detection(self):
        """Test detection of login from new IP/Agent"""
        print("\nTesting Anomalous Login Detection...")
        
        with patch('models.db') as mock_db:
            # Mock recent logins
            mock_db.activity_logs.find.return_value.sort.return_value.limit.return_value = [
                {'ip_address': '1.1.1.1', 'user_agent': 'Mozilla/5.0'}
            ]
            
            # Same IP/Agent
            is_anomaly, reason = SecurityMonitor.detect_anomalous_login("user1", "1.1.1.1", "Mozilla/5.0")
            self.assertFalse(is_anomaly)
            
            # New IP
            is_anomaly, reason = SecurityMonitor.detect_anomalous_login("user1", "2.2.2.2", "Mozilla/5.0")
            self.assertTrue(is_anomaly)
            self.assertEqual(reason, "New IP address")
            
            # New Agent
            is_anomaly, reason = SecurityMonitor.detect_anomalous_login("user1", "1.1.1.1", "Safari")
            self.assertTrue(is_anomaly)
            self.assertEqual(reason, "New device/browser")
            print("PASS: Anomalous login detected correctly")

if __name__ == '__main__':
    unittest.main(verbosity=2)
