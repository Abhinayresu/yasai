# backend/captcha.py
import requests
from backend.config import Config

class ReCaptcha:
    """Google reCAPTCHA v2/v3 verification"""
    
    @staticmethod
    def verify_v2(recaptcha_response, remote_ip=None):
        """
        Verify reCAPTCHA v2 response
        Returns: (success, error_codes)
        """
        verify_url = "https://www.google.com/recaptcha/api/siteverify"
        
        payload = {
            'secret': Config.RECAPTCHA_SECRET_KEY,
            'response': recaptcha_response
        }
        
        if remote_ip:
            payload['remoteip'] = remote_ip
        
        response = requests.post(verify_url, data=payload)
        result = response.json()
        
        return {
            'success': result.get('success', False),
            'score': result.get('score', 0),  # For v3
            'action': result.get('action', ''),  # For v3
            'error_codes': result.get('error-codes', []),
            'hostname': result.get('hostname', '')
        }
    
    @staticmethod
    def verify_v3(recaptcha_response, action='login', threshold=0.5):
        """
        Verify reCAPTCHA v3 response with action matching
        """
        result = ReCaptcha.verify_v2(recaptcha_response)
        
        if not result['success']:
            return False
        
        # Check action matches
        if result['action'] != action:
            return False
        
        # Check score threshold
        if result['score'] < threshold:
            return False
        
        return True
    
    @staticmethod
    def get_site_key():
        """Get reCAPTCHA site key for frontend"""
        return Config.RECAPTCHA_SITE_KEY
