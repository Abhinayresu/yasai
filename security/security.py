# backend/security.py
import re
import bleach
from backend.config import Config

class PasswordValidator:
    """Password strength checker"""
    
    @staticmethod
    def check_strength(password):
        """
        Check password strength against criteria
        Returns: (is_valid, message, score)
        """
        score = 0
        messages = []
        
        # Length check
        if len(password) >= Config.PASSWORD_MIN_LENGTH:
            score += 1
        else:
            messages.append(f"Password must be at least {Config.PASSWORD_MIN_LENGTH} characters")
        
        # Uppercase check
        if Config.PASSWORD_REQUIRE_UPPERCASE:
            if re.search(r'[A-Z]', password):
                score += 1
            else:
                messages.append("Password must contain at least one uppercase letter")
        
        # Lowercase check
        if Config.PASSWORD_REQUIRE_LOWERCASE:
            if re.search(r'[a-z]', password):
                score += 1
            else:
                messages.append("Password must contain at least one lowercase letter")
        
        # Numbers check
        if Config.PASSWORD_REQUIRE_NUMBERS:
            if re.search(r'[0-9]', password):
                score += 1
            else:
                messages.append("Password must contain at least one number")
        
        # Special characters check
        if Config.PASSWORD_REQUIRE_SPECIAL:
            escaped_chars = re.escape(Config.PASSWORD_SPECIAL_CHARS)
            if re.search(f'[{escaped_chars}]', password):
                score += 1
            else:
                messages.append(f"Password must contain at least one special character from: {Config.PASSWORD_SPECIAL_CHARS}")
        
        # Common patterns check
        common_patterns = ['password', '123456', 'qwerty', 'abc123', 'admin']
        if password.lower() in common_patterns:
            messages.append("Password is too common")
            score = max(0, score - 2)
        
        # Sequential characters check
        if re.search(r'(012|123|234|345|456|567|678|789|890|abc|bcd|cde|def)', password.lower()):
            messages.append("Password contains sequential characters")
            score = max(0, score - 1)
        
        # Repeating characters check
        if re.search(r'(.)\1{2,}', password):
            messages.append("Password contains repeating characters")
            score = max(0, score - 1)
        
        # Determine strength level
        max_score = 5
        strength_levels = {
            0: "Very Weak",
            1: "Weak",
            2: "Fair",
            3: "Good",
            4: "Strong",
            5: "Very Strong"
        }
        
        # Map levels to minimum scores
        level_map = {"Very Weak": 0, "Weak": 1, "Fair": 2, "Good": 3, "Medium": 3, "Strong": 4, "Very Strong": 5}
        min_score = level_map.get(Config.PASSWORD_STRENGTH_LEVEL, 3)
        
        is_valid = score >= min_score and len(password) >= Config.PASSWORD_MIN_LENGTH
        strength = strength_levels.get(score, "Weak")
        
        return {
            'valid': is_valid,
            'score': score,
            'max_score': max_score,
            'strength': strength,
            'messages': messages
        }

class InputValidator:
    """Input validation and sanitization"""
    
    @staticmethod
    def sanitize_string(text):
        """Remove HTML tags and dangerous characters"""
        if not text:
            return ""
        return bleach.clean(text, strip=True)
    
    @staticmethod
    def validate_email(email):
        """Validate email format"""
        pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
        return re.match(pattern, email) is not None
    
    @staticmethod
    def validate_phone(phone):
        """Validate Indian phone number"""
        pattern = r'^[6-9]\d{9}$'
        return re.match(pattern, phone) is not None
    
    @staticmethod
    def validate_pincode(pincode):
        """Validate Indian PIN code"""
        pattern = r'^[1-9][0-9]{5}$'
        return re.match(pattern, str(pincode)) is not None
    
    @staticmethod
    def validate_name(name):
        """Validate name (letters, spaces, dots)"""
        pattern = r'^[a-zA-Z\s\.]+$'
        return re.match(pattern, name) is not None and len(name) >= 2
    
    @staticmethod
    def validate_username(username):
        """Validate username (alphanumeric, underscore, 3-20 chars)"""
        pattern = r'^[a-zA-Z0-9_]{3,20}$'
        return re.match(pattern, username) is not None
    
    @staticmethod
    def sanitize_input(data):
        """Recursively sanitize all string values in dict/list"""
        if isinstance(data, dict):
            return {k: InputValidator.sanitize_input(v) for k, v in data.items()}
        elif isinstance(data, list):
            return [InputValidator.sanitize_input(item) for item in data]
        elif isinstance(data, str):
            return InputValidator.sanitize_string(data)
        else:
            return data
    
    @staticmethod
    def validate_agriculture_data(product_data):
        """Validate product listing data"""
        errors = []
        
        # Product name
        if 'name' in product_data:
            if not product_data['name'] or len(product_data['name']) < 3:
                errors.append("Product name must be at least 3 characters")
            elif len(product_data['name']) > 100:
                errors.append("Product name too long")
        else:
            errors.append("Product name is required")
            
        # Category
        if not product_data.get('category'):
            errors.append("Category is required")
        
        # Prices
        price_fields = ['price_restaurant', 'price_retailer', 'price_wholesaler']
        for field in price_fields:
            if field in product_data:
                try:
                    price = float(product_data[field])
                    if price <= 0:
                        errors.append(f"{field.replace('_', ' ').capitalize()} must be positive")
                    elif price > 1000000:
                        errors.append(f"{field.replace('_', ' ').capitalize()} exceeds maximum limit")
                except (ValueError, TypeError):
                    errors.append(f"Invalid {field.replace('_', ' ')} format")
            else:
                errors.append(f"{field.replace('_', ' ').capitalize()} is required")
        
        # Stock
        if 'stock' in product_data:
            try:
                stock = float(product_data['stock'])
                if stock < 0:
                    errors.append("Stock cannot be negative")
            except (ValueError, TypeError):
                errors.append("Invalid stock format")
        else:
            errors.append("Stock is required")
            
        return errors

class JWTAuth:
    """JWT token handling"""
    
    @staticmethod
    def generate_tokens(user_id, user_data):
        """Generate access and refresh tokens"""
        from database.models import Session
        import jwt
        from datetime import datetime, timedelta
        from backend.config import Config
        
        # Access token
        access_token = Session.create_token(user_id, user_data)
        
        # Refresh token
        refresh_payload = {
            'user_id': str(user_id),
            'type': 'refresh',
            'exp': datetime.utcnow() + Config.JWT_REFRESH_TOKEN_EXPIRES,
            'iat': datetime.utcnow()
        }
        refresh_token = jwt.encode(refresh_payload, Config.JWT_SECRET_KEY, algorithm='HS256')
        
        return {
            'access_token': access_token,
            'refresh_token': refresh_token,
            'token_type': 'Bearer',
            'expires_in': Config.JWT_ACCESS_TOKEN_EXPIRES.total_seconds()
        }
    
    @staticmethod
    def refresh_access_token(refresh_token):
        """Generate new access token using refresh token"""
        try:
            import jwt
            from backend.config import Config
            from database.models import User
            
            payload = jwt.decode(refresh_token, Config.JWT_SECRET_KEY, algorithms=['HS256'])
            
            if payload.get('type') != 'refresh':
                return None
            
            user_id = payload.get('user_id')
            user = User.find_by_id(user_id)
            
            if not user:
                return None
            
            return Session.create_token(user_id, user)
            
        except jwt.ExpiredSignatureError:
            return None
        except jwt.InvalidTokenError:
            return None

class CSRFProtection:
    """CSRF token generation and validation"""
    
    @staticmethod
    def generate_token():
        """Generate CSRF token for forms"""
        import secrets
        return secrets.token_urlsafe(32)
    
    @staticmethod
    def validate_token(token, session_token):
        """Validate CSRF token"""
        return token == session_token
