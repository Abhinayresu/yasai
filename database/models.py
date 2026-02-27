# backend/models.py
from datetime import datetime, timedelta
import bcrypt
import jwt
from pymongo import MongoClient
from backend.config import Config

class Database:
    def __init__(self):
        self.client = MongoClient(Config.MONGO_URI)
        self.db = self.client[Config.MONGO_DB]
        
        # Collections
        self.users = self.db.users
        self.sessions = self.db.sessions
        self.activity_logs = self.db.activity_logs
        self.failed_attempts = self.db.failed_attempts
        self.otp_verifications = self.db.otp_verifications
        self.blocked_ips = self.db.blocked_ips
        self.file_uploads = self.db.file_uploads
        
        # Create indexes
        self._create_indexes()
    
    def _create_indexes(self):
        """Create MongoDB indexes for performance"""
        # Users
        self.users.create_index('email', unique=True)
        self.users.create_index('username', unique=True)
        self.users.create_index('phone')
        
        # Sessions
        self.sessions.create_index('token', unique=True)
        self.sessions.create_index('user_id')
        self.sessions.create_index('expires_at', expireAfterSeconds=0)
        
        # Activity logs
        self.activity_logs.create_index('user_id')
        self.activity_logs.create_index('timestamp')
        self.activity_logs.create_index('ip_address')
        
        # Failed attempts
        self.failed_attempts.create_index('ip_address')
        self.failed_attempts.create_index('username')
        self.failed_attempts.create_index('timestamp', expireAfterSeconds=900)  # 15 min
        
        # OTP
        self.otp_verifications.create_index('email')
        self.otp_verifications.create_index('expires_at', expireAfterSeconds=600)  # 10 min
        
        # Blocked IPs
        self.blocked_ips.create_index('ip_address', unique=True)
        self.blocked_ips.create_index('unblock_at')

db = Database()

class User:
    """User model with password hashing"""
    
    @staticmethod
    def hash_password(password):
        """Hash password using bcrypt"""
        salt = bcrypt.gensalt()
        return bcrypt.hashpw(password.encode('utf-8'), salt)
    
    @staticmethod
    def verify_password(password, hashed):
        """Verify password against hash"""
        return bcrypt.checkpw(password.encode('utf-8'), hashed)
    
    @staticmethod
    def create(user_data):
        """Create new user"""
        user_data['password'] = User.hash_password(user_data['password'])
        user_data['created_at'] = datetime.utcnow()
        user_data['updated_at'] = datetime.utcnow()
        user_data['is_active'] = True
        user_data['roles'] = user_data.get('roles', ['user'])
        user_data['email_verified'] = False
        user_data['phone_verified'] = False
        user_data['login_count'] = 0
        user_data['last_login'] = None
        
        result = db.users.insert_one(user_data)
        return str(result.inserted_id)
    
    @staticmethod
    def find_by_email(email):
        return db.users.find_one({'email': email})
    
    @staticmethod
    def find_by_username(username):
        return db.users.find_one({'username': username})
    
    @staticmethod
    def find_by_id(user_id):
        from bson.objectid import ObjectId
        return db.users.find_one({'_id': ObjectId(user_id)})
    
    @staticmethod
    def update_last_login(user_id):
        from bson.objectid import ObjectId
        db.users.update_one(
            {'_id': ObjectId(user_id)},
            {
                '$set': {'last_login': datetime.utcnow()},
                '$inc': {'login_count': 1}
            }
        )
    
    @staticmethod
    def has_role(user_id, role):
        user = User.find_by_id(user_id)
        return user and role in user.get('roles', [])

class Session:
    """Session management with JWT"""
    
    @staticmethod
    def create_token(user_id, user_data):
        """Create JWT token"""
        payload = {
            'user_id': str(user_id),
            'username': user_data.get('username'),
            'email': user_data.get('email'),
            'roles': user_data.get('roles', ['user']),
            'exp': datetime.utcnow() + Config.JWT_ACCESS_TOKEN_EXPIRES,
            'iat': datetime.utcnow()
        }
        token = jwt.encode(payload, Config.JWT_SECRET_KEY, algorithm='HS256')
        
        # Store in database
        db.sessions.insert_one({
            'token': token,
            'user_id': str(user_id),
            'created_at': datetime.utcnow(),
            'expires_at': datetime.utcnow() + Config.JWT_ACCESS_TOKEN_EXPIRES
        })
        
        return token
    
    @staticmethod
    def verify_token(token):
        """Verify JWT token"""
        try:
            payload = jwt.decode(token, Config.JWT_SECRET_KEY, algorithms=['HS256'])
            
            # Check if session exists and not expired
            session = db.sessions.find_one({
                'token': token,
                'expires_at': {'$gt': datetime.utcnow()}
            })
            
            if not session:
                return None
                
            return payload
        except jwt.ExpiredSignatureError:
            return None
        except jwt.InvalidTokenError:
            return None
    
    @staticmethod
    def revoke_token(token):
        """Logout - remove session"""
        db.sessions.delete_one({'token': token})
    
    @staticmethod
    def revoke_all_user_tokens(user_id):
        """Logout from all devices"""
        db.sessions.delete_many({'user_id': str(user_id)})

class OTPVerification:
    """Email OTP verification"""
    
    @staticmethod
    def create(email, otp):
        """Store OTP for verification"""
        # Delete any existing OTPs for this email
        db.otp_verifications.delete_many({'email': email})
        
        db.otp_verifications.insert_one({
            'email': email,
            'otp': otp,
            'created_at': datetime.utcnow(),
            'expires_at': datetime.utcnow() + timedelta(minutes=10),
            'attempts': 0,
            'verified': False
        })
    
    @staticmethod
    def verify(email, otp):
        """Verify OTP"""
        record = db.otp_verifications.find_one({
            'email': email,
            'expires_at': {'$gt': datetime.utcnow()},
            'verified': False
        })
        
        if not record:
            return False
        
        if record['otp'] == otp:
            db.otp_verifications.update_one(
                {'_id': record['_id']},
                {'$set': {'verified': True}}
            )
            return True
        
        # Increment attempts
        db.otp_verifications.update_one(
            {'_id': record['_id']},
            {'$inc': {'attempts': 1}}
        )
        return False

class ActivityLog:
    """User activity logging"""
    
    @staticmethod
    def log(user_id, action, details=None, ip_address=None, user_agent=None):
        """Log user activity"""
        log_entry = {
            'user_id': str(user_id) if user_id else None,
            'action': action,
            'details': details or {},
            'ip_address': ip_address,
            'user_agent': user_agent,
            'timestamp': datetime.utcnow()
        }
        db.activity_logs.insert_one(log_entry)
        return log_entry
    
    @staticmethod
    def get_user_activities(user_id, limit=50):
        """Get recent activities for a user"""
        from bson.objectid import ObjectId
        cursor = db.activity_logs.find(
            {'user_id': str(user_id)}
        ).sort('timestamp', -1).limit(limit)
        return list(cursor)
    
    @staticmethod
    def get_recent_anomalies(hours=24):
        """Get suspicious activities"""
        cutoff = datetime.utcnow() - timedelta(hours=hours)
        
        # Multiple failed logins
        failed_logins = list(db.activity_logs.aggregate([
            {'$match': {
                'action': 'LOGIN_FAILED',
                'timestamp': {'$gte': cutoff}
            }},
            {'$group': {
                '_id': '$ip_address',
                'count': {'$sum': 1},
                'details': {'$push': '$$ROOT'}
            }},
            {'$match': {'count': {'$gte': Config.MAX_LOGIN_ATTEMPTS}}}
        ]))
        
        return {
            'failed_logins': failed_logins
        }

class FileUpload:
    """Secure file upload handling"""
    
    @staticmethod
    def allowed_file(filename):
        """Check if file extension is allowed"""
        return '.' in filename and \
               filename.rsplit('.', 1)[1].lower() in Config.ALLOWED_EXTENSIONS
    
    @staticmethod
    def save_file(file, user_id, purpose):
        """Save file with metadata"""
        from werkzeug.utils import secure_filename
        import os
        
        filename = secure_filename(file.filename)
        timestamp = datetime.utcnow().strftime('%Y%m%d_%H%M%S')
        unique_filename = f"{timestamp}_{filename}"
        
        # Create user directory
        user_folder = os.path.join(Config.UPLOAD_FOLDER, str(user_id))
        os.makedirs(user_folder, exist_ok=True)
        
        # Save file
        file_path = os.path.join(user_folder, unique_filename)
        file.save(file_path)
        
        # Record in database
        file_record = {
            'user_id': str(user_id),
            'original_filename': filename,
            'stored_filename': unique_filename,
            'file_path': file_path,
            'file_size': os.path.getsize(file_path),
            'purpose': purpose,
            'uploaded_at': datetime.utcnow()
        }
        
        result = db.file_uploads.insert_one(file_record)
        return str(result.inserted_id), file_record

class IntrusionDetection:
    """Brute force protection & IP blocking"""
    
    @staticmethod
    def record_failed_attempt(ip_address, username=None):
        """Record failed login attempt"""
        db.failed_attempts.insert_one({
            'ip_address': ip_address,
            'username': username,
            'timestamp': datetime.utcnow()
        })
    
    @staticmethod
    def is_blocked(ip_address):
        """Check if IP is blocked"""
        block_record = db.blocked_ips.find_one({
            'ip_address': ip_address,
            'unblock_at': {'$gt': datetime.utcnow()}
        })
        return block_record is not None
    
    @staticmethod
    def check_and_block(ip_address):
        """Check failed attempts and block if exceeded"""
        cutoff = datetime.utcnow() - Config.LOCKOUT_TIME
        
        # Count failed attempts in last 15 minutes
        count = db.failed_attempts.count_documents({
            'ip_address': ip_address,
            'timestamp': {'$gte': cutoff}
        })
        
        if count >= Config.MAX_LOGIN_ATTEMPTS:
            # Block IP
            db.blocked_ips.update_one(
                {'ip_address': ip_address},
                {
                    '$set': {
                        'ip_address': ip_address,
                        'blocked_at': datetime.utcnow(),
                        'unblock_at': datetime.utcnow() + Config.LOCKOUT_TIME,
                        'attempt_count': count
                    }
                },
                upsert=True
            )
            return True
        return False
    
    @staticmethod
    def clear_failed_attempts(ip_address):
        """Clear failed attempts after successful login"""
        db.failed_attempts.delete_many({'ip_address': ip_address})
