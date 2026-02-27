# backend/app.py
from flask import Flask, request, jsonify, session, g
from flask_cors import CORS
from datetime import datetime, timedelta
import json
from bson.objectid import ObjectId
from bson.json_util import dumps

# Import all modules
from .config import Config
from database.models import db, User, Session, ActivityLog, IntrusionDetection
from security.security import PasswordValidator, InputValidator, JWTAuth, CSRFProtection
from .email_service import EmailService
from security.captcha import ReCaptcha
from security.activity_logger import log_activity, SecurityMonitor
from security.intrusion_detection import rate_limit, require_captcha, check_ip_blocked

# Initialize Flask app
app = Flask(__name__)
app.config.from_object(Config)
CORS(app, supports_credentials=True)

# ----------------------------------------------------------------------
# Helper Functions
# ----------------------------------------------------------------------
def json_response(data=None, error=None, status=200):
    """Standard JSON response format"""
    response = {}
    if data is not None:
        response['success'] = True
        response['data'] = data
    if error is not None:
        response['success'] = False
        response['error'] = error
    return jsonify(response), status

def get_current_user():
    """Get current user from JWT token"""
    auth_header = request.headers.get('Authorization')
    if not auth_header or not auth_header.startswith('Bearer '):
        return None
    
    token = auth_header.split(' ')[1]
    payload = Session.verify_token(token)
    
    if not payload:
        return None
    
    g.user_id = payload.get('user_id')
    g.user_roles = payload.get('roles', [])
    
    return payload

@app.before_request
def before_request():
    """Run before each request"""
    # Set user info from token
    get_current_user()
    
    # Check if IP is blocked
    ip_address = request.remote_addr
    if IntrusionDetection.is_blocked(ip_address):
        return jsonify({
            'error': 'Access denied',
            'message': 'Your IP has been temporarily blocked due to suspicious activity'
        }), 403
    
    # Set CSRF token for session
    if 'csrf_token' not in session:
        session['csrf_token'] = CSRFProtection.generate_token()

# ----------------------------------------------------------------------
# 1. USER AUTHENTICATION APIs
# ----------------------------------------------------------------------
@app.route('/api/auth/register', methods=['POST'])
@rate_limit(limit=5, window=300)  # 5 attempts per 5 minutes
@require_captcha
def register():
    """User registration with email OTP"""
    data = request.json
    
    # Input validation
    email = data.get('email')
    password = data.get('password')
    username = data.get('username')
    full_name = data.get('full_name')
    phone = data.get('phone')
    role = data.get('role', 'user')
    
    # Validate required fields
    if not all([email, password, username, full_name]):
        return json_response(error="Missing required fields", status=400)
    
    # Sanitize inputs
    email = InputValidator.sanitize_string(email)
    username = InputValidator.sanitize_string(username)
    full_name = InputValidator.sanitize_string(full_name)
    
    # Validate email format
    if not InputValidator.validate_email(email):
        return json_response(error="Invalid email format", status=400)
    
    # Validate username
    if not InputValidator.validate_username(username):
        return json_response(error="Username must be 3-20 characters (letters, numbers, underscore)", status=400)
    
    # Validate phone (if provided)
    if phone and not InputValidator.validate_phone(phone):
        return json_response(error="Invalid Indian phone number", status=400)
    
    # Check if user exists
    if User.find_by_email(email):
        return json_response(error="Email already registered", status=409)
    
    if User.find_by_username(username):
        return json_response(error="Username already taken", status=409)
    
    # Validate password strength
    password_check = PasswordValidator.check_strength(password)
    if not password_check['valid']:
        return json_response(error="Password too weak", data=password_check, status=400)
    
    # Create user
    user_data = {
        'email': email,
        'password': password,
        'username': username,
        'full_name': full_name,
        'phone': phone,
        'roles': [role]
    }
    
    try:
        user_id = User.create(user_data)
        
        # Send OTP for email verification
        EmailService.send_otp_email(email)
        
        # Log activity
        ActivityLog.log(
            user_id=user_id,
            action='USER_REGISTERED',
            details={'email': email, 'role': role},
            ip_address=request.remote_addr,
            user_agent=request.headers.get('User-Agent')
        )
        
        return json_response(data={
            'message': 'Registration successful. Please verify your email with the OTP sent.',
            'user_id': user_id,
            'email': email
        }, status=201)
        
    except Exception as e:
        return json_response(error=f"Registration failed: {str(e)}", status=500)

@app.route('/api/auth/verify-otp', methods=['POST'])
@rate_limit(limit=10, window=300)
def verify_otp():
    """Verify email OTP"""
    data = request.json
    email = data.get('email')
    otp = data.get('otp')
    
    if not email or not otp:
        return json_response(error="Email and OTP required", status=400)
    
    # Verify OTP
    from database.models import OTPVerification
    if OTPVerification.verify(email, otp):
        # Mark user as email verified
        user = User.find_by_email(email)
        if user:
            from bson.objectid import ObjectId
            db.users.update_one(
                {'_id': user['_id']},
                {'$set': {'email_verified': True}}
            )
            
            # Log activity
            ActivityLog.log(
                user_id=str(user['_id']),
                action='EMAIL_VERIFIED',
                details={'email': email},
                ip_address=request.remote_addr
            )
        
        return json_response(data={'message': 'Email verified successfully'})
    else:
        return json_response(error="Invalid or expired OTP", status=400)

@app.route('/api/auth/resend-otp', methods=['POST'])
@rate_limit(limit=3, window=600)  # 3 attempts per 10 minutes
def resend_otp():
    """Resend verification OTP"""
    data = request.json
    email = data.get('email')
    
    if not email:
        return json_response(error="Email required", status=400)
    
    # Check if email exists
    user = User.find_by_email(email)
    if not user:
        return json_response(error="Email not registered", status=404)
    
    # Send new OTP
    if EmailService.send_otp_email(email):
        return json_response(data={'message': 'OTP resent successfully'})
    else:
        return json_response(error="Failed to send OTP", status=500)

@app.route('/api/auth/login', methods=['POST'])
@rate_limit(limit=5, window=300)  # 5 attempts per 5 minutes
@require_captcha
@check_ip_blocked
def login():
    """User login with JWT token generation"""
    data = request.json
    username_or_email = data.get('username')
    password = data.get('password')
    remember_me = data.get('remember_me', False)
    
    if not username_or_email or not password:
        return json_response(error="Username/email and password required", status=400)
    
    # Find user
    user = None
    if '@' in username_or_email:
        user = User.find_by_email(username_or_email)
    else:
        user = User.find_by_username(username_or_email)
    
    if not user:
        # Record failed attempt
        IntrusionDetection.record_failed_attempt(
            request.remote_addr,
            username_or_email
        )
        return json_response(error="Invalid credentials", status=401)
    
    # Verify password
    if not User.verify_password(password, user['password']):
        # Record failed attempt
        IntrusionDetection.record_failed_attempt(
            request.remote_addr,
            user.get('username')
        )
        
        # Log failed login
        ActivityLog.log(
            user_id=str(user['_id']),
            action='LOGIN_FAILED',
            details={'reason': 'Invalid password'},
            ip_address=request.remote_addr,
            user_agent=request.headers.get('User-Agent')
        )
        
        return json_response(error="Invalid credentials", status=401)
    
    # Check if email is verified
    if not user.get('email_verified', False):
        return json_response(error="Email not verified. Please check your email for OTP.", status=403)
    
    # Update last login
    User.update_last_login(user['_id'])
    
    # Generate JWT tokens
    tokens = JWTAuth.generate_tokens(str(user['_id']), user)
    
    # Set session expiry
    if remember_me:
        tokens['expires_in'] = timedelta(days=7).total_seconds()
    
    # Check for anomalous login
    is_anomaly, reason = SecurityMonitor.detect_anomalous_login(
        str(user['_id']),
        request.remote_addr,
        request.headers.get('User-Agent')
    )
    
    if is_anomaly:
        # Log anomalous login
        ActivityLog.log(
            user_id=str(user['_id']),
            action='ANOMALOUS_LOGIN',
            details={'reason': reason},
            ip_address=request.remote_addr,
            user_agent=request.headers.get('User-Agent')
        )
        
        # Send alert email
        EmailService.send_login_alert_email(
            user['email'],
            user.get('username'),
            request.remote_addr,
            request.headers.get('User-Agent')
        )
    
    # Log successful login
    ActivityLog.log(
        user_id=str(user['_id']),
        action='LOGIN_SUCCESS',
        details={'is_anomaly': is_anomaly, 'reason': reason if is_anomaly else 'Normal'},
        ip_address=request.remote_addr,
        user_agent=request.headers.get('User-Agent')
    )
    
    # Clear failed attempts for this IP
    IntrusionDetection.clear_failed_attempts(request.remote_addr)
    
    # Prepare user data (exclude sensitive info)
    user_data = {
        'id': str(user['_id']),
        'username': user.get('username'),
        'full_name': user.get('full_name'),
        'email': user.get('email'),
        'phone': user.get('phone'),
        'roles': user.get('roles', []),
        'email_verified': user.get('email_verified', False),
        'created_at': user.get('created_at')
    }
    
    return json_response(data={
        'tokens': tokens,
        'user': user_data,
        'anomalous_login': is_anomaly
    })

@app.route('/api/auth/logout', methods=['POST'])
def logout():
    """User logout - revoke token"""
    auth_header = request.headers.get('Authorization')
    
    if auth_header and auth_header.startswith('Bearer '):
        token = auth_header.split(' ')[1]
        Session.revoke_token(token)
    
    return json_response(data={'message': 'Logged out successfully'})

@app.route('/api/auth/logout-all', methods=['POST'])
def logout_all():
    """Logout from all devices"""
    user = get_current_user()
    if not user:
        return json_response(error="Unauthorized", status=401)
    
    Session.revoke_all_user_tokens(user.get('user_id'))
    
    return json_response(data={'message': 'Logged out from all devices'})

@app.route('/api/auth/refresh-token', methods=['POST'])
def refresh_token():
    """Refresh access token using refresh token"""
    data = request.json
    refresh_token = data.get('refresh_token')
    
    if not refresh_token:
        return json_response(error="Refresh token required", status=400)
    
    new_access_token = JWTAuth.refresh_access_token(refresh_token)
    
    if not new_access_token:
        return json_response(error="Invalid or expired refresh token", status=401)
    
    return json_response(data={
        'access_token': new_access_token,
        'token_type': 'Bearer'
    })

@app.route('/api/auth/change-password', methods=['POST'])
def change_password():
    """Change user password"""
    user = get_current_user()
    if not user:
        return json_response(error="Unauthorized", status=401)
    
    data = request.json
    current_password = data.get('current_password')
    new_password = data.get('new_password')
    
    if not current_password or not new_password:
        return json_response(error="Current password and new password required", status=400)
    
    # Get user
    user_id = user.get('user_id')
    user_doc = User.find_by_id(user_id)
    
    if not user_doc:
        return json_response(error="User not found", status=404)
    
    # Verify current password
    if not User.verify_password(current_password, user_doc['password']):
        return json_response(error="Current password is incorrect", status=401)
    
    # Validate new password
    password_check = PasswordValidator.check_strength(new_password)
    if not password_check['valid']:
        return json_response(error="New password too weak", data=password_check, status=400)
    
    # Update password
    from bson.objectid import ObjectId
    db.users.update_one(
        {'_id': ObjectId(user_id)},
        {
            '$set': {
                'password': User.hash_password(new_password),
                'password_updated_at': datetime.utcnow()
            }
        }
    )
    
    # Revoke all sessions (force re-login)
    Session.revoke_all_user_tokens(user_id)
    
    # Log activity
    ActivityLog.log(
        user_id=user_id,
        action='PASSWORD_CHANGED',
        details={},
        ip_address=request.remote_addr
    )
    
    return json_response(data={'message': 'Password changed successfully. Please login again.'})

# ----------------------------------------------------------------------
# 2. USER PROFILE & SECURITY APIs
# ----------------------------------------------------------------------
@app.route('/api/user/profile', methods=['GET'])
def get_profile():
    """Get user profile"""
    user = get_current_user()
    if not user:
        return json_response(error="Unauthorized", status=401)
    
    user_id = user.get('user_id')
    user_doc = User.find_by_id(user_id)
    
    if not user_doc:
        return json_response(error="User not found", status=404)
    
    # Remove sensitive data
    if '_id' in user_doc:
        user_doc['_id'] = str(user_doc['_id'])
    if 'password' in user_doc:
        del user_doc['password']
    
    return json_response(data={'user': user_doc})

@app.route('/api/user/profile', methods=['PUT'])
def update_profile():
    """Update user profile"""
    user = get_current_user()
    if not user:
        return json_response(error="Unauthorized", status=401)
    
    data = request.json
    user_id = user.get('user_id')
    
    # Allowed fields to update
    allowed_fields = ['full_name', 'phone', 'address', 'city', 'state', 'pincode', 'farm_details']
    update_data = {}
    
    for field in allowed_fields:
        if field in data:
            # Validate if needed
            if field == 'phone' and data[field]:
                if not InputValidator.validate_phone(data[field]):
                    return json_response(error="Invalid phone number", status=400)
            elif field == 'pincode' and data[field]:
                if not InputValidator.validate_pincode(data[field]):
                    return json_response(error="Invalid PIN code", status=400)
            
            update_data[field] = InputValidator.sanitize_string(str(data[field]))
    
    if not update_data:
        return json_response(error="No valid fields to update", status=400)
    
    # Add updated timestamp
    update_data['updated_at'] = datetime.utcnow()
    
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
        ip_address=request.remote_addr
    )
    
    return json_response(data={'message': 'Profile updated successfully'})

@app.route('/api/user/register-business', methods=['POST'])
def register_business():
    """Register user as a specific business type"""
    user = get_current_user()
    if not user:
        return json_response(error="Unauthorized", status=401)
    
    data = request.json
    business_type = data.get('business_type') # 'restaurant', 'wholesaler', 'industry'
    
    if business_type not in ['restaurant', 'wholesaler', 'industry']:
        return json_response(error="Invalid business type", status=400)
    
    user_id = user.get('user_id')
    
    # Validation logic based on business type
    required_fields = []
    if business_type == 'restaurant':
        required_fields = ['business_name', 'owner_name', 'fssai_number', 'restaurant_type', 'address', 'city', 'pincode', 'contact_number', 'email']
    elif business_type == 'wholesaler':
        required_fields = ['business_name', 'owner_name', 'gst_number', 'trade_license', 'address', 'city', 'contact_number', 'email']
    elif business_type == 'industry':
        required_fields = ['company_name', 'contact_person', 'gst_number', 'industry_type', 'address', 'city', 'contact_number', 'email']
    
    for field in required_fields:
        if not data.get(field):
            return json_response(error=f"Missing required field: {field}", status=400)
            
    # Sanitize and prepare update data
    business_details = {k: InputValidator.sanitize_string(str(v)) for k, v in data.items() if k != 'business_type'}
    business_details['registered_at'] = datetime.utcnow()
    
    # Update user roles and details
    from bson.objectid import ObjectId
    user_doc = User.find_by_id(user_id)
    roles = user_doc.get('roles', [])
    
    if business_type not in roles:
        roles.append(business_type)
        
    db.users.update_one(
        {'_id': ObjectId(user_id)},
        {
            '$set': {
                'roles': roles,
                'business_type': business_type,
                'business_details': business_details,
                'updated_at': datetime.utcnow()
            }
        }
    )
    
    # Log activity
    ActivityLog.log(
        user_id=user_id,
        action='BUSINESS_REGISTERED',
        details={'type': business_type},
        ip_address=request.remote_addr
    )
    
    return json_response(data={
        'message': f'Successfully registered as {business_type.capitalize()}',
        'roles': roles,
        'buyerType': business_type
    })

@app.route('/api/user/security/score', methods=['GET'])
def get_security_score():
    """Get user security score"""
    user = get_current_user()
    if not user:
        return json_response(error="Unauthorized", status=401)
    
    score = SecurityMonitor.get_security_score(ObjectId(user.get('user_id')))
    return json_response(data=score)

@app.route('/api/user/activities', methods=['GET'])
def get_user_activities():
    """Get user activity logs"""
    user = get_current_user()
    if not user:
        return json_response(error="Unauthorized", status=401)
    
    limit = request.args.get('limit', 50, type=int)
    activities = ActivityLog.get_user_activities(user.get('user_id'), limit)
    
    # Convert ObjectId to string
    for activity in activities:
        activity['_id'] = str(activity['_id'])
    
    return json_response(data={'activities': activities})

# ----------------------------------------------------------------------
# 3. FARMER DASHBOARD APIs
# ----------------------------------------------------------------------
@app.route('/api/farmer/dashboard/stats', methods=['GET'])
def get_farmer_stats():
    """Get farmer dashboard statistics"""
    user = get_current_user()
    if not user:
        return json_response(error="Unauthorized", status=401)
    
    # Check if user has farmer role
    if 'farmer' not in user.get('roles', []):
        return json_response(error="Access denied. Farmer role required.", status=403)
    
    user_id = user.get('user_id')
    
    # Get today's orders
    today = datetime.utcnow().replace(hour=0, minute=0, second=0, microsecond=0)
    tomorrow = today + timedelta(days=1)
    
    total_orders_today = db.orders.count_documents({
        'farmer_id': user_id,
        'created_at': {'$gte': today, '$lt': tomorrow}
    })
    
    pending_orders = db.orders.count_documents({
        'farmer_id': user_id,
        'status': 'pending'
    })
    
    completed_orders = db.orders.count_documents({
        'farmer_id': user_id,
        'status': 'delivered',
        'created_at': {'$gte': today, '$lt': tomorrow}
    })
    
    # Get low inventory items
    low_inventory = db.products.count_documents({
        'farmer_id': user_id,
        'stock': {'$lt': 10}
    })
    
    # Get total sales today
    sales_pipeline = list(db.orders.aggregate([
        {'$match': {
            'farmer_id': user_id,
            'created_at': {'$gte': today, '$lt': tomorrow},
            'status': {'$in': ['delivered', 'out_for_delivery']}
        }},
        {'$group': {
            '_id': None,
            'total': {'$sum': '$total_amount'}
        }}
    ]))
    
    total_sales = sales_pipeline[0]['total'] if sales_pipeline else 0
    
    return json_response(data={
        'total_orders_today': total_orders_today,
        'pending_orders': pending_orders,
        'completed_orders': completed_orders,
        'low_inventory': low_inventory,
        'total_sales': total_sales
    })

@app.route('/api/farmer/products', methods=['GET'])
def get_farmer_products():
    """Get farmer's product catalog"""
    user = get_current_user()
    if not user:
        return json_response(error="Unauthorized", status=401)
    
    user_id = user.get('user_id')
    
    products = list(db.products.find({
        'farmer_id': user_id
    }).sort('created_at', -1))
    
    # Convert ObjectId to string
    for product in products:
        product['_id'] = str(product['_id'])
    
    return json_response(data={'products': products})

@app.route('/api/farmer/products', methods=['POST'])
def add_product():
    """Add new product to catalog"""
    user = get_current_user()
    if not user:
        return json_response(error="Unauthorized", status=401)
    
    data = request.json
    
    # Validate product data
    errors = InputValidator.validate_agriculture_data(data)
    if errors:
        return json_response(error="Validation failed", data={'errors': errors}, status=400)
    
    # Prepare product document
    product = {
        'farmer_id': user.get('user_id'),
        'farmer_name': user.get('username'),
        'name': data.get('name'),
        'category': data.get('category'),
        'price_restaurant': float(data.get('price_restaurant', 0)),
        'price_retailer': float(data.get('price_retailer', 0)),
        'price_wholesaler': float(data.get('price_wholesaler', 0)),
        'stock': float(data.get('stock', 0)),
        'min_stock': float(data.get('min_stock', 0)),
        'unit': data.get('unit', 'kg'),
        'description': data.get('description', ''),
        'harvested_date': data.get('harvested_date'),
        'fertilizers': data.get('fertilizers', ''),
        'images': data.get('images', []),
        'is_active': True,
        'created_at': datetime.utcnow(),
        'updated_at': datetime.utcnow()
    }
    
    result = db.products.insert_one(product)
    
    # Log activity
    ActivityLog.log(
        user_id=user.get('user_id'),
        action='PRODUCT_ADDED',
        details={'product_id': str(result.inserted_id), 'name': product['name']},
        ip_address=request.remote_addr
    )
    
    product['_id'] = str(result.inserted_id)
    
    return json_response(data={
        'message': 'Product added successfully',
        'product': product
    }, status=201)

@app.route('/api/farmer/products/<product_id>', methods=['PUT'])
def update_product(product_id):
    """Update product"""
    user = get_current_user()
    if not user:
        return json_response(error="Unauthorized", status=401)
    
    data = request.json
    
    # Validate product data
    errors = InputValidator.validate_agriculture_data(data)
    if errors:
        return json_response(error="Validation failed", data={'errors': errors}, status=400)
    
    # Build update data
    update_data = {}
    allowed_fields = ['name', 'price', 'stock', 'description', 'is_active']
    
    for field in allowed_fields:
        if field in data:
            if field == 'price' or field == 'stock':
                update_data[field] = float(data[field])
            else:
                update_data[field] = data[field]
    
    update_data['updated_at'] = datetime.utcnow()
    
    # Update product
    from bson.objectid import ObjectId
    result = db.products.update_one(
        {
            '_id': ObjectId(product_id),
            'farmer_id': user.get('user_id')
        },
        {'$set': update_data}
    )
    
    if result.matched_count == 0:
        return json_response(error="Product not found or unauthorized", status=404)
    
    # Log activity
    ActivityLog.log(
        user_id=user.get('user_id'),
        action='PRODUCT_UPDATED',
        details={'product_id': product_id, 'fields': list(update_data.keys())},
        ip_address=request.remote_addr
    )
    
    return json_response(data={'message': 'Product updated successfully'})

@app.route('/api/farmer/orders', methods=['GET'])
def get_farmer_orders():
    """Get farmer's orders"""
    user = get_current_user()
    if not user:
        return json_response(error="Unauthorized", status=401)
    
    status = request.args.get('status')
    limit = request.args.get('limit', 50, type=int)
    
    query = {'farmer_id': user.get('user_id')}
    if status and status != 'all':
        query['status'] = status
    
    orders = list(db.orders.find(query).sort('created_at', -1).limit(limit))
    
    # Convert ObjectId to string
    for order in orders:
        order['_id'] = str(order['_id'])
    
    return json_response(data={'orders': orders})

@app.route('/api/farmer/orders/<order_id>/status', methods=['PUT'])
def update_order_status(order_id):
    """Update order status"""
    user = get_current_user()
    if not user:
        return json_response(error="Unauthorized", status=401)
    
    data = request.json
    new_status = data.get('status')
    
    valid_statuses = ['pending', 'confirmed', 'packed', 'out_for_delivery', 'delivered', 'cancelled']
    
    if new_status not in valid_statuses:
        return json_response(error="Invalid status", status=400)
    
    from bson.objectid import ObjectId
    result = db.orders.update_one(
        {
            '_id': ObjectId(order_id),
            'farmer_id': user.get('user_id')
        },
        {
            '$set': {
                'status': new_status,
                'updated_at': datetime.utcnow()
            }
        }
    )
    
    if result.matched_count == 0:
        return json_response(error="Order not found or unauthorized", status=404)
    
    # Log activity
    ActivityLog.log(
        user_id=user.get('user_id'),
        action='ORDER_STATUS_UPDATED',
        details={'order_id': order_id, 'status': new_status},
        ip_address=request.remote_addr
    )
    
    return json_response(data={'message': f'Order status updated to {new_status}'})

# ----------------------------------------------------------------------
# 4. FARM VISIT SYSTEM APIs
# ----------------------------------------------------------------------
@app.route('/api/farm-visits', methods=['POST'])
def create_farm_visit():
    """Create farm visit request"""
    user = get_current_user()
    if not user:
        return json_response(error="Unauthorized", status=401)
    
    data = request.json
    
    visit = {
        'buyer_id': user.get('user_id'),
        'buyer_name': user.get('username'),
        'farmer_id': data.get('farmer_id'),
        'farmer_name': data.get('farmer_name'),
        'visit_date': data.get('visit_date'),
        'visit_time': data.get('visit_time'),
        'visitors': data.get('visitors', 1),
        'purpose': data.get('purpose'),
        'requirements': data.get('requirements', []),
        'status': 'pending',
        'created_at': datetime.utcnow(),
        'updated_at': datetime.utcnow()
    }
    
    result = db.farm_visits.insert_one(visit)
    
    # Notify farmer (in a real app, send email/push notification)
    
    return json_response(data={
        'message': 'Farm visit request submitted successfully',
        'visit_id': str(result.inserted_id)
    }, status=201)

@app.route('/api/farm-visits/farmer', methods=['GET'])
def get_farmer_visits():
    """Get farm visit requests for farmer"""
    user = get_current_user()
    if not user:
        return json_response(error="Unauthorized", status=401)
    
    visits = list(db.farm_visits.find({
        'farmer_id': user.get('user_id')
    }).sort('created_at', -1))
    
    for visit in visits:
        visit['_id'] = str(visit['_id'])
    
    return json_response(data={'visits': visits})

@app.route('/api/farm-visits/<visit_id>/status', methods=['PUT'])
def update_visit_status(visit_id):
    """Update farm visit status (farmer only)"""
    user = get_current_user()
    if not user:
        return json_response(error="Unauthorized", status=401)
    
    data = request.json
    new_status = data.get('status')
    
    valid_statuses = ['pending', 'confirmed', 'completed', 'cancelled']
    
    if new_status not in valid_statuses:
        return json_response(error="Invalid status", status=400)
    
    from bson.objectid import ObjectId
    result = db.products.update_one(
        {
            '_id': ObjectId(visit_id),
            'farmer_id': user.get('user_id')
        },
        {
            '$set': {
                'status': new_status,
                'updated_at': datetime.utcnow()
            }
        }
    )
    
    if result.matched_count == 0:
        return json_response(error="Visit request not found or unauthorized", status=404)
    
    return json_response(data={'message': f'Visit status updated to {new_status}'})

# ----------------------------------------------------------------------
# 5. MARKETPLACE APIs
# ----------------------------------------------------------------------
@app.route('/api/products', methods=['GET'])
def get_products():
    """Get products with filters"""
    category = request.args.get('category')
    subcategory = request.args.get('subcategory')
    search = request.args.get('search')
    sort_by = request.args.get('sort_by', 'created_at')
    limit = request.args.get('limit', 20, type=int)
    page = request.args.get('page', 1, type=int)
    
    query = {'is_active': True}
    
    if category:
        query['category'] = category
    if subcategory:
        query['subcategory'] = subcategory
    if search:
        query['$text'] = {'$search': search}
    
    skip = (page - 1) * limit
    
    products = list(db.products.find(query)
                   .sort(sort_by, -1)
                   .skip(skip)
                   .limit(limit))
    
    total = db.products.count_documents(query)
    
    for product in products:
        product['_id'] = str(product['_id'])
    
    return json_response(data={
        'products': products,
        'total': total,
        'page': page,
        'pages': (total + limit - 1) // limit
    })

@app.route('/api/products/<product_id>', methods=['GET'])
def get_product(product_id):
    """Get single product details"""
    from bson.objectid import ObjectId
    
    product = db.products.find_one({'_id': ObjectId(product_id)})
    
    if not product:
        return json_response(error="Product not found", status=404)
    
    product['_id'] = str(product['_id'])
    
    # Get farmer details
    farmer = db.users.find_one({'_id': ObjectId(product['farmer_id'])})
    
    if farmer:
        product['farmer'] = {
            'id': str(farmer['_id']),
            'name': farmer.get('full_name'),
            'username': farmer.get('username'),
            'rating': farmer.get('rating', 0),
            'farm_name': farmer.get('farm_name'),
            'location': farmer.get('city')
        }
    
    return json_response(data={'product': product})

# ----------------------------------------------------------------------
# 6. ADMIN APIs (Role Based Access Control)
# ----------------------------------------------------------------------
@app.route('/api/admin/users', methods=['GET'])
def admin_get_users():
    """Admin: Get all users"""
    user = get_current_user()
    if not user:
        return json_response(error="Unauthorized", status=401)
    
    # Check if user has admin role
    if 'admin' not in user.get('roles', []):
        return json_response(error="Access denied. Admin role required.", status=403)
    
    limit = request.args.get('limit', 50, type=int)
    page = request.args.get('page', 1, type=int)
    
    skip = (page - 1) * limit
    
    users = list(db.users.find({}, {
        'password': 0  # Exclude password
    }).skip(skip).limit(limit))
    
    total = db.users.count_documents({})
    
    for user_doc in users:
        user_doc['_id'] = str(user_doc['_id'])
    
    return json_response(data={
        'users': users,
        'total': total,
        'page': page,
        'pages': (total + limit - 1) // limit
    })

@app.route('/api/admin/blocked-ips', methods=['GET'])
def admin_get_blocked_ips():
    """Admin: Get blocked IPs"""
    user = get_current_user()
    if not user or 'admin' not in user.get('roles', []):
        return json_response(error="Access denied", status=403)
    
    from intrusion_detection import IPBlocker
    blocked_ips = IPBlocker.get_blocked_ips()
    
    for ip in blocked_ips:
        ip['_id'] = str(ip['_id'])
    
    return json_response(data={'blocked_ips': blocked_ips})

@app.route('/api/admin/block-ip', methods=['POST'])
def admin_block_ip():
    """Admin: Manually block IP"""
    user = get_current_user()
    if not user or 'admin' not in user.get('roles', []):
        return json_response(error="Access denied", status=403)
    
    data = request.json
    ip_address = data.get('ip_address')
    reason = data.get('reason', 'Manual block by admin')
    duration = data.get('duration', 1440)  # 24 hours default
    
    from intrusion_detection import IPBlocker
    IPBlocker.block_ip(ip_address, reason, duration)
    
    return json_response(data={'message': f'IP {ip_address} blocked successfully'})

@app.route('/api/admin/unblock-ip', methods=['POST'])
def admin_unblock_ip():
    """Admin: Unblock IP"""
    user = get_current_user()
    if not user or 'admin' not in user.get('roles', []):
        return json_response(error="Access denied", status=403)
    
    data = request.json
    ip_address = data.get('ip_address')
    
    from intrusion_detection import IPBlocker
    IPBlocker.unblock_ip(ip_address)
    
    return json_response(data={'message': f'IP {ip_address} unblocked successfully'})

# ----------------------------------------------------------------------
# 7. FILE UPLOAD APIs
# ----------------------------------------------------------------------
@app.route('/api/upload', methods=['POST'])
def upload_file():
    """Secure file upload"""
    user = get_current_user()
    if not user:
        return json_response(error="Unauthorized", status=401)
    
    if 'file' not in request.files:
        return json_response(error="No file provided", status=400)
    
    file = request.files['file']
    purpose = request.form.get('purpose', 'product_image')
    
    if file.filename == '':
        return json_response(error="No file selected", status=400)
    
    from database.models import FileUpload
    
    # Check if file type is allowed
    if not FileUpload.allowed_file(file.filename):
        return json_response(error="File type not allowed", status=400)
    
    try:
        file_id, file_record = FileUpload.save_file(file, user.get('user_id'), purpose)
        return json_response(data={
            'message': 'File uploaded successfully',
            'file_id': file_id,
            'filename': file_record['stored_filename'],
            'size': file_record['file_size']
        })
    except Exception as e:
        return json_response(error=f"Upload failed: {str(e)}", status=500)

# ----------------------------------------------------------------------
# 9. INDUSTRY SUPPLY (BULK CONTRIBUTIONS) APIs
# ----------------------------------------------------------------------
@app.route('/api/industry/requirements', methods=['GET'])
def get_industry_requirements():
    """Get all active industry bulk requirements"""
    category = request.args.get('category')
    
    query = {'is_active': True}
    if category and category != 'All Products':
        query['category'] = category
        
    requirements = list(db.industry_requirements.find(query).sort('created_at', -1))
    
    for req in requirements:
        req['_id'] = str(req['_id'])
        # Calculate remaining quantity
        req['remaining_qty'] = req['required_qty'] - req.get('committed_qty', 0)
        
    return json_response(data={'requirements': requirements})

@app.route('/api/farmer/contributions', methods=['POST'])
def contribute_to_requirement():
    """Farmer contributes to an industry requirement"""
    user = get_current_user()
    if not user:
        return json_response(error="Unauthorized", status=401)
        
    data = request.json
    requirement_id = data.get('requirement_id')
    quantity = float(data.get('quantity', 0))
    
    if not requirement_id or quantity <= 0:
        return json_response(error="Requirement ID and positive quantity required", status=400)
        
    from bson.objectid import ObjectId
    requirement = db.industry_requirements.find_one({'_id': ObjectId(requirement_id)})
    
    if not requirement:
        return json_response(error="Requirement not found", status=404)
        
    # Check if quantity is within limits
    remaining = requirement['required_qty'] - requirement.get('committed_qty', 0)
    if quantity > remaining:
        return json_response(error=f"Quantity exceeds remaining need. Only {remaining} kg needed.", status=400)
        
    # Create contribution record
    contribution = {
        'farmer_id': user.get('user_id'),
        'farmer_name': user.get('username'),
        'industry_name': requirement['industry_name'],
        'requirement_id': requirement_id,
        'product_name': requirement['product_name'],
        'quantity': quantity,
        'price_per_unit': requirement['price_per_unit'],
        'total_value': quantity * requirement['price_per_unit'],
        'status': 'pending',
        'created_at': datetime.utcnow(),
        'updated_at': datetime.utcnow()
    }
    
    result = db.contributions.insert_one(contribution)
    
    # Update requirement committed quantity
    db.industry_requirements.update_one(
        {'_id': ObjectId(requirement_id)},
        {
            '$inc': {'committed_qty': quantity, 'farmer_count': 1},
            '$set': {'updated_at': datetime.utcnow()}
        }
    )
    
    # Log activity
    ActivityLog.log(
        user_id=user.get('user_id'),
        action='CONTRIBUTION_CREATED',
        details={'contribution_id': str(result.inserted_id), 'requirement_id': requirement_id},
        ip_address=request.remote_addr
    )
    
    contribution['_id'] = str(result.inserted_id)
    
    return json_response(data={
        'message': 'Contribution committed successfully',
        'contribution': contribution
    }, status=201)

@app.route('/api/farmer/contributions', methods=['GET'])
def get_farmer_contributions():
    """Get contributions for the current farmer"""
    user = get_current_user()
    if not user:
        return json_response(error="Unauthorized", status=401)
        
    contributions = list(db.contributions.find({
        'farmer_id': user.get('user_id')
    }).sort('created_at', -1))
    
    for con in contributions:
        con['_id'] = str(con['_id'])
        
    return json_response(data={'contributions': contributions})

# ----------------------------------------------------------------------
# 8. HEALTH CHECK
# ----------------------------------------------------------------------
@app.route('/api/health', methods=['GET'])
def health_check():
    """API health check"""
    return json_response(data={
        'status': 'healthy',
        'timestamp': datetime.utcnow(),
        'version': '1.0.0'
    })

# ----------------------------------------------------------------------
# Run the application
# ----------------------------------------------------------------------
if __name__ == '__main__':
    # Create uploads directory if not exists
    import os
    os.makedirs(Config.UPLOAD_FOLDER, exist_ok=True)
    
    app.run(debug=Config.DEBUG, host='0.0.0.0', port=5000)
