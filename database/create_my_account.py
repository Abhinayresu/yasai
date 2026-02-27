
import os
import sys
from datetime import datetime
from dotenv import load_dotenv

# Add the project root to path so we can import models properly
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from database.models import User, db

load_dotenv()

def create_my_account(full_name, username, email, password, role='admin'):
    print(f"Checking if user {email} already exists...")
    existing_user = User.find_by_email(email)
    
    if existing_user:
        print(f"User with email {email} already exists. Updating password...")
        from bson.objectid import ObjectId
        db.users.update_one(
            {'_id': existing_user['_id']},
            {'$set': {
                'password': User.hash_password(password),
                'roles': ['user', role],
                'email_verified': True,
                'updated_at': datetime.utcnow()
            }}
        )
        print("Account updated successfully!")
        return
    
    # Create new user data
    user_data = {
        'full_name': full_name,
        'username': username,
        'email': email,
        'password': password,
        'roles': ['user', role],
        'email_verified': True,
    }
    
    try:
        user_id = User.create(user_data)
        print(f"Successfully created account for {full_name}!")
        print(f"User ID: {user_id}")
        print(f"Email: {email}")
        print(f"Role: {role}")
    except Exception as e:
        print(f"Error creating account: {e}")

if __name__ == "__main__":
    # You can change these details!
    MY_NAME = "Abhinay"
    MY_USER = "abhinay"
    MY_EMAIL = "abhinay@example.com"
    MY_PASS = "Admin@123" # Use a strong password!
    
    create_my_account(MY_NAME, MY_USER, MY_EMAIL, MY_PASS)
