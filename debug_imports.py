
import sys

def debug_print(msg):
    print(msg)
    sys.stdout.flush()

debug_print("Checking flask...")
import flask
debug_print("Checking flask_cors...")
import flask_cors
debug_print("Checking pymongo...")
import pymongo
debug_print("Checking bcrypt...")
import bcrypt
debug_print("Checking jwt...")
import jwt
debug_print("Checking dotenv...")
from dotenv import load_dotenv
debug_print("Checking email_validator...")
import email_validator
debug_print("Checking bleach...")
import bleach
debug_print("Checking requests...")
import requests
debug_print("Checking redis...")
import redis
debug_print("Checking flask_limiter...")
import flask_limiter
debug_print("All base imports OK!")
