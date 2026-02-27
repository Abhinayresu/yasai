import time
from pymongo import MongoClient
from pymongo.errors import ConnectionFailure, ServerSelectionTimeoutError
import os
from dotenv import load_dotenv

load_dotenv()

class DeepConnection:
    """A powerful, resilient MongoDB connection handler."""
    
    def __init__(self, uri=None, db_name=None):
        self.uri = uri or os.getenv('MONGO_URI', 'mongodb://localhost:27017/')
        self.db_name = db_name or os.getenv('MONGO_DB', 'Yasai')
        self.client = None
        self.db = None

    def connect(self, retries=5, delay=2):
        """Attempts to establish a connection with retries."""
        attempt = 1
        while attempt <= retries:
            try:
                print(f"Connection Attempt {attempt}/{retries} to MongoDB...")
                self.client = MongoClient(self.uri, serverSelectionTimeoutMS=5000)
                # The ismaster command is cheap and does not require auth.
                self.client.admin.command('ismaster')
                self.db = self.client[self.db_name]
                print(f"Successfully connected to database: {self.db_name}")
                return True
            except (ConnectionFailure, ServerSelectionTimeoutError) as e:
                print(f"Connection failed: {e}")
                if attempt < retries:
                    print(f"Retrying in {delay} seconds...")
                    time.sleep(delay)
                attempt += 1
        
        print("Maximum retries reached. Database unavailable.")
        return False

    def check_health(self):
        """Checks the health of the connection."""
        if not self.client:
            return False
        try:
            self.client.admin.command('ping')
            return True
        except Exception:
            return False

if __name__ == "__main__":
    # Test the connection
    db_conn = DeepConnection()
    if db_conn.connect():
        print("Connection is POWERFUL and ACTIVE.")
    else:
        print("TIP: Ensure MongoDB Service is running (or check your Atlas URI and Network Access).")
