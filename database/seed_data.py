import json
import os
from pymongo import MongoClient
from bson.objectid import ObjectId
from dotenv import load_dotenv
from datetime import datetime

# Load environment variables
load_dotenv()

MONGO_URI = os.getenv('MONGO_URI')
MONGO_DB = os.getenv('MONGO_DB', 'Yasai')

def seed_database():
    if not MONGO_URI:
        print("Error: MONGO_URI not found in .env file.")
        return

    try:
        client = MongoClient(MONGO_URI)
        db = client[MONGO_DB]
        print(f"Connected to database: {MONGO_DB}")

        # Load mock data
        with open('mock_db.json', 'r') as f:
            data = json.load(f)

        # collections to seed
        collections = ['users', 'products']

        for coll_name in collections:
            if coll_name in data:
                print(f"Seeding {coll_name}...")
                collection = db[coll_name]
                
                # Clear existing data
                collection.delete_many({})
                
                items = data[coll_name]
                for item in items:
                    # Convert _id string to ObjectId if it's 24 chars
                    if '_id' in item and isinstance(item['_id'], str) and len(item['_id']) == 24:
                        item['_id'] = ObjectId(item['_id'])
                    
                    # Convert created_at string to datetime object if it exists
                    if 'created_at' in item and isinstance(item['created_at'], str):
                        try:
                            item['created_at'] = datetime.fromisoformat(item['created_at'])
                        except ValueError:
                            pass
                
                if items:
                    result = collection.insert_many(items)
                    print(f"Successfully inserted {len(result.inserted_ids)} {coll_name}.")
                else:
                    print(f"No {coll_name} found in mock_db.json.")

        print("\nDatabase seeding completed successfully! ")

    except Exception as e:
        print(f"An error occurred during seeding: {e}")

if __name__ == "__main__":
    seed_database()
