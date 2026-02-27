from pymongo import MongoClient
from datetime import datetime, timedelta
import os
from dotenv import load_dotenv

load_dotenv()

MONGO_URI = os.getenv('MONGO_URI', 'mongodb://localhost:27017/')
MONGO_DB = os.getenv('MONGO_DB', 'yasai_db')

client = MongoClient(MONGO_URI)
db = client[MONGO_DB]

def seed_requirements():
    requirements = [
        {
            'industry_name': 'FreshFarms Industries',
            'product_name': 'Fresh Organic Tomatoes',
            'category': 'Vegetables',
            'required_qty': 1000,
            'committed_qty': 650,
            'price_per_unit': 45,
            'unit': 'kg',
            'days_left': 3,
            'farmer_count': 5,
            'is_active': True,
            'created_at': datetime.utcnow(),
            'updated_at': datetime.utcnow()
        },
        {
            'industry_name': 'Spice Symphony',
            'product_name': 'Premium Red Onions',
            'category': 'Vegetables',
            'required_qty': 800,
            'committed_qty': 300,
            'price_per_unit': 32,
            'unit': 'kg',
            'days_left': 5,
            'farmer_count': 3,
            'is_active': True,
            'created_at': datetime.utcnow(),
            'updated_at': datetime.utcnow()
        },
        {
            'industry_name': 'QuickBite Restaurants',
            'product_name': 'Fresh Potatoes',
            'category': 'Vegetables',
            'required_qty': 600,
            'committed_qty': 450,
            'price_per_unit': 28,
            'unit': 'kg',
            'days_left': 2,
            'farmer_count': 4,
            'is_active': True,
            'created_at': datetime.utcnow(),
            'updated_at': datetime.utcnow()
        }
    ]

    db.industry_requirements.delete_many({})
    db.industry_requirements.insert_many(requirements)
    print("Seeded industry requirements successfully!")

if __name__ == '__main__':
    seed_requirements()
