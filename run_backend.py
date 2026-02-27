import os
import sys

# Add the current directory to sys.path so backend.app works
sys.path.append(os.path.abspath(os.path.dirname(__file__)))

try:
    from backend.app import app
    print("Backend initialized successfully.")
except ImportError as e:
    print(f"Error importing backend: {e}")
    sys.exit(1)

if __name__ == "__main__":
    print("Starting Yasai Backend on http://localhost:5000")
    app.run(port=5000, debug=True)
