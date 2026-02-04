"""
Script to empty all data from the database.
This removes all records from all tables and resets auto-increment counters.

Usage:
    python clear_database.py

After running this script, you must run init_testdata.py to repopulate the database.
"""

import sqlite3
import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "database.db")

def clear_database():
    """Clear all data from the database"""
    
    if not os.path.exists(DB_PATH):
        print("Error: database.db not found!")
        print("Please ensure you're running this script from the project directory.")
        return
    
    try:
        # Connect to database
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        
        # Get all tables except sqlite internal ones
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")
        tables = cursor.fetchall()
        
        if not tables:
            print("No tables found in database.")
            conn.close()
            return
        
        print("Clearing database...")
        print("-" * 50)
        
        # Delete all data from each table
        for table in tables:
            table_name = table[0]
            cursor.execute(f"DELETE FROM {table_name}")
            print(f"f Cleared table: {table_name}")
        
        # Reset auto-increment counters
        cursor.execute("DELETE FROM sqlite_sequence")
        print("Reset auto-increment counters")
        
        conn.commit()
        conn.close()
        
        print("-" * 50)
        print("Database successfully emptied!")
        print("\nIMPORTANT: Run 'python init_testdata.py' to repopulate the database.")
        
    except sqlite3.Error as e:
        print(f"Database error: {e}")
    except Exception as e:
        print(f"Error: {e}")

if __name__ == "__main__":
    response = input("This will delete ALL data from the database. Continue? (yes/no): ")
    if response.lower() in ['yes', 'y']:
        clear_database()
    else:
        print("Operation cancelled.")