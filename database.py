"""
Database initialization and management for Clinic Appointment System
"""
import sqlite3
import os
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "database.db")

def get_db():
    """Get database connection"""
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    return db

def init_db():
    """Initialize database with all required tables"""
    db = get_db()
    cursor = db.cursor()

    # Users table - stores authentication info
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            phone TEXT,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('patient', 'doctor', 'admin')),
            mfa_enabled INTEGER DEFAULT 1,
            is_active INTEGER DEFAULT 1,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # Appointments table - stores appointment bookings
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS appointments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            patient_id INTEGER NOT NULL,
            doctor_id INTEGER NOT NULL,
            appointment_date DATE NOT NULL,
            appointment_time TIME NOT NULL,
            status TEXT DEFAULT 'scheduled' CHECK(status IN ('scheduled', 'completed', 'cancelled')),
            reason TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (patient_id) REFERENCES users(id),
            FOREIGN KEY (doctor_id) REFERENCES users(id),
            UNIQUE(doctor_id, appointment_date, appointment_time)
        )
    """)

    # Medical records table - stores encrypted patient records
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS medical_records (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            appointment_id INTEGER NOT NULL,
            patient_id INTEGER NOT NULL,
            doctor_id INTEGER NOT NULL,
            notes_encrypted TEXT,
            notes_signature TEXT,
            diagnosis TEXT,
            prescription TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (appointment_id) REFERENCES appointments(id),
            FOREIGN KEY (patient_id) REFERENCES users(id),
            FOREIGN KEY (doctor_id) REFERENCES users(id)
        )
    """)

    # Doctor availability table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS doctor_availability (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            doctor_id INTEGER NOT NULL,
            available_date DATE NOT NULL,
            available_time TIME NOT NULL,
            is_available INTEGER DEFAULT 1,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (doctor_id) REFERENCES users(id)
        )
    """)

    # OTP verification table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS otp_tokens (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            otp_hash TEXT NOT NULL,
            salt TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            expires_at TIMESTAMP,
            is_used INTEGER DEFAULT 0,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)

    # Audit log table - tracks all security-relevant actions
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            action TEXT NOT NULL,
            resource TEXT,
            resource_id INTEGER,
            details TEXT,
            ip_address TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)

    # Access control list table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS access_control_matrix (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            role TEXT NOT NULL,
            resource TEXT NOT NULL,
            action TEXT NOT NULL,
            permission_level TEXT DEFAULT 'allowed',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(role, resource, action)
        )
    """)

    db.commit()
    insert_acl_matrix(db)
    db.close()

def insert_acl_matrix(db):
    """Insert Access Control Matrix"""
    cursor = db.cursor()
    
    acl_rules = [
        # Patient permissions
        ('patient', 'appointments', 'view_own', 'allowed'),
        ('patient', 'appointments', 'create', 'allowed'),
        ('patient', 'appointments', 'cancel_own', 'allowed'),
        ('patient', 'medical_records', 'view_own', 'allowed'),
        ('patient', 'users', 'view_doctors', 'allowed'),
        
        # Doctor permissions
        ('doctor', 'appointments', 'view_assigned', 'allowed'),
        ('doctor', 'appointments', 'update_status', 'allowed'),
        ('doctor', 'medical_records', 'create', 'allowed'),
        ('doctor', 'medical_records', 'update', 'allowed'),
        ('doctor', 'medical_records', 'view_assigned', 'allowed'),
        ('doctor', 'doctor_availability', 'manage_own', 'allowed'),
        
        # Admin permissions
        ('admin', 'appointments', 'view_all', 'allowed'),
        ('admin', 'appointments', 'create', 'allowed'),
        ('admin', 'appointments', 'update', 'allowed'),
        ('admin', 'appointments', 'delete', 'allowed'),
        ('admin', 'medical_records', 'view_all', 'allowed'),
        ('admin', 'medical_records', 'update', 'allowed'),
        ('admin', 'medical_records', 'delete', 'allowed'),
        ('admin', 'users', 'view_all', 'allowed'),
        ('admin', 'users', 'create', 'allowed'),
        ('admin', 'users', 'update', 'allowed'),
        ('admin', 'users', 'delete', 'allowed'),
        ('admin', 'doctor_availability', 'manage_all', 'allowed'),
    ]
    
    for role, resource, action, permission in acl_rules:
        try:
            cursor.execute("""
                INSERT INTO access_control_matrix (role, resource, action, permission_level)
                VALUES (?, ?, ?, ?)
            """, (role, resource, action, permission))
        except sqlite3.IntegrityError:
            pass  # Already exists
    
    db.commit()

if __name__ == "__main__":
    init_db()
    print("Database initialized successfully!")
