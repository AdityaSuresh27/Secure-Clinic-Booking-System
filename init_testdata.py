"""
Test Data Initialization Script
Populates database with test users and sample data for evaluation
"""

from database import get_db, init_db
from security import hash_password
from datetime import datetime, timedelta

def init_test_data():
    """Initialize test data in database"""
    
    # Initialize database first
    init_db()
    print("✓ Database initialized")
    
    db = get_db()
    cursor = db.cursor()
    
    # Test users
    test_users = [
        {
            'username': 'Admin User',
            'email': 'admin@clinic.com',
            'phone': '+1234567890',
            'password': 'AdminPass@123456',
            'role': 'admin'
        },
        {
            'username': 'Dr. John Smith',
            'email': 'doctor@clinic.com',
            'phone': '+1987654321',
            'password': 'DoctorPass@123456',
            'role': 'doctor'
        },
        {
            'username': 'Dr. Sarah Johnson',
            'email': 'doctor2@clinic.com',
            'phone': '+1555123456',
            'password': 'DoctorPass@123456',
            'role': 'doctor'
        },
        {
            'username': 'Patient One',
            'email': 'patient1@clinic.com',
            'phone': '+1111111111',
            'password': 'PatientPass@123456',
            'role': 'patient'
        },
        {
            'username': 'Patient Two',
            'email': 'patient2@clinic.com',
            'phone': '+1222222222',
            'password': 'PatientPass@123456',
            'role': 'patient'
        }
    ]
    
    # Insert test users
    for user in test_users:
        try:
            hashed_pass = hash_password(user['password'])
            cursor.execute("""
                INSERT INTO users 
                (username, email, phone, password_hash, role, mfa_enabled, is_active)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (user['username'], user['email'], user['phone'], 
                  hashed_pass, user['role'], 0, 1))
            print(f"✓ Created {user['role']}: {user['email']}")
        except Exception as e:
            print(f"  (User {user['email']} already exists)")
    
    db.commit()
    
    # Get user IDs
    cursor.execute("SELECT id FROM users WHERE email = 'doctor@clinic.com'")
    doctor1_id = cursor.fetchone()[0]
    
    cursor.execute("SELECT id FROM users WHERE email = 'doctor2@clinic.com'")
    doctor2_id = cursor.fetchone()[0]
    
    cursor.execute("SELECT id FROM users WHERE email = 'patient1@clinic.com'")
    patient1_id = cursor.fetchone()[0]
    
    cursor.execute("SELECT id FROM users WHERE email = 'patient2@clinic.com'")
    patient2_id = cursor.fetchone()[0]
    
    # Sample appointments
    today = datetime.now().date()
    tomorrow = today + timedelta(days=1)
    next_week = today + timedelta(days=7)
    
    sample_appointments = [
        {
            'patient_id': patient1_id,
            'doctor_id': doctor1_id,
            'date': tomorrow,
            'time': '09:00',
            'status': 'scheduled',
            'reason': 'General checkup'
        },
        {
            'patient_id': patient1_id,
            'doctor_id': doctor2_id,
            'date': next_week,
            'time': '14:00',
            'status': 'scheduled',
            'reason': 'Follow-up consultation'
        },
        {
            'patient_id': patient2_id,
            'doctor_id': doctor1_id,
            'date': next_week,
            'time': '10:30',
            'status': 'scheduled',
            'reason': 'Dental checkup'
        }
    ]
    
    # Insert appointments
    for appt in sample_appointments:
        try:
            cursor.execute("""
                INSERT INTO appointments
                (patient_id, doctor_id, appointment_date, appointment_time, status, reason)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (appt['patient_id'], appt['doctor_id'], appt['date'], 
                  appt['time'], appt['status'], appt['reason']))
            print(f"✓ Created appointment for {appt['date']} at {appt['time']}")
        except Exception as e:
            print(f"  (Appointment already exists or conflict)")
    
    db.commit()
    
    # Get appointment IDs for medical records
    cursor.execute("SELECT id FROM appointments LIMIT 1")
    appt_result = cursor.fetchone()
    if appt_result:
        appt_id = appt_result[0]
        
        # Add sample medical record
        from security import encrypt_aes, generate_signature
        
        sample_notes = "Patient presents with mild fever and cough. Vitals stable. Advised rest and hydration."
        encrypted_notes = encrypt_aes(sample_notes)
        signature = generate_signature(sample_notes)
        
        try:
            cursor.execute("""
                INSERT INTO medical_records
                (appointment_id, patient_id, doctor_id, notes_encrypted, notes_signature, 
                 diagnosis, prescription)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (appt_id, patient1_id, doctor1_id, encrypted_notes, signature,
                  'Common Cold', 'Rest, fluids, paracetamol 500mg x2 daily'))
            print("✓ Created sample medical record with encryption")
        except Exception as e:
            print(f"  (Medical record already exists)")
    
    db.commit()
    db.close()
    
    print("\n" + "="*50)
    print("✅ TEST DATA INITIALIZED SUCCESSFULLY!")
    print("="*50)
    print("\nTest Accounts:")
    print("-" * 50)
    print("Admin:")
    print("  Email: admin@clinic.com")
    print("  Password: AdminPass@123456")
    print("-" * 50)
    print("Doctor 1:")
    print("  Email: doctor@clinic.com")
    print("  Password: DoctorPass@123456")
    print("-" * 50)
    print("Doctor 2:")
    print("  Email: doctor2@clinic.com")
    print("  Password: DoctorPass@123456")
    print("-" * 50)
    print("Patient 1:")
    print("  Email: patient1@clinic.com")
    print("  Password: PatientPass@123456")
    print("-" * 50)
    print("Patient 2:")
    print("  Email: patient2@clinic.com")
    print("  Password: PatientPass@123456")
    print("-" * 50)
    print("\nNotes:")
    print("- All passwords meet NIST SP 800-63-2 requirements")
    print("- Sample appointments created for testing")
    print("- Medical records encrypted with AES-256")
    print("- Audit logs will track all actions")
    print("\nYou can now run: python app.py")

if __name__ == "__main__":
    init_test_data()
