"""
Clinic Appointment Booking System - Main Flask Application
Implements secure appointment booking with:
- Multi-factor authentication (Password + OTP)
- Role-based access control (RBAC)
- AES encryption for sensitive data
- Password hashing with salt
- Digital signatures for integrity
- Base64 & QR code encoding(which I didnt use actively in this project)
"""

from flask import Flask, render_template, request, redirect, session, jsonify
from functools import wraps
import os
import random
import smtplib
import secrets
from email.mime.text import MIMEText
from datetime import datetime, timedelta

from database import get_db, init_db
from security import (
    hash_password, verify_password, hash_otp, verify_otp as verify_otp_token,
    encrypt_aes, decrypt_aes, generate_signature, verify_signature,
    encode_base64, decode_base64, generate_appointment_qr,
    is_strong_password, sanitize_input
)
from authorization import (
    check_permission, require_auth, require_role, require_permission,
    get_access_control_matrix, is_owner_or_admin
)

# ==================== APP SETUP ====================

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)  # Generate secure secret key

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "database.db")

# Initialize database on startup
if not os.path.exists(DB_PATH):
    init_db()

# ==================== EMAIL CONFIGURATION ====================

def send_otp_email(receiver_email: str, otp: str) -> bool:
    """
    Send OTP via email
    
    Args:
        receiver_email: Recipient email
        otp: One-time password
    
    Returns:
        True if sent successfully
    """
    try:
        sender_email = "the_mail_from_which_otp_should_be_sent@gmail.com"
        sender_password = "16 bit password from gmail"  # Use app-specific password

        msg = MIMEText(f"""
        Your OTP for Clinic Login is: {otp}
        
        This OTP is valid for 10 minutes.
        Do not share this OTP with anyone.
        """)
        msg["Subject"] = "Clinic Login OTP"
        msg["From"] = sender_email
        msg["To"] = receiver_email

        with smtplib.SMTP_SSL("smtp.gmail.com", 465) as server:
            server.login(sender_email, sender_password)
            server.send_message(msg)
        
        return True
    except Exception as e:
        print(f"Email sending failed: {str(e)}")
        return False

# ==================== AUTHENTICATION ROUTES ====================

@app.route("/", methods=["GET", "POST"])
def login():
    """
    Single-factor authentication: Username/Password login
    Checks credentials against hashed passwords
    """
    if request.method == "POST":
        email = sanitize_input(request.form.get("email", ""))
        password = request.form.get("password", "")

        if not email or not password:
            return render_template("login.html", message="Missing credentials")

        db = get_db()
        cursor = db.cursor()
        cursor.execute("""
            SELECT id, username, password_hash, role, mfa_enabled
            FROM users WHERE email=? AND is_active=1
        """, (email,))
        user = cursor.fetchone()
        db.close()

        if user and verify_password(password, user[2]):
            # Login successful
            session['user_id'] = user[0]
            session['username'] = user[1]
            session['email'] = email
            session['role'] = user[3]
            
            # Log the login attempt
            log_audit("login", "authentication", user[0], "Successful login")
            
            # Check if MFA is enabled
            if user[4] == 1:  # MFA enabled
                # Generate and send OTP
                otp = str(random.randint(100000, 999999))
                otp_hash, salt = hash_otp(otp)
                
                # Store OTP in database
                db = get_db()
                cursor = db.cursor()
                cursor.execute("""
                    DELETE FROM otp_tokens WHERE user_id=? AND is_used=0
                """, (user[0],))
                
                cursor.execute("""
                    INSERT INTO otp_tokens (user_id, otp_hash, salt, expires_at)
                    VALUES (?, ?, ?, datetime('now', '+10 minutes'))
                """, (user[0], otp_hash, salt))
                db.commit()
                db.close()
                
                # Send OTP email
                send_otp_email(email, otp)
                
                return redirect("/verify-otp")
            else:
                # MFA disabled, redirect to dashboard
                return redirect(f"/{user[3]}-dashboard")
        else:
            log_audit("login_failed", "authentication", None, f"Failed login attempt for email: {email}")
            return render_template("login.html", message="Invalid email or password")

    return render_template("login.html")

@app.route("/verify-otp", methods=["GET", "POST"])
def verify_otp():
    """
    Multi-factor authentication: OTP verification
    Verifies OTP sent via email against stored hash
    """
    if 'user_id' not in session:
        return redirect("/")

    if request.method == "POST":
        otp_entered = sanitize_input(request.form.get("otp", "")).strip()
        
        db = get_db()
        cursor = db.cursor()
        cursor.execute("""
            SELECT otp_hash, salt FROM otp_tokens 
            WHERE user_id=? AND is_used=0 AND expires_at > datetime('now')
            ORDER BY created_at DESC LIMIT 1
        """, (session['user_id'],))
        otp_record = cursor.fetchone()
        db.close()
        
        if not otp_record:
            return render_template("otp.html", message="OTP expired or invalid")
        
        # Verify OTP using salt from database
        otp_hash = otp_record[0]
        salt = otp_record[1]
        if verify_otp_token(otp_entered, otp_hash, salt):
            # Mark OTP as used
            db = get_db()
            cursor = db.cursor()
            cursor.execute("""
                UPDATE otp_tokens SET is_used=1 WHERE user_id=?
            """, (session['user_id'],))
            db.commit()
            db.close()
            
            log_audit("otp_verified", "authentication", session['user_id'], "MFA successful")
            return redirect(f"/{session['role']}-dashboard")
        else:
            return render_template("otp.html", message="Invalid OTP")

    return render_template("otp.html")

@app.route("/register", methods=["GET", "POST"])
def register():
    """
    User registration with password validation
    Implements NIST SP 800-63-2 password requirements
    """
    message = ""

    if request.method == "POST":
        username = sanitize_input(request.form.get("username", ""))
        email = sanitize_input(request.form.get("email", ""))
        phone = sanitize_input(request.form.get("phone", ""))
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")
        role = sanitize_input(request.form.get("role", "patient"))

        # Validate inputs
        if not all([username, email, phone, password, confirm_password]):
            message = "All fields are required"
        elif password != confirm_password:
            message = "Passwords do not match"
        else:
            # Check password strength
            is_strong, strength_message = is_strong_password(password)
            if not is_strong:
                message = strength_message
            else:
                # Hash password with salt
                hashed_password = hash_password(password)
                mfa_enabled = 1 if request.form.get("mfa") else 0  # MFA disabled by default

                try:
                    db = get_db()
                    cursor = db.cursor()
                    cursor.execute("""
                        INSERT INTO users
                        (username, email, phone, password_hash, role, mfa_enabled)
                        VALUES (?, ?, ?, ?, ?, ?)
                    """, (username, email, phone, hashed_password, role, mfa_enabled))
                    db.commit()
                    user_id = cursor.lastrowid
                    db.close()
                    
                    log_audit("user_registered", "users", user_id, f"New user registered: {role}")
                    message = "Registration successful! Please login."
                except Exception as e:
                    message = "Email already exists or invalid input"

    return render_template("register.html", message=message)

@app.route("/logout")
def logout():
    """Logout user and clear session"""
    user_id = session.get('user_id')
    log_audit("logout", "authentication", user_id, "User logged out")
    session.clear()
    return redirect("/")

@app.route("/settings")
@require_auth
def settings():
    """User settings page"""
    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT username, email, mfa_enabled FROM users WHERE id=?", (session['user_id'],))
    user = dict(cursor.fetchone())
    db.close()
    return render_template("settings.html", user=user)

@app.route("/toggle-mfa", methods=["POST"])
@require_auth
def toggle_mfa():
    """Toggle MFA for user"""
    mfa_enabled = request.form.get("mfa_enabled") == "1"
    
    db = get_db()
    cursor = db.cursor()
    cursor.execute(
        "UPDATE users SET mfa_enabled=? WHERE id=?",
        (1 if mfa_enabled else 0, session['user_id'])
    )
    db.commit()
    db.close()
    
    return redirect("/settings")

# ==================== PATIENT ROUTES ====================

@app.route("/patient-dashboard")
@require_auth
@require_role('patient')
def patient_dashboard():
    """Patient dashboard"""
    db = get_db()
    cursor = db.cursor()
    
    # Get available doctors
    cursor.execute("""
        SELECT id, username, email FROM users WHERE role='doctor' AND is_active=1
    """)
    doctors = [dict(row) for row in cursor.fetchall()]
    
    # Get user's appointments
    cursor.execute("""
        SELECT a.id, u.username, a.appointment_date, a.appointment_time, a.status
        FROM appointments a
        JOIN users u ON a.doctor_id = u.id
        WHERE a.patient_id = ?
        ORDER BY a.appointment_date DESC
    """, (session['user_id'],))
    appointments = [dict(row) for row in cursor.fetchall()]
    
    db.close()
    
    return render_template("patient-dashboard.html", doctors=doctors, appointments=appointments)

@app.route("/book-appointment", methods=["POST"])
@require_auth
@require_role('patient')
def book_appointment():
    """Book an appointment"""
    if not check_permission(session['user_id'], 'appointments', 'create'):
        return jsonify({"error": "Permission denied"}), 403
    
    doctor_id = request.form.get("doctor_id")
    appointment_date = sanitize_input(request.form.get("appointment_date", ""))
    appointment_time = sanitize_input(request.form.get("appointment_time", ""))
    reason = sanitize_input(request.form.get("reason", ""))
    
    if not all([doctor_id, appointment_date, appointment_time]):
        return jsonify({"error": "Missing required fields"}), 400
    
    try:
        db = get_db()
        cursor = db.cursor()
        
        # Check if slot is available
        cursor.execute("""
            SELECT id FROM appointments 
            WHERE doctor_id=? AND appointment_date=? AND appointment_time=?
            AND status != 'cancelled'
        """, (doctor_id, appointment_date, appointment_time))
        
        if cursor.fetchone():
            return jsonify({"error": "Slot already booked"}), 409
        
        # Insert appointment
        cursor.execute("""
            INSERT INTO appointments
            (patient_id, doctor_id, appointment_date, appointment_time, reason)
            VALUES (?, ?, ?, ?, ?)
        """, (session['user_id'], doctor_id, appointment_date, appointment_time, reason))
        
        appointment_id = cursor.lastrowid
        db.commit()
        db.close()
        
        log_audit("appointment_booked", "appointments", session['user_id'], 
                 f"Booked appointment {appointment_id}")
        
        return jsonify({
            "success": True,
            "appointment_id": appointment_id,
            "message": "Appointment booked successfully"
        }), 201
    
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/view-medical-records")
@require_auth
@require_role('patient')
def view_medical_records():
    """View own medical records"""
    if not check_permission(session['user_id'], 'medical_records', 'view_own'):
        return "Access Denied", 403
    
    db = get_db()
    cursor = db.cursor()
    
    cursor.execute("""
        SELECT mr.id, a.appointment_date, u.username as doctor_name, 
               mr.notes_encrypted, mr.diagnosis, mr.prescription, mr.created_at
        FROM medical_records mr
        JOIN appointments a ON mr.appointment_id = a.id
        JOIN users u ON mr.doctor_id = u.id
        WHERE mr.patient_id = ?
        ORDER BY mr.created_at DESC
    """, (session['user_id'],))
    
    records = cursor.fetchall()
    db.close()
    
    # Decrypt notes
    decrypted_records = []
    for record in records:
        try:
            decrypted_notes = decrypt_aes(record[3]) if record[3] else ""
            decrypted_records.append({
                'id': record[0],
                'date': record[1],
                'doctor': record[2],
                'notes': decrypted_notes,
                'diagnosis': record[4],
                'prescription': record[5],
                'created': record[6]
            })
        except:
            pass
    
    return render_template("medical-records.html", records=decrypted_records)

# ==================== DOCTOR ROUTES ====================

@app.route("/doctor-dashboard")
@require_auth
@require_role('doctor')
def doctor_dashboard():
    """Doctor dashboard"""
    db = get_db()
    cursor = db.cursor()
    
    # Get doctor's appointments
    cursor.execute("""
        SELECT a.id, u.username, a.appointment_date, a.appointment_time, 
               a.status, a.reason
        FROM appointments a
        JOIN users u ON a.patient_id = u.id
        WHERE a.doctor_id = ? AND a.status != 'cancelled'
        ORDER BY a.appointment_date ASC
    """, (session['user_id'],))
    appointments = cursor.fetchall()
    
    db.close()
    
    return render_template("doctor-dashboard.html", appointments=appointments)

@app.route("/update-appointment-status", methods=["POST"])
@require_auth
@require_role('doctor')
def update_appointment_status():
    """Update appointment status"""
    if not check_permission(session['user_id'], 'appointments', 'update_status'):
        return jsonify({"error": "Permission denied"}), 403
    
    appointment_id = request.form.get("appointment_id")
    new_status = sanitize_input(request.form.get("status", ""))
    
    if new_status not in ['scheduled', 'completed', 'cancelled']:
        return jsonify({"error": "Invalid status"}), 400
    
    db = get_db()
    cursor = db.cursor()
    
    # Verify appointment belongs to this doctor
    cursor.execute("""
        SELECT id FROM appointments WHERE id=? AND doctor_id=?
    """, (appointment_id, session['user_id']))
    
    if not cursor.fetchone():
        db.close()
        return jsonify({"error": "Appointment not found"}), 404
    
    cursor.execute("""
        UPDATE appointments SET status=? WHERE id=?
    """, (new_status, appointment_id))
    
    db.commit()
    db.close()
    
    log_audit("appointment_updated", "appointments", session['user_id'],
             f"Updated appointment {appointment_id} to {new_status}")
    
    return jsonify({"success": True, "message": "Status updated"}), 200

@app.route("/add-medical-notes", methods=["POST"])
@require_auth
@require_role('doctor')
def add_medical_notes():
    """Add encrypted medical notes to patient record"""
    if not check_permission(session['user_id'], 'medical_records', 'create'):
        return jsonify({"error": "Permission denied"}), 403
    
    appointment_id = request.form.get("appointment_id")
    notes = request.form.get("notes", "")
    diagnosis = sanitize_input(request.form.get("diagnosis", ""))
    prescription = sanitize_input(request.form.get("prescription", ""))
    
    if not appointment_id or not notes:
        return jsonify({"error": "Missing required fields"}), 400
    
    try:
        # Encrypt medical notes
        encrypted_notes = encrypt_aes(notes)
        notes_signature = generate_signature(notes)
        
        db = get_db()
        cursor = db.cursor()
        
        # Get appointment details
        cursor.execute("""
            SELECT patient_id FROM appointments WHERE id=? AND doctor_id=?
        """, (appointment_id, session['user_id']))
        
        result = cursor.fetchone()
        if not result:
            db.close()
            return jsonify({"error": "Appointment not found"}), 404
        
        patient_id = result[0]
        
        # Insert medical record
        cursor.execute("""
            INSERT INTO medical_records
            (appointment_id, patient_id, doctor_id, notes_encrypted, notes_signature,
             diagnosis, prescription)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (appointment_id, patient_id, session['user_id'], encrypted_notes,
              notes_signature, diagnosis, prescription))
        
        record_id = cursor.lastrowid
        db.commit()
        db.close()
        
        log_audit("medical_record_created", "medical_records", session['user_id'],
                 f"Created medical record {record_id} for appointment {appointment_id}")
        
        return jsonify({
            "success": True,
            "record_id": record_id,
            "message": "Medical notes added successfully"
        }), 201
    
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ==================== ADMIN ROUTES ====================

@app.route("/admin-dashboard")
@require_auth
@require_role('admin')
def admin_dashboard():
    """Admin dashboard with all appointments and users"""
    db = get_db()
    cursor = db.cursor()
    
    # Get all appointments
    cursor.execute("""
        SELECT a.id, u1.username as patient, u2.username as doctor,
               a.appointment_date, a.appointment_time, a.status
        FROM appointments a
        JOIN users u1 ON a.patient_id = u1.id
        JOIN users u2 ON a.doctor_id = u2.id
        ORDER BY a.appointment_date DESC
    """)
    appointments = [dict(row) for row in cursor.fetchall()]
    
    # Get all users
    cursor.execute("""
        SELECT id, username, email, role, is_active FROM users
    """)
    users = [dict(row) for row in cursor.fetchall()]
    
    db.close()
    
    return render_template("admin-dashboard.html", 
                         appointments=appointments, users=users)

@app.route("/manage-user", methods=["POST"])
@require_auth
@require_role('admin')
def manage_user():
    """Create, update, or deactivate user (Admin only)"""
    if not check_permission(session['user_id'], 'users', 'update'):
        return jsonify({"error": "Permission denied"}), 403
    
    action = request.form.get("action")
    
    if action == "create":
        username = sanitize_input(request.form.get("username", ""))
        email = sanitize_input(request.form.get("email", ""))
        role = sanitize_input(request.form.get("role", ""))
        password = request.form.get("password", "")
        
        if not password:
            password = secrets.token_urlsafe(12)
        
        try:
            hashed_password = hash_password(password)
            db = get_db()
            cursor = db.cursor()
            cursor.execute("""
                INSERT INTO users (username, email, password_hash, role)
                VALUES (?, ?, ?, ?)
            """, (username, email, hashed_password, role))
            db.commit()
            user_id = cursor.lastrowid
            db.close()
            
            log_audit("user_created", "users", session['user_id'],
                     f"Created user {user_id} with role {role}")
            
            return jsonify({"success": True, "user_id": user_id}), 201
        except Exception as e:
            return jsonify({"error": str(e)}), 500
    
    elif action == "deactivate":
        user_id = request.form.get("user_id")
        
        db = get_db()
        cursor = db.cursor()
        cursor.execute("""
            UPDATE users SET is_active=0 WHERE id=?
        """, (user_id,))
        db.commit()
        db.close()
        
        log_audit("user_deactivated", "users", session['user_id'],
                 f"Deactivated user {user_id}")
        
        return jsonify({"success": True}), 200
    
    return jsonify({"error": "Invalid action"}), 400

# ==================== SECURITY & AUDIT ROUTES ====================

def log_audit(action: str, resource: str, user_id: int, details: str):
    """Log security events to audit trail"""
    try:
        db = get_db()
        cursor = db.cursor()
        cursor.execute("""
            INSERT INTO audit_logs (user_id, action, resource, details)
            VALUES (?, ?, ?, ?)
        """, (user_id, action, resource, details))
        db.commit()
        db.close()
    except:
        pass  # Don't fail if audit logging fails

# ==================== MEDICAL RECORDS ACCESS ====================

@app.route("/appointment-details/<int:appointment_id>")
@require_auth
def appointment_details(appointment_id):
    """Get appointment details with medical records"""
    db = get_db()
    cursor = db.cursor()
    
    # Get appointment info
    cursor.execute("""
        SELECT a.id, a.patient_id, a.doctor_id, u1.username as patient_name,
               u2.username as doctor_name, a.appointment_date, a.appointment_time, a.status
        FROM appointments a
        JOIN users u1 ON a.patient_id = u1.id
        JOIN users u2 ON a.doctor_id = u2.id
        WHERE a.id = ?
    """, (appointment_id,))
    
    appt = cursor.fetchone()
    
    if not appt:
        db.close()
        return jsonify({"error": "Appointment not found"}), 404
    
    # Check access control
    user_id = session['user_id']
    user_role = session['role']
    
    # Admin can see all, doctor/patient can only see their own
    if user_role == 'doctor' and appt[2] != user_id:  # doctor_id check
        db.close()
        return jsonify({"error": "You can only view your own appointments"}), 403
    elif user_role == 'patient' and appt[1] != user_id:  # patient_id check
        db.close()
        return jsonify({"error": "You can only view your own appointments"}), 403
    
    # Get medical records for this appointment
    cursor.execute("""
        SELECT mr.diagnosis, mr.prescription, mr.notes_encrypted, mr.created_at
        FROM medical_records mr
        WHERE mr.appointment_id = ?
    """, (appointment_id,))
    
    medical_record = cursor.fetchone()
    db.close()
    
    # Decrypt notes if exists
    diagnosis = medical_record[0] if medical_record else ""
    prescription = medical_record[1] if medical_record else ""
    created_at = medical_record[3] if medical_record else ""
    
    notes = ""
    if medical_record and medical_record[2]:
        try:
            notes = decrypt_aes(medical_record[2])
        except:
            notes = "[Encrypted notes - decryption error]"
    
    return jsonify({
        "appointment_id": appt[0],
        "patient_name": appt[3],
        "doctor_name": appt[4],
        "date": appt[5],
        "time": appt[6],
        "status": appt[7],
        "diagnosis": diagnosis,
        "prescription": prescription,
        "notes": notes,
        "record_date": created_at
    })

# ==================== ERROR HANDLERS ====================

@app.errorhandler(401)
def unauthorized(error):
    return render_template("error.html", 
                         error="Unauthorized - Please login"), 401

@app.errorhandler(403)
def forbidden(error):
    return render_template("error.html",
                         error="Forbidden - You don't have permission to access this resource"), 403

@app.errorhandler(404)
def not_found(error):
    return render_template("error.html",
                         error="Page not found"), 404

# ==================== RUN APPLICATION ====================

if __name__ == "__main__":
    app.run(debug=True, host='localhost', port=5000)
