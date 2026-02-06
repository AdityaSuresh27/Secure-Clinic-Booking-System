# Clinic Appointment Booking System

A secure, role-based clinic appointment management system built with Flask and SQLite. This application implements enterprise-grade security features including multi-factor authentication, AES encryption for medical records, role-based access control, and comprehensive audit logging.

## Features

### Security Features
- **Multi-Factor Authentication (MFA)**: Email-based OTP verification with 10-minute expiration
- **AES-256 Encryption**: Symmetric encryption for sensitive medical records
- **Password Security**: NIST SP 800-63-2 compliant password hashing with PBKDF2-SHA256
- **Digital Signatures**: HMAC-based signatures for data integrity verification
- **Role-Based Access Control (RBAC)**: Fine-grained permission system with access control matrix
- **Audit Logging**: Complete tracking of all security-relevant actions
- **Input Sanitisation**: SQL injection and XSS prevention
- **Session Management**: Secure Flask session handling

### Functional Features
- **User Roles**: Admin, Doctor, and Patient with distinct permissions
- **Appointment Booking**: Schedule, view, and manage appointments
- **Medical Records**: Encrypted storage and retrieval of patient medical history
- **Doctor Availability**: Manage and view doctor schedules
- **Dashboard Views**: Role-specific interfaces for each user type
- **User Management**: Admin controls for user creation and deactivation

## Technology Stack

- **Backend**: Flask 2.3.0
- **Database**: SQLite3
- **Encryption**: Cryptography library (Fernet symmetric encryption)
- **Password Hashing**: Werkzeug PBKDF2-SHA256
- **QR Code Generation**: qrcode 7.4.2, Pillow 10.0.0
- **Email**: Python smtplib for OTP delivery

## System Architecture

### Database Schema

**users**: Stores user authentication and profile information  
- id, username, email, phone, password_hash, role, mfa_enabled, is_active, created_at

**appointments**: Manages appointment bookings  
- id, patient_id, doctor_id, appointment_date, appointment_time, status, reason, created_at

**medical_records**: Encrypted patient medical data  
- id, appointment_id, patient_id, doctor_id, notes_encrypted, notes_signature, diagnosis, prescription

**doctor_availability**: Doctor schedule management  
- id, doctor_id, available_date, available_time, is_available

**otp_tokens**: OTP verification with expiration  
- id, user_id, otp_hash, salt, created_at, expires_at, is_used

**audit_logs**: Security event tracking  
- id, user_id, action, resource, resource_id, details, ip_address, created_at

**access_control_matrix**: RBAC permission definitions  
- id, role, resource, action, permission_level

### Access Control Matrix

#### Patient Permissions
- View own appointments
- Create appointments
- Cancel own appointments
- View own medical records
- View list of doctors

#### Doctor Permissions
- View assigned appointments
- Update appointment status
- Create medical records
- Update medical records
- View assigned medical records
- Manage own availability

#### Admin Permissions
- Full CRUD access to appointments
- Full access to medical records
- Full user management (create, update, delete, deactivate)
- Manage all doctor availability
- View audit logs

## Installation

### Prerequisites
- Python 3.7 or higher
- pip (Python package installer)
- Gmail account with app-specific password (for OTP emails)

### Step 1: Clone or Extract the Project

```bash
unzip clinic_app.zip
cd clinic_app
