"""
Security utilities for encryption, hashing, encoding, and digital signatures
"""
import os
import hmac
import hashlib
import base64
import secrets
import qrcode
from io import BytesIO
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
try:
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    PBKDF2 = PBKDF2HMAC
except ImportError:
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2
from cryptography.hazmat.backends import default_backend
from werkzeug.security import generate_password_hash, check_password_hash

# Generate encryption key (store this securely in production)
ENCRYPTION_KEY = b"rRdhhMK-Y_Zrxd0loz4RE5_n6-dEOFB00r0Stj-vg_4="
cipher_suite = Fernet(ENCRYPTION_KEY)

# HMAC key for digital signatures
HMAC_KEY = secrets.token_bytes(32)

# ==================== ENCRYPTION ====================

def encrypt_aes(plaintext: str) -> str:
    """
    Encrypt data using AES (Fernet symmetric encryption)
    
    Args:
        plaintext: Data to encrypt
    
    Returns:
        Base64 encoded encrypted data
    """
    if isinstance(plaintext, str):
        plaintext = plaintext.encode()
    encrypted = cipher_suite.encrypt(plaintext)
    return base64.b64encode(encrypted).decode()

def decrypt_aes(ciphertext: str) -> str:
    """
    Decrypt AES encrypted data
    
    Args:
        ciphertext: Base64 encoded encrypted data
    
    Returns:
        Decrypted plaintext
    """
    try:
        ciphertext_bytes = base64.b64decode(ciphertext.encode())
        decrypted = cipher_suite.decrypt(ciphertext_bytes)
        return decrypted.decode()
    except Exception as e:
        raise ValueError(f"Decryption failed: {str(e)}")

# ==================== HASHING & SALTING ====================

def hash_password(password: str) -> str:
    """
    Hash password with salt using werkzeug
    NIST SP 800-63-2 compliant
    
    Args:
        password: Plain text password
    
    Returns:
        Password hash with salt
    """
    return generate_password_hash(password, method='pbkdf2:sha256')

def verify_password(password: str, password_hash: str) -> bool:
    """
    Verify password against hash
    
    Args:
        password: Plain text password to verify
        password_hash: Stored hash
    
    Returns:
        True if password matches, False otherwise
    """
    return check_password_hash(password_hash, password)

def hash_otp(otp: str, salt: str = None) -> tuple:
    """
    Hash OTP with salt for secure storage
    
    Args:
        otp: OTP value to hash
        salt: Optional salt value
    
    Returns:
        Tuple of (hashed_otp, salt)
    """
    if salt is None:
        salt = secrets.token_hex(16)
    
    otp_hash = hashlib.pbkdf2_hmac(
        'sha256',
        otp.encode(),
        salt.encode(),
        100000
    )
    return base64.b64encode(otp_hash).decode(), salt

def verify_otp(otp: str, otp_hash: str, salt: str) -> bool:
    """
    Verify OTP against hash
    
    Args:
        otp: OTP to verify
        otp_hash: Stored hash
        salt: Salt used during hashing
    
    Returns:
        True if OTP matches, False otherwise
    """
    hashed, _ = hash_otp(otp, salt)
    return hmac.compare_digest(hashed, otp_hash)

# ==================== DIGITAL SIGNATURES ====================

def generate_signature(data: str) -> str:
    """
    Generate digital signature using HMAC-SHA256
    
    Args:
        data: Data to sign
    
    Returns:
        Base64 encoded signature
    """
    if isinstance(data, str):
        data = data.encode()
    
    signature = hmac.new(HMAC_KEY, data, hashlib.sha256).digest()
    return base64.b64encode(signature).decode()

def verify_signature(data: str, signature: str) -> bool:
    """
    Verify digital signature
    
    Args:
        data: Original data
        signature: Signature to verify
    
    Returns:
        True if signature is valid, False otherwise
    """
    if isinstance(data, str):
        data = data.encode()
    
    try:
        signature_bytes = base64.b64decode(signature.encode())
        expected_signature = hmac.new(HMAC_KEY, data, hashlib.sha256).digest()
        return hmac.compare_digest(signature_bytes, expected_signature)
    except Exception:
        return False

def sign_medical_record(record_data: str) -> str:
    """
    Create signed hash of medical record for integrity verification
    
    Args:
        record_data: Medical record content
    
    Returns:
        Digital signature
    """
    return generate_signature(record_data)

# ==================== ENCODING & DECODING ====================

def encode_base64(data: str) -> str:
    """
    Encode data using Base64
    
    Args:
        data: Data to encode
    
    Returns:
        Base64 encoded string
    """
    return base64.b64encode(data.encode()).decode()

def decode_base64(data: str) -> str:
    """
    Decode Base64 encoded data
    
    Args:
        data: Base64 encoded string
    
    Returns:
        Decoded string
    """
    return base64.b64decode(data.encode()).decode()

def generate_qr_code(data: str) -> str:
    """
    Generate QR code for appointment confirmation
    
    Args:
        data: Data to encode in QR code (appointment details)
    
    Returns:
        Base64 encoded QR code image
    """
    qr = qrcode.QRCode(
        version=1,
        error_correction=qrcode.constants.ERROR_CORRECT_L,
        box_size=10,
        border=4,
    )
    qr.add_data(data)
    qr.make(fit=True)
    
    img = qr.make_image(fill_color="black", back_color="white")
    
    # Convert to base64
    buffer = BytesIO()
    img.save(buffer, format='PNG')
    img_base64 = base64.b64encode(buffer.getvalue()).decode()
    
    return img_base64

def generate_appointment_qr(appointment_id: str, patient_name: str, doctor_name: str, 
                           appointment_date: str, appointment_time: str) -> str:
    """
    Generate QR code for appointment confirmation
    
    Args:
        appointment_id: Unique appointment ID
        patient_name: Patient name
        doctor_name: Doctor name
        appointment_date: Appointment date
        appointment_time: Appointment time
    
    Returns:
        Base64 encoded QR code
    """
    appointment_data = f"""
    APPOINTMENT CONFIRMATION
    ID: {appointment_id}
    Patient: {patient_name}
    Doctor: {doctor_name}
    Date: {appointment_date}
    Time: {appointment_time}
    """.strip()
    
    return generate_qr_code(appointment_data)

# ==================== KEY EXCHANGE SIMULATION ====================

def generate_session_key() -> str:
    """
    Generate secure session key using cryptographically secure random
    Simulates key exchange mechanism
    
    Returns:
        Hex encoded 32-byte session key
    """
    return secrets.token_hex(32)

def generate_api_key() -> str:
    """
    Generate secure API key for future integrations
    
    Returns:
        Hex encoded API key
    """
    return secrets.token_hex(24)

# ==================== HELPER FUNCTIONS ====================

def is_strong_password(password: str) -> tuple:
    """
    Validate password strength against NIST guidelines
    
    Args:
        password: Password to validate
    
    Returns:
        Tuple of (is_valid, message)
    """
    if len(password) < 12:
        return False, "Password must be at least 12 characters long"
    
    if not any(c.isupper() for c in password):
        return False, "Password must contain at least one uppercase letter"
    
    if not any(c.islower() for c in password):
        return False, "Password must contain at least one lowercase letter"
    
    if not any(c.isdigit() for c in password):
        return False, "Password must contain at least one digit"
    
    if not any(c in "!@#$%^&*()-_=+[]{}|;:,.<>?" for c in password):
        return False, "Password must contain at least one special character"
    
    return True, "Password is strong"

def sanitize_input(user_input: str) -> str:
    """
    Sanitize user input to prevent injection attacks
    
    Args:
        user_input: User provided input
    
    Returns:
        Sanitized input
    """
    # Remove potentially harmful characters
    dangerous_chars = ['<', '>', '"', "'", ';', '\\', '`']
    sanitized = user_input
    for char in dangerous_chars:
        sanitized = sanitized.replace(char, '')
    return sanitized.strip()
