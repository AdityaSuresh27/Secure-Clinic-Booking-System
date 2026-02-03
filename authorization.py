"""
Authorization and Access Control utilities
"""
from functools import wraps
from flask import session, abort
from database import get_db

def check_permission(user_id: int, resource: str, action: str) -> bool:
    """
    Check if user has permission to perform action on resource
    
    Args:
        user_id: User ID from session
        resource: Resource being accessed (appointments, medical_records, users, etc)
        action: Action being performed (view, create, update, delete, etc)
    
    Returns:
        True if permission granted, False otherwise
    """
    if not user_id:
        return False
    
    # Get user role
    db = get_db()
    cursor = db.cursor()
    
    cursor.execute("SELECT role FROM users WHERE id = ?", (user_id,))
    result = cursor.fetchone()
    
    if not result:
        return False
    
    user_role = result[0]
    
    # Check ACL matrix
    cursor.execute("""
        SELECT permission_level FROM access_control_matrix 
        WHERE role = ? AND resource = ? AND action = ?
    """, (user_role, resource, action))
    
    permission = cursor.fetchone()
    db.close()
    
    return permission is not None and permission[0] == 'allowed'

def require_auth(f):
    """Decorator to require user to be authenticated"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            abort(401)
        return f(*args, **kwargs)
    return decorated_function

def require_role(*allowed_roles):
    """Decorator to require specific role"""
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if 'user_id' not in session:
                abort(401)
            
            user_id = session['user_id']
            db = get_db()
            cursor = db.cursor()
            cursor.execute("SELECT role FROM users WHERE id = ?", (user_id,))
            result = cursor.fetchone()
            db.close()
            
            if not result or result[0] not in allowed_roles:
                abort(403)
            
            return f(*args, **kwargs)
        return decorated_function
    return decorator

def require_permission(resource: str, action: str):
    """Decorator to check specific permission"""
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if 'user_id' not in session:
                abort(401)
            
            user_id = session['user_id']
            
            if not check_permission(user_id, resource, action):
                abort(403)
            
            return f(*args, **kwargs)
        return decorated_function
    return decorator

def get_access_control_matrix():
    """
    Get complete access control matrix for documentation
    
    Returns:
        Dictionary representing ACL
    """
    return {
        "patient": {
            "appointments": ["view_own", "create", "cancel_own"],
            "medical_records": ["view_own"],
            "users": ["view_doctors"]
        },
        "doctor": {
            "appointments": ["view_assigned", "update_status"],
            "medical_records": ["create", "update", "view_assigned"],
            "doctor_availability": ["manage_own"]
        },
        "admin": {
            "appointments": ["view_all", "create", "update", "delete"],
            "medical_records": ["view_all", "update", "delete"],
            "users": ["view_all", "create", "update", "delete"],
            "doctor_availability": ["manage_all"]
        }
    }

class AuthorizationPolicies:
    """
    Authorization Policy Justification
    
    1. PATIENT ROLE:
       - Can only view their own appointments (privacy)
       - Can create new appointments (core functionality)
       - Can cancel their own appointments (patient control)
       - Cannot view other patients' data (confidentiality)
       - Cannot access medical records of others
    
    2. DOCTOR ROLE:
       - Can view only appointments assigned to them (efficiency)
       - Can update appointment status (workflow requirement)
       - Can create/update medical records for their patients (documentation)
       - Cannot view patient data not assigned to them (privacy)
       - Cannot manage other doctors' data
    
    3. ADMIN ROLE:
       - Full access to all appointments (supervision)
       - Can manage all users (administrative requirement)
       - Can view all medical records (audit/compliance)
       - Can manage doctor availability schedules
       - Override capabilities for emergency situations
    
    PRINCIPLE APPLIED: Role-Based Access Control (RBAC)
    This ensures least privilege access where each role only has 
    permissions necessary to perform their job function.
    """
    pass

def is_owner_or_admin(user_id: int, resource_owner_id: int, db=None) -> bool:
    """
    Check if user is owner of resource or is admin
    
    Args:
        user_id: Current user ID
        resource_owner_id: User who owns the resource
        db: Database connection (optional)
    
    Returns:
        True if user is owner or admin, False otherwise
    """
    if user_id == resource_owner_id:
        return True
    
    if db is None:
        db = get_db()
        close_db = True
    else:
        close_db = False
    
    cursor = db.cursor()
    cursor.execute("SELECT role FROM users WHERE id = ?", (user_id,))
    result = cursor.fetchone()
    
    if close_db:
        db.close()
    
    return result is not None and result[0] == 'admin'

def log_authorization_check(user_id: int, resource: str, action: str, allowed: bool):
    """
    Log authorization checks for audit trail
    
    Args:
        user_id: User performing action
        resource: Resource being accessed
        action: Action being attempted
        allowed: Whether action was allowed
    """
    db = get_db()
    cursor = db.cursor()
    cursor.execute("""
        INSERT INTO audit_logs (user_id, action, resource, details)
        VALUES (?, ?, ?, ?)
    """, (user_id, 'authorization_check', resource, 
          f'Action: {action}, Allowed: {allowed}'))
    db.commit()
    db.close()
