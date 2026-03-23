"""
SecureDoc AI - Authentication & Authorization Module
Handles user login, session management, and role-based access control.

Academic Focus:
- Cryptography: Secure password hashing with Werkzeug
- Security: Session management, CSRF protection
- Access Control: Role-based permissions (RBAC)
"""

import functools
import logging
from datetime import datetime, timedelta
from typing import Optional, Dict, List, Callable
from flask import (
    session, redirect, url_for, flash, request, 
    current_app, g, abort
)
from werkzeug.security import check_password_hash, generate_password_hash

from utils.database import get_db

# Configure logging
logger = logging.getLogger(__name__)


# Role permissions mapping
ROLE_PERMISSIONS = {
    'admin': {
        'upload': True,
        'edit': True,
        'redact': True,
        'dashboard': True,
        'share': True,
        'admin_panel': True,
        'manage_users': True,
        'view_audit': True,
        'delete_documents': True
    },
    'reception': {
        'upload': True,
        'edit': True,
        'redact': True,
        'dashboard': False,
        'share': True,
        'admin_panel': False,
        'manage_users': False,
        'view_audit': False,
        'delete_documents': False
    },
    'doctor': {
        'upload': False,
        'edit': False,
        'redact': False,
        'dashboard': True,
        'share': False,
        'admin_panel': False,
        'manage_users': False,
        'view_audit': False,
        'delete_documents': False
    }
}


class AuthManager:
    """
    Authentication and authorization manager.
    
    Features:
    - Secure password verification
    - Session-based authentication
    - Role-based access control (RBAC)
    - Audit logging for security events
    """
    
    @staticmethod
    def authenticate(username: str, password: str) -> Optional[Dict]:
        """
        Authenticate user with username and password.
        
        Args:
            username: User's username
            password: Plain text password
            
        Returns:
            User dict if authenticated, None otherwise
        """
        db = get_db()
        user = db.get_user_by_username(username)
        
        if not user:
            logger.warning(f"Login attempt for non-existent user: {username}")
            return None
        
        if not user['active']:
            logger.warning(f"Login attempt for inactive user: {username}")
            return None
        
        if not check_password_hash(user['password_hash'], password):
            logger.warning(f"Invalid password for user: {username}")
            # Log failed attempt
            db.log_audit(
                action='login_failed',
                username=username,
                details='Invalid password',
                ip_address=request.remote_addr if request else None
            )
            return None
        
        # Update last login
        db.update_last_login(user['id'])
        
        # Log successful login
        db.log_audit(
            action='login_success',
            user_id=user['id'],
            username=username,
            ip_address=request.remote_addr if request else None,
            user_agent=request.user_agent.string if request else None
        )
        
        logger.info(f"User authenticated: {username}")
        return dict(user)
    
    @staticmethod
    def login_user(user: Dict) -> bool:
        """
        Log in user by creating session.
        
        Args:
            user: User dictionary from database
            
        Returns:
            True if successful
        """
        session.clear()
        session['user_id'] = user['id']
        session['username'] = user['username']
        session['role'] = user['role']
        session['full_name'] = user.get('full_name', user['username'])
        session['logged_in_at'] = datetime.now().isoformat()
        session.permanent = True
        
        logger.info(f"Session created for user: {user['username']}")
        return True
    
    @staticmethod
    def logout_user() -> bool:
        """
        Log out current user.
        
        Returns:
            True if successful
        """
        user_id = session.get('user_id')
        username = session.get('username')
        
        if user_id:
            db = get_db()
            db.log_audit(
                action='logout',
                user_id=user_id,
                username=username,
                ip_address=request.remote_addr if request else None
            )
        
        session.clear()
        logger.info(f"User logged out: {username}")
        return True
    
    @staticmethod
    def get_current_user() -> Optional[Dict]:
        """
        Get currently logged-in user.
        
        Returns:
            User dict or None
        """
        user_id = session.get('user_id')
        if not user_id:
            return None
        
        # Check if user data is cached in g
        if hasattr(g, 'current_user') and g.current_user:
            return g.current_user
        
        # Fetch from database
        db = get_db()
        user = db.get_user_by_id(user_id)
        
        if user and user['active']:
            g.current_user = dict(user)
            return g.current_user
        
        # User not found or inactive, clear session
        session.clear()
        return None
    
    @staticmethod
    def is_logged_in() -> bool:
        """Check if user is logged in"""
        return session.get('user_id') is not None
    
    @staticmethod
    def get_user_role() -> Optional[str]:
        """Get current user's role"""
        return session.get('role')
    
    @staticmethod
    def has_permission(permission: str) -> bool:
        """
        Check if current user has specific permission.
        
        Args:
            permission: Permission name to check
            
        Returns:
            True if user has permission
        """
        role = session.get('role')
        if not role:
            return False
        
        permissions = ROLE_PERMISSIONS.get(role, {})
        return permissions.get(permission, False)
    
    @staticmethod
    def get_all_permissions() -> Dict[str, bool]:
        """Get all permissions for current user"""
        role = session.get('role')
        return ROLE_PERMISSIONS.get(role, {})
    
    @staticmethod
    def change_password(user_id: int, old_password: str, 
                        new_password: str) -> tuple:
        """
        Change user password.
        
        Args:
            user_id: User ID
            old_password: Current password
            new_password: New password
            
        Returns:
            (success: bool, message: str)
        """
        db = get_db()
        user = db.get_user_by_id(user_id)
        
        if not user:
            return False, "User not found"
        
        if not check_password_hash(user['password_hash'], old_password):
            db.log_audit(
                action='password_change_failed',
                user_id=user_id,
                details='Invalid old password',
                ip_address=request.remote_addr if request else None
            )
            return False, "Current password is incorrect"
        
        # Validate new password
        if len(new_password) < 6:
            return False, "New password must be at least 6 characters"
        
        # Update password
        db.update_user(user_id, password=new_password)
        
        db.log_audit(
            action='password_changed',
            user_id=user_id,
            ip_address=request.remote_addr if request else None
        )
        
        logger.info(f"Password changed for user ID: {user_id}")
        return True, "Password changed successfully"
    
    @staticmethod
    def create_user(username: str, password: str, role: str,
                    full_name: str = None, email: str = None,
                    created_by: int = None) -> tuple:
        """
        Create new user.
        
        Args:
            username: Unique username
            password: Plain text password
            role: User role (admin/reception/doctor)
            full_name: Optional full name
            email: Optional email
            created_by: ID of user creating this account
            
        Returns:
            (success: bool, message: str, user_id: int or None)
        """
        db = get_db()
        
        # Check if username exists
        existing = db.get_user_by_username(username)
        if existing:
            return False, "Username already exists", None
        
        # Validate role
        if role not in ROLE_PERMISSIONS:
            return False, f"Invalid role: {role}", None
        
        # Validate password
        if len(password) < 6:
            return False, "Password must be at least 6 characters", None
        
        try:
            user_id = db.create_user(
                username=username,
                password=password,
                role=role,
                full_name=full_name,
                email=email
            )
            
            db.log_audit(
                action='user_created',
                user_id=created_by,
                resource_type='user',
                resource_id=user_id,
                details=f"Created user: {username} with role: {role}",
                ip_address=request.remote_addr if request else None
            )
            
            logger.info(f"User created: {username} (ID: {user_id})")
            return True, "User created successfully", user_id
            
        except Exception as e:
            logger.error(f"Failed to create user: {e}")
            return False, f"Failed to create user: {str(e)}", None
    
    @staticmethod
    def delete_user(user_id: int, deleted_by: int = None) -> tuple:
        """
        Deactivate user (soft delete).
        
        Args:
            user_id: User ID to delete
            deleted_by: ID of user performing deletion
            
        Returns:
            (success: bool, message: str)
        """
        db = get_db()
        
        # Can't delete yourself
        if deleted_by and user_id == deleted_by:
            return False, "Cannot delete your own account"
        
        user = db.get_user_by_id(user_id)
        if not user:
            return False, "User not found"
        
        # Prevent deleting last admin
        if user['role'] == 'admin':
            admin_count = len(db.fetch_all(
                "SELECT id FROM users WHERE role = 'admin' AND active = 1"
            ))
            if admin_count <= 1:
                return False, "Cannot delete the last admin user"
        
        db.deactivate_user(user_id)
        
        db.log_audit(
            action='user_deleted',
            user_id=deleted_by,
            resource_type='user',
            resource_id=user_id,
            details=f"Deactivated user: {user['username']}",
            ip_address=request.remote_addr if request else None
        )
        
        logger.info(f"User deactivated: {user['username']} (ID: {user_id})")
        return True, "User deleted successfully"


# ========================================
# Decorators for Route Protection
# ========================================

def login_required(f: Callable) -> Callable:
    """
    Decorator to require login for a route.
    
    Usage:
        @app.route('/protected')
        @login_required
        def protected_route():
            ...
    """
    @functools.wraps(f)
    def decorated_function(*args, **kwargs):
        if not AuthManager.is_logged_in():
            flash('Please log in to access this page.', 'warning')
            return redirect(url_for('login', next=request.url))
        
        # Verify user still exists and is active
        user = AuthManager.get_current_user()
        if not user:
            flash('Your session has expired. Please log in again.', 'warning')
            return redirect(url_for('login'))
        
        return f(*args, **kwargs)
    
    return decorated_function


def role_required(*roles: str) -> Callable:
    """
    Decorator to require specific role(s) for a route.
    
    Usage:
        @app.route('/admin')
        @login_required
        @role_required('admin')
        def admin_route():
            ...
        
        @app.route('/upload')
        @login_required
        @role_required('admin', 'reception')
        def upload_route():
            ...
    """
    def decorator(f: Callable) -> Callable:
        @functools.wraps(f)
        def decorated_function(*args, **kwargs):
            user_role = AuthManager.get_user_role()
            
            if not user_role:
                flash('Please log in to access this page.', 'warning')
                return redirect(url_for('login'))
            
            if user_role not in roles:
                flash('You do not have permission to access this page.', 'danger')
                logger.warning(
                    f"Access denied: User {session.get('username')} "
                    f"(role: {user_role}) tried to access {request.path}"
                )
                # Redirect based on role
                if user_role == 'doctor':
                    return redirect(url_for('dashboard'))
                return redirect(url_for('index'))
            
            return f(*args, **kwargs)
        
        return decorated_function
    
    return decorator


def permission_required(permission: str) -> Callable:
    """
    Decorator to require specific permission for a route.
    
    Usage:
        @app.route('/manage-users')
        @login_required
        @permission_required('manage_users')
        def manage_users():
            ...
    """
    def decorator(f: Callable) -> Callable:
        @functools.wraps(f)
        def decorated_function(*args, **kwargs):
            if not AuthManager.has_permission(permission):
                flash('You do not have permission for this action.', 'danger')
                logger.warning(
                    f"Permission denied: User {session.get('username')} "
                    f"lacks '{permission}' permission for {request.path}"
                )
                abort(403)
            
            return f(*args, **kwargs)
        
        return decorated_function
    
    return decorator


def admin_required(f: Callable) -> Callable:
    """Shortcut decorator for admin-only routes"""
    @functools.wraps(f)
    @login_required
    @role_required('admin')
    def decorated_function(*args, **kwargs):
        return f(*args, **kwargs)
    
    return decorated_function


# ========================================
# Context Processors
# ========================================

def init_auth_context(app):
    """
    Initialize authentication context processors.
    Call this in app.py after creating Flask app.
    """
    @app.context_processor
    def inject_auth():
        """Inject auth-related variables into all templates"""
        return {
            'current_user': AuthManager.get_current_user(),
            'is_logged_in': AuthManager.is_logged_in(),
            'user_role': AuthManager.get_user_role(),
            'permissions': AuthManager.get_all_permissions()
        }
    
    @app.before_request
    def load_logged_in_user():
        """Load user before each request"""
        g.current_user = AuthManager.get_current_user()