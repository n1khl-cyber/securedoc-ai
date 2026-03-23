"""
SecureDoc AI - Input Validation Module
Provides validation functions for user input, files, and data.

Academic Focus:
- Security: Input sanitization, injection prevention
- Data Integrity: Format validation for PII types
- File Safety: MIME type and extension validation
"""

import re
import os
import magic  # python-magic for MIME detection
import logging
from typing import Optional, Tuple, List, Dict, Any
from werkzeug.utils import secure_filename

# Configure logging
logger = logging.getLogger(__name__)


class Validators:
    """
    Input validation utility class.
    All methods are static for easy use throughout the application.
    """
    
    # ========================================
    # File Validation
    # ========================================
    
    ALLOWED_EXTENSIONS = {'pdf', 'png', 'jpg', 'jpeg', 'tiff', 'bmp'}
    
    ALLOWED_MIME_TYPES = {
        'application/pdf',
        'image/png',
        'image/jpeg',
        'image/tiff',
        'image/bmp'
    }
    
    MAX_FILE_SIZE = 50 * 1024 * 1024  # 50MB
    
    @staticmethod
    def validate_file(file, allowed_extensions: set = None, 
                      max_size: int = None) -> Tuple[bool, str]:
        """
        Validate uploaded file.
        
        Args:
            file: Werkzeug FileStorage object
            allowed_extensions: Set of allowed extensions (default: class default)
            max_size: Maximum file size in bytes (default: 50MB)
            
        Returns:
            (is_valid: bool, error_message: str)
        """
        if not file:
            return False, "No file provided"
        
        if not file.filename:
            return False, "No filename provided"
        
        # Check extension
        extensions = allowed_extensions or Validators.ALLOWED_EXTENSIONS
        if not Validators.allowed_file(file.filename, extensions):
            return False, f"File type not allowed. Allowed: {', '.join(extensions)}"
        
        # Check file size (read content length or seek to end)
        file.seek(0, 2)  # Seek to end
        size = file.tell()
        file.seek(0)  # Reset to beginning
        
        max_allowed = max_size or Validators.MAX_FILE_SIZE
        if size > max_allowed:
            max_mb = max_allowed / (1024 * 1024)
            return False, f"File too large. Maximum size: {max_mb:.1f}MB"
        
        if size == 0:
            return False, "File is empty"
        
        # Check MIME type
        try:
            # Read first 2048 bytes for MIME detection
            header = file.read(2048)
            file.seek(0)
            
            mime = magic.from_buffer(header, mime=True)
            if mime not in Validators.ALLOWED_MIME_TYPES:
                return False, f"Invalid file type detected: {mime}"
        except Exception as e:
            logger.warning(f"MIME type detection failed: {e}")
            # Continue anyway, extension check passed
        
        return True, "File is valid"
    
    @staticmethod
    def allowed_file(filename: str, allowed_extensions: set = None) -> bool:
        """Check if file extension is allowed"""
        extensions = allowed_extensions or Validators.ALLOWED_EXTENSIONS
        return '.' in filename and \
               filename.rsplit('.', 1)[1].lower() in extensions
    
    @staticmethod
    def secure_filename_custom(filename: str) -> str:
        """
        Generate secure filename while preserving extension.
        
        Args:
            filename: Original filename
            
        Returns:
            Secure filename
        """
        # Use Werkzeug's secure_filename first
        safe_name = secure_filename(filename)
        
        # If empty after securing, generate random name
        if not safe_name:
            import uuid
            safe_name = f"file_{uuid.uuid4().hex[:8]}"
        
        return safe_name
    
    # ========================================
    # User Input Validation
    # ========================================
    
    @staticmethod
    def validate_username(username: str) -> Tuple[bool, str]:
        """
        Validate username format.
        
        Rules:
        - 3-30 characters
        - Alphanumeric + underscore only
        - Must start with letter
        """
        if not username:
            return False, "Username is required"
        
        if len(username) < 3:
            return False, "Username must be at least 3 characters"
        
        if len(username) > 30:
            return False, "Username must be at most 30 characters"
        
        if not re.match(r'^[a-zA-Z][a-zA-Z0-9_]*$', username):
            return False, "Username must start with a letter and contain only letters, numbers, and underscores"
        
        return True, "Valid"
    
    @staticmethod
    def validate_password(password: str, min_length: int = 6) -> Tuple[bool, str]:
        """
        Validate password strength.
        
        Rules:
        - Minimum length (default: 6)
        - No leading/trailing whitespace
        """
        if not password:
            return False, "Password is required"
        
        if len(password) < min_length:
            return False, f"Password must be at least {min_length} characters"
        
        if password != password.strip():
            return False, "Password cannot have leading or trailing spaces"
        
        if len(password) > 128:
            return False, "Password is too long"
        
        return True, "Valid"
    
    @staticmethod
    def validate_email(email: str) -> Tuple[bool, str]:
        """Validate email format"""
        if not email:
            return True, "Valid"  # Email is optional
        
        # Basic email regex
        pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
        
        if not re.match(pattern, email):
            return False, "Invalid email format"
        
        if len(email) > 254:
            return False, "Email is too long"
        
        return True, "Valid"
    
    @staticmethod
    def validate_role(role: str) -> Tuple[bool, str]:
        """Validate user role"""
        valid_roles = {'admin', 'reception', 'doctor'}
        
        if not role:
            return False, "Role is required"
        
        if role not in valid_roles:
            return False, f"Invalid role. Must be one of: {', '.join(valid_roles)}"
        
        return True, "Valid"
    
    # ========================================
    # PII Format Validation
    # ========================================
    
    @staticmethod
    def validate_aadhaar(value: str) -> Tuple[bool, str]:
        """
        Validate Aadhaar number format.
        
        Format: 12 digits (XXXX XXXX XXXX or XXXX-XXXX-XXXX)
        """
        # Remove spaces and hyphens
        clean = re.sub(r'[\s-]', '', value)
        
        if not clean.isdigit():
            return False, "Aadhaar must contain only digits"
        
        if len(clean) != 12:
            return False, "Aadhaar must be exactly 12 digits"
        
        # First digit cannot be 0 or 1
        if clean[0] in '01':
            return False, "Invalid Aadhaar number"
        
        return True, "Valid"
    
    @staticmethod
    def validate_pan(value: str) -> Tuple[bool, str]:
        """
        Validate PAN card format.
        
        Format: AAAAA9999A (5 letters, 4 digits, 1 letter)
        """
        value = value.upper().strip()
        
        if len(value) != 10:
            return False, "PAN must be exactly 10 characters"
        
        pattern = r'^[A-Z]{5}[0-9]{4}[A-Z]$'
        if not re.match(pattern, value):
            return False, "Invalid PAN format (expected: AAAAA9999A)"
        
        return True, "Valid"
    
    @staticmethod
    def validate_phone(value: str) -> Tuple[bool, str]:
        """
        Validate Indian phone number.
        
        Formats: +91XXXXXXXXXX, 91XXXXXXXXXX, XXXXXXXXXX
        """
        # Remove common separators
        clean = re.sub(r'[\s\-\(\)\.]', '', value)
        
        # Remove country code
        if clean.startswith('+91'):
            clean = clean[3:]
        elif clean.startswith('91') and len(clean) == 12:
            clean = clean[2:]
        
        if not clean.isdigit():
            return False, "Phone number must contain only digits"
        
        if len(clean) != 10:
            return False, "Indian phone number must be 10 digits"
        
        # First digit must be 6-9
        if clean[0] not in '6789':
            return False, "Invalid Indian phone number"
        
        return True, "Valid"
    
    @staticmethod
    def validate_ifsc(value: str) -> Tuple[bool, str]:
        """
        Validate IFSC code format.
        
        Format: AAAA0XXXXXX (4 letters, 0, 6 alphanumeric)
        """
        value = value.upper().strip()
        
        if len(value) != 11:
            return False, "IFSC must be exactly 11 characters"
        
        pattern = r'^[A-Z]{4}0[A-Z0-9]{6}$'
        if not re.match(pattern, value):
            return False, "Invalid IFSC format"
        
        return True, "Valid"
    
    @staticmethod
    def validate_pin(pin: str, expected_length: int = 4) -> Tuple[bool, str]:
        """Validate numeric PIN"""
        if not pin:
            return False, "PIN is required"
        
        if not pin.isdigit():
            return False, "PIN must contain only digits"
        
        if len(pin) != expected_length:
            return False, f"PIN must be exactly {expected_length} digits"
        
        return True, "Valid"
    
    # ========================================
    # Share Link Validation
    # ========================================
    
    @staticmethod
    def validate_expiry(expiry: str) -> Tuple[bool, str]:
        """Validate expiry option"""
        valid_options = {'24h', '48h', '7d', 'never'}
        
        if not expiry:
            return False, "Expiry option is required"
        
        if expiry not in valid_options:
            return False, f"Invalid expiry. Must be one of: {', '.join(valid_options)}"
        
        return True, "Valid"
    
    @staticmethod
    def validate_redaction_level(level: str) -> Tuple[bool, str]:
        """Validate redaction level"""
        valid_levels = {'full', 'last_4', 'first_2', 'none'}
        
        if not level:
            return False, "Redaction level is required"
        
        if level not in valid_levels:
            return False, f"Invalid level. Must be one of: {', '.join(valid_levels)}"
        
        return True, "Valid"
    
    # ========================================
    # Sanitization
    # ========================================
    
    @staticmethod
    def sanitize_string(value: str, max_length: int = 255) -> str:
        """
        Sanitize string input.
        
        - Strip whitespace
        - Remove control characters
        - Limit length
        """
        if not value:
            return ""
        
        # Remove control characters except newline and tab
        value = re.sub(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]', '', value)
        
        # Strip whitespace
        value = value.strip()
        
        # Limit length
        if len(value) > max_length:
            value = value[:max_length]
        
        return value
    
    @staticmethod
    def sanitize_html(value: str) -> str:
        """
        Remove HTML tags from string.
        For display purposes, not security (use proper escaping for that).
        """
        if not value:
            return ""
        
        # Remove HTML tags
        clean = re.sub(r'<[^>]+>', '', value)
        
        return clean.strip()
    
    @staticmethod
    def sanitize_filename_for_display(filename: str) -> str:
        """
        Sanitize filename for display while keeping it readable.
        """
        if not filename:
            return "unknown"
        
        # Remove path separators
        filename = filename.replace('/', '_').replace('\\', '_')
        
        # Remove null bytes
        filename = filename.replace('\x00', '')
        
        # Limit length
        if len(filename) > 100:
            name, ext = os.path.splitext(filename)
            filename = name[:96] + ext
        
        return filename
    
    # ========================================
    # Batch Validation
    # ========================================
    
    @staticmethod
    def validate_user_form(data: Dict[str, Any]) -> Tuple[bool, Dict[str, str]]:
        """
        Validate complete user form.
        
        Returns:
            (is_valid: bool, errors: dict of field->error message)
        """
        errors = {}
        
        # Username
        valid, msg = Validators.validate_username(data.get('username', ''))
        if not valid:
            errors['username'] = msg
        
        # Password
        valid, msg = Validators.validate_password(data.get('password', ''))
        if not valid:
            errors['password'] = msg
        
        # Role
        valid, msg = Validators.validate_role(data.get('role', ''))
        if not valid:
            errors['role'] = msg
        
        # Email (optional)
        if data.get('email'):
            valid, msg = Validators.validate_email(data.get('email'))
            if not valid:
                errors['email'] = msg
        
        return len(errors) == 0, errors
    
    @staticmethod
    def validate_pii_redaction_request(data: List[Dict]) -> Tuple[bool, str]:
        """
        Validate PII redaction request data.
        
        Expected format:
        [
            {"id": 1, "level": "full", "selected": true},
            {"id": 2, "level": "last_4", "selected": true},
            ...
        ]
        """
        if not isinstance(data, list):
            return False, "Data must be a list"
        
        for i, item in enumerate(data):
            if not isinstance(item, dict):
                return False, f"Item {i} must be a dictionary"
            
            if 'id' not in item:
                return False, f"Item {i} missing 'id' field"
            
            if not isinstance(item.get('id'), int):
                return False, f"Item {i} 'id' must be an integer"
            
            if 'level' in item:
                valid, msg = Validators.validate_redaction_level(item['level'])
                if not valid:
                    return False, f"Item {i}: {msg}"
        
        return True, "Valid"


# ========================================
# Validation Helpers
# ========================================

def validate_request_json(required_fields: List[str]) -> Tuple[bool, str, Dict]:
    """
    Validate JSON request body.
    
    Args:
        required_fields: List of required field names
        
    Returns:
        (is_valid: bool, error_message: str, data: dict)
    """
    from flask import request
    
    if not request.is_json:
        return False, "Content-Type must be application/json", {}
    
    try:
        data = request.get_json()
    except Exception as e:
        return False, f"Invalid JSON: {str(e)}", {}
    
    if not data:
        return False, "Request body is empty", {}
    
    missing = [f for f in required_fields if f not in data]
    if missing:
        return False, f"Missing required fields: {', '.join(missing)}", {}
    
    return True, "Valid", data