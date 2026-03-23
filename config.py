"""
SecureDoc AI - Configuration Module
Academic Project: Embedded Systems + AI/ML + Cryptography
"""

import os
from datetime import timedelta

class Config:
    """Base configuration"""
    
    # Flask
    SECRET_KEY = os.environ.get('SECRET_KEY') or 'dev-secret-key-change-in-production'
    FLASK_ENV = os.environ.get('FLASK_ENV') or 'development'
    DEBUG = FLASK_ENV == 'development'
    
    # Project Root
    BASE_DIR = os.path.abspath(os.path.dirname(__file__))
    
    # Database
    DATABASE_PATH = os.path.join(BASE_DIR, 'database', 'securedoc.db')
    SQLALCHEMY_DATABASE_URI = f'sqlite:///{DATABASE_PATH}'
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    
    # Upload Configuration
    UPLOAD_FOLDER = os.path.join(BASE_DIR, 'uploads')
    PROCESSED_FOLDER = os.path.join(BASE_DIR, 'processed')
    MAX_CONTENT_LENGTH = 50 * 1024 * 1024  # 50MB max file size
    ALLOWED_EXTENSIONS = {'pdf', 'png', 'jpg', 'jpeg', 'tiff'}
    
    # Session
    PERMANENT_SESSION_LIFETIME = timedelta(hours=8)
    SESSION_COOKIE_SECURE = False  # Set True in production with HTTPS
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = 'Lax'
    
    # Ollama Configuration (Raspberry Pi 5 Optimized)
    OLLAMA_HOST = os.environ.get('OLLAMA_HOST') or 'http://localhost:11434'
    OLLAMA_MODEL = 'llama3.2:1b'  # 1B model for 4GB RAM
    OLLAMA_TIMEOUT = 300  # 5 minutes
    
    # OCR Configuration
    TESSERACT_CMD = '/usr/bin/tesseract'  # Default Pi OS path
    OCR_LANG = 'eng'
    OCR_CONFIG = '--oem 3 --psm 6'  # LSTM OCR Engine, Assume uniform block of text
    
    # Encryption Configuration (Future-Ready)
    ENCRYPTION_TIERS = {
        1: {
            'name': 'Basic PIN Protection',
            'iterations': 100000,
            'pin_length': 4,
            'description': 'Simple 4-digit PIN'
        },
        2: {
            'name': 'Enhanced Security',
            'iterations': 300000,
            'pin_length': 6,
            'description': '6-digit PIN with higher key derivation'
        },
        3: {
            'name': 'Maximum Security',
            'iterations': 600000,
            'pin_length': 8,
            'description': '8-digit PIN with maximum iterations'
        }
    }
    DEFAULT_TIER = 1
    
    # PII Detection Configuration
    PII_TYPES = [
        'AADHAAR',
        'PAN',
        'PHONE',
        'EMAIL',
        'NAME',
        'ADDRESS',
        'DATE_OF_BIRTH',
        'UHID',
        'IFSC',
        'BANK_ACCOUNT',
        'MEDICAL_CONDITION',
        'MEDICATION'
    ]
    
    # Redaction Levels
    REDACTION_LEVELS = {
        'full': 'Full Redaction',
        'last_4': 'Show Last 4',
        'first_2': 'Show First 2',
        'none': "Don't Redact"
    }
    
    # Share Link Configuration
    SHARE_LINK_LENGTH = 32  # URL-safe token length
    SHARE_EXPIRY_OPTIONS = {
        '24h': timedelta(hours=24),
        '48h': timedelta(hours=48),
        '7d': timedelta(days=7),
        'never': None
    }
    
    # User Roles & Permissions
    ROLES = {
        'admin': {
            'upload': True,
            'edit': True,
            'dashboard': True,
            'share': True,
            'admin_panel': True
        },
        'reception': {
            'upload': True,
            'edit': True,
            'dashboard': False,
            'share': True,
            'admin_panel': False
        },
        'doctor': {
            'upload': False,
            'edit': False,
            'dashboard': True,
            'share': False,
            'admin_panel': False
        }
    }
    
    # Raspberry Pi Optimization
    PI_OPTIMIZATION = {
        'max_workers': 2,  # Limit concurrent processing
        'chunk_size': 1024 * 1024,  # 1MB chunks for file processing
        'cache_size': 100,  # LRU cache size
        'gc_threshold': (700, 10, 10)  # Garbage collection tuning
    }
    
    # Logging
    LOG_FILE = os.path.join(BASE_DIR, 'securedoc.log')
    LOG_LEVEL = 'DEBUG' if DEBUG else 'INFO'
    LOG_FORMAT = '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    
    @staticmethod
    def init_app(app):
        """Initialize application with configuration"""
        # Create required directories
        os.makedirs(Config.UPLOAD_FOLDER, exist_ok=True)
        os.makedirs(Config.PROCESSED_FOLDER, exist_ok=True)
        os.makedirs(os.path.dirname(Config.DATABASE_PATH), exist_ok=True)
        
        # Configure Tesseract
        try:
            import pytesseract
            if os.path.exists(Config.TESSERACT_CMD):
                pytesseract.pytesseract.tesseract_cmd = Config.TESSERACT_CMD
        except ImportError:
            pass
        
        # Set garbage collection thresholds for Pi
        import gc
        gc.set_threshold(*Config.PI_OPTIMIZATION['gc_threshold'])


class DevelopmentConfig(Config):
    """Development configuration"""
    DEBUG = True
    TESTING = False


class ProductionConfig(Config):
    """Production configuration for Raspberry Pi deployment"""
    DEBUG = False
    TESTING = False
    SESSION_COOKIE_SECURE = True
    
    # Override with environment variables
    SECRET_KEY = os.environ.get('SECRET_KEY') or os.urandom(32).hex()


class TestingConfig(Config):
    """Testing configuration"""
    TESTING = True
    DEBUG = True
    DATABASE_PATH = ':memory:'
    SQLALCHEMY_DATABASE_URI = 'sqlite:///:memory:'


# Configuration dictionary
config = {
    'development': DevelopmentConfig,
    'production': ProductionConfig,
    'testing': TestingConfig,
    'default': DevelopmentConfig
}


def get_config():
    """Get configuration based on environment"""
    env = os.environ.get('FLASK_ENV', 'development')
    return config.get(env, config['default'])