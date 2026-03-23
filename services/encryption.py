"""
SecureDoc AI - Encryption Service
AES-256 encryption with PBKDF2 key derivation for secure document sharing.

Academic Focus:
- Cryptography: AES-256 symmetric encryption
- Key Derivation: PBKDF2-HMAC-SHA256
- Security: Secure random generation, constant-time comparison
- Future-Ready: Multi-tier encryption architecture

Current Implementation:
- Tier 1: 4-digit PIN with 100,000 PBKDF2 iterations

Future Extensions (code ready):
- Tier 2: 6-digit PIN with 300,000 iterations
- Tier 3: 8-digit PIN with 600,000 iterations
"""

import os
import gc
import secrets
import hashlib
import logging
import base64
from typing import Tuple, Optional, Dict, Any
from dataclasses import dataclass

try:
    from cryptography.fernet import Fernet, InvalidToken
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.backends import default_backend
    CRYPTO_AVAILABLE = True
except ImportError:
    CRYPTO_AVAILABLE = False

# Configure logging
logger = logging.getLogger(__name__)


@dataclass
class EncryptionTier:
    """Configuration for an encryption tier"""
    tier_id: int
    name: str
    pin_length: int
    iterations: int
    description: str


class EncryptionService:
    """
    Encryption Service for secure document protection.
    
    Features:
    - AES-256 encryption using Fernet (symmetric)
    - PBKDF2-HMAC-SHA256 key derivation
    - Auto-generated numeric PINs
    - Salt-based unique keys per document
    - Future-ready multi-tier architecture
    
    Security Properties:
    - 256-bit encryption key
    - Random 16-byte salt per encryption
    - Configurable PBKDF2 iterations (default: 100,000)
    - Secure PIN generation using secrets module
    """
    
    # Tier configurations (future-ready)
    TIER_CONFIG = {
        1: EncryptionTier(
            tier_id=1,
            name='Basic PIN Protection',
            pin_length=4,
            iterations=100000,
            description='Simple 4-digit PIN for quick sharing'
        ),
        2: EncryptionTier(
            tier_id=2,
            name='Enhanced Security',
            pin_length=6,
            iterations=300000,
            description='6-digit PIN with higher key derivation'
        ),
        3: EncryptionTier(
            tier_id=3,
            name='Maximum Security',
            pin_length=8,
            iterations=600000,
            description='8-digit PIN with maximum iterations'
        )
    }
    
    # Salt length in bytes
    SALT_LENGTH = 16
    
    # Key length in bytes (256 bits)
    KEY_LENGTH = 32
    
    def __init__(self, tier: int = 1):
        """
        Initialize Encryption Service.
        
        Args:
            tier: Encryption tier (1, 2, or 3)
        """
        if not CRYPTO_AVAILABLE:
            raise ImportError(
                "cryptography library is required. "
                "Install with: pip install cryptography"
            )
        
        self.tier = tier
        self.config = self.TIER_CONFIG.get(tier, self.TIER_CONFIG[1])
        
        logger.info(f"Encryption Service initialized (Tier {tier}: {self.config.name})")
    
    def generate_pin(self, length: int = None) -> str:
        """
        Generate a cryptographically secure random numeric PIN.
        
        Args:
            length: PIN length (uses tier default if not specified)
            
        Returns:
            Random numeric PIN string
        """
        if length is None:
            length = self.config.pin_length
        
        # Use secrets module for cryptographic randomness
        pin = ''.join(secrets.choice('0123456789') for _ in range(length))
        
        logger.debug(f"Generated {length}-digit PIN")
        return pin
    
    def derive_key(self, pin: str, salt: bytes = None) -> Tuple[bytes, bytes]:
        """
        Derive encryption key from PIN using PBKDF2-HMAC-SHA256.
        
        Args:
            pin: User PIN
            salt: Salt bytes (generated if not provided)
            
        Returns:
            (key, salt) tuple
        """
        if salt is None:
            salt = os.urandom(self.SALT_LENGTH)
        
        # PBKDF2 key derivation
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=self.KEY_LENGTH,
            salt=salt,
            iterations=self.config.iterations,
            backend=default_backend()
        )
        
        # Derive key from PIN
        key = kdf.derive(pin.encode('utf-8'))
        
        # Convert to Fernet-compatible format (base64 URL-safe)
        fernet_key = base64.urlsafe_b64encode(key)
        
        return fernet_key, salt
    
    def encrypt_file(self, file_path: str, pin: str = None) -> Dict[str, Any]:
        """
        Encrypt a file with optional PIN protection.
        
        Args:
            file_path: Path to file to encrypt
            pin: PIN for encryption (generated if not provided)
            
        Returns:
            Dict with:
                - success: bool
                - encrypted_path: path to encrypted file
                - pin: PIN used (if generated)
                - salt: encryption salt
                - error: error message (if failed)
        """
        if not os.path.exists(file_path):
            return {'success': False, 'error': f'File not found: {file_path}'}
        
        # Generate PIN if not provided
        generated_pin = False
        if pin is None:
            pin = self.generate_pin()
            generated_pin = True
        
        try:
            # Derive key
            key, salt = self.derive_key(pin)
            
            # Create Fernet cipher
            fernet = Fernet(key)
            
            # Read file
            with open(file_path, 'rb') as f:
                data = f.read()
            
            # Encrypt
            encrypted = fernet.encrypt(data)
            
            # Create output path
            encrypted_path = file_path + '.enc'
            
            # Write encrypted file with salt prepended
            with open(encrypted_path, 'wb') as f:
                f.write(salt + encrypted)
            
            logger.info(f"File encrypted successfully: {encrypted_path}")
            
            # Clear sensitive data
            del data
            del encrypted
            gc.collect()
            
            result = {
                'success': True,
                'encrypted_path': encrypted_path,
                'salt': base64.b64encode(salt).decode('utf-8'),
                'tier': self.tier
            }
            
            if generated_pin:
                result['pin'] = pin
            
            return result
            
        except Exception as e:
            logger.error(f"Encryption failed: {e}")
            return {'success': False, 'error': str(e)}
    
    def decrypt_file(self, encrypted_path: str, pin: str, 
                     output_path: str = None) -> Dict[str, Any]:
        """
        Decrypt an encrypted file.
        
        Args:
            encrypted_path: Path to encrypted file
            pin: PIN for decryption
            output_path: Output path (default: remove .enc extension)
            
        Returns:
            Dict with success status and decrypted path or error
        """
        if not os.path.exists(encrypted_path):
            return {'success': False, 'error': f'File not found: {encrypted_path}'}
        
        try:
            # Read encrypted file
            with open(encrypted_path, 'rb') as f:
                data = f.read()
            
            # Extract salt (first 16 bytes)
            salt = data[:self.SALT_LENGTH]
            encrypted = data[self.SALT_LENGTH:]
            
            # Derive key
            key, _ = self.derive_key(pin, salt)
            
            # Create Fernet cipher
            fernet = Fernet(key)
            
            # Decrypt
            decrypted = fernet.decrypt(encrypted)
            
            # Determine output path
            if output_path is None:
                if encrypted_path.endswith('.enc'):
                    output_path = encrypted_path[:-4]
                else:
                    output_path = encrypted_path + '.dec'
            
            # Write decrypted file
            with open(output_path, 'wb') as f:
                f.write(decrypted)
            
            logger.info(f"File decrypted successfully: {output_path}")
            
            # Clear sensitive data
            del decrypted
            del data
            gc.collect()
            
            return {
                'success': True,
                'decrypted_path': output_path
            }
            
        except InvalidToken:
            logger.warning("Decryption failed: Invalid PIN")
            return {'success': False, 'error': 'Invalid PIN'}
        except Exception as e:
            logger.error(f"Decryption failed: {e}")
            return {'success': False, 'error': str(e)}
    
    def encrypt_bytes(self, data: bytes, pin: str = None) -> Dict[str, Any]:
        """
        Encrypt raw bytes.
        
        Args:
            data: Bytes to encrypt
            pin: PIN for encryption (generated if not provided)
            
        Returns:
            Dict with encrypted data, salt, and PIN
        """
        generated_pin = False
        if pin is None:
            pin = self.generate_pin()
            generated_pin = True
        
        try:
            # Derive key
            key, salt = self.derive_key(pin)
            
            # Encrypt
            fernet = Fernet(key)
            encrypted = fernet.encrypt(data)
            
            result = {
                'success': True,
                'encrypted_data': base64.b64encode(encrypted).decode('utf-8'),
                'salt': base64.b64encode(salt).decode('utf-8'),
                'tier': self.tier
            }
            
            if generated_pin:
                result['pin'] = pin
            
            return result
            
        except Exception as e:
            logger.error(f"Encryption failed: {e}")
            return {'success': False, 'error': str(e)}
    
    def decrypt_bytes(self, encrypted_data: str, pin: str, 
                      salt: str) -> Dict[str, Any]:
        """
        Decrypt encrypted bytes.
        
        Args:
            encrypted_data: Base64-encoded encrypted data
            pin: PIN for decryption
            salt: Base64-encoded salt
            
        Returns:
            Dict with decrypted data or error
        """
        try:
            # Decode
            encrypted = base64.b64decode(encrypted_data)
            salt_bytes = base64.b64decode(salt)
            
            # Derive key
            key, _ = self.derive_key(pin, salt_bytes)
            
            # Decrypt
            fernet = Fernet(key)
            decrypted = fernet.decrypt(encrypted)
            
            return {
                'success': True,
                'data': decrypted
            }
            
        except InvalidToken:
            return {'success': False, 'error': 'Invalid PIN'}
        except Exception as e:
            return {'success': False, 'error': str(e)}
    
    def hash_pin(self, pin: str) -> str:
        """
        Hash PIN for storage (verification purposes).
        Uses SHA-256 for simple verification.
        
        Args:
            pin: PIN to hash
            
        Returns:
            Hexadecimal hash string
        """
        return hashlib.sha256(pin.encode('utf-8')).hexdigest()
    
    def verify_pin(self, pin: str, pin_hash: str) -> bool:
        """
        Verify PIN against stored hash.
        Uses constant-time comparison to prevent timing attacks.
        
        Args:
            pin: PIN to verify
            pin_hash: Stored hash
            
        Returns:
            True if PIN is correct
        """
        computed_hash = self.hash_pin(pin)
        return secrets.compare_digest(computed_hash, pin_hash)
    
    def get_tier_info(self, tier: int = None) -> Dict[str, Any]:
        """
        Get information about an encryption tier.
        
        Args:
            tier: Tier number (uses current if not specified)
            
        Returns:
            Dict with tier information
        """
        if tier is None:
            tier = self.tier
        
        config = self.TIER_CONFIG.get(tier)
        if not config:
            return {'error': f'Invalid tier: {tier}'}
        
        return {
            'tier': config.tier_id,
            'name': config.name,
            'pin_length': config.pin_length,
            'iterations': config.iterations,
            'description': config.description,
            'estimated_time_ms': config.iterations // 1000  # Rough estimate
        }
    
    def change_tier(self, tier: int):
        """
        Change encryption tier.
        
        Args:
            tier: New tier number
        """
        if tier not in self.TIER_CONFIG:
            raise ValueError(f"Invalid tier: {tier}. Valid tiers: 1, 2, 3")
        
        self.tier = tier
        self.config = self.TIER_CONFIG[tier]
        logger.info(f"Encryption tier changed to {tier}: {self.config.name}")


class MultiTierEncryption(EncryptionService):
    """
    Multi-tier encryption for future use.
    Allows encrypting the same document with different security levels.
    
    Example use case:
    - Tier 1: Quick access for internal staff
    - Tier 2: Enhanced access for external partners
    - Tier 3: Maximum security for highly sensitive data
    """
    
    def encrypt_all_tiers(self, file_path: str, 
                          pins: Dict[int, str] = None) -> Dict[int, Dict]:
        """
        Encrypt file with all tiers.
        
        Args:
            file_path: Path to file
            pins: Dict mapping tier -> PIN (generated if not provided)
            
        Returns:
            Dict mapping tier -> encryption result
        """
        pins = pins or {}
        results = {}
        
        for tier in [1, 2, 3]:
            self.change_tier(tier)
            pin = pins.get(tier)
            
            # Create tier-specific output path
            base, ext = os.path.splitext(file_path)
            tier_output = f"{base}_tier{tier}{ext}"
            
            # Copy file for this tier
            import shutil
            shutil.copy(file_path, tier_output)
            
            # Encrypt
            result = self.encrypt_file(tier_output, pin)
            results[tier] = result
            
            # Clean up temporary copy
            if os.path.exists(tier_output):
                os.remove(tier_output)
        
        return results


# ========================================
# Utility Functions
# ========================================

def generate_secure_token(length: int = 32) -> str:
    """
    Generate a secure random token for share links.
    
    Args:
        length: Token length
        
    Returns:
        URL-safe random string
    """
    return secrets.token_urlsafe(length)


def generate_pin(length: int = 4) -> str:
    """
    Generate a numeric PIN.
    
    Args:
        length: PIN length
        
    Returns:
        Random numeric PIN
    """
    return EncryptionService().generate_pin(length)


def hash_for_storage(value: str) -> str:
    """
    Hash a value for secure storage.
    
    Args:
        value: Value to hash
        
    Returns:
        SHA-256 hash
    """
    return hashlib.sha256(value.encode('utf-8')).hexdigest()


def constant_time_compare(a: str, b: str) -> bool:
    """
    Constant-time string comparison to prevent timing attacks.
    
    Args:
        a: First string
        b: Second string
        
    Returns:
        True if strings are equal
    """
    return secrets.compare_digest(a, b)