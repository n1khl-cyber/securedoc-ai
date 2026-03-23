"""
SecureDoc AI - QR Code Generator Service
Generates QR codes for share links with customization options.

Academic Focus:
- Data Encoding: QR code data structures
- Image Processing: Dynamic QR code generation
- Optimization: Memory-efficient generation for Raspberry Pi

Features:
- URL encoding in QR format
- Base64 output for web embedding
- Customizable size and colors
- Logo overlay support
- Error correction levels
"""

import io
import logging
import base64
from typing import Optional, Dict, Tuple, Any

try:
    import qrcode
    from qrcode.constants import ERROR_CORRECT_L, ERROR_CORRECT_M, ERROR_CORRECT_Q, ERROR_CORRECT_H
    QR_AVAILABLE = True
except ImportError:
    QR_AVAILABLE = False

try:
    from PIL import Image, ImageDraw
    PIL_AVAILABLE = True
except ImportError:
    PIL_AVAILABLE = False

# Configure logging
logger = logging.getLogger(__name__)


class QRGenerator:
    """
    QR Code Generator for share links.
    
    Features:
    - Generate QR codes from URLs
    - Output as PIL Image, file, or base64
    - Customizable appearance
    - Error correction levels
    
    Error Correction Levels:
    - L: ~7% of data can be restored
    - M: ~15% of data can be restored (default)
    - Q: ~25% of data can be restored
    - H: ~30% of data can be restored
    """
    
    # Error correction level mapping
    ERROR_LEVELS = {
        'L': ERROR_CORRECT_L if QR_AVAILABLE else 0,
        'M': ERROR_CORRECT_M if QR_AVAILABLE else 1,
        'Q': ERROR_CORRECT_Q if QR_AVAILABLE else 2,
        'H': ERROR_CORRECT_H if QR_AVAILABLE else 3
    }
    
    # Default settings
    DEFAULT_SIZE = 10  # Box size in pixels
    DEFAULT_BORDER = 2  # Border width in boxes
    DEFAULT_ERROR_CORRECTION = 'M'
    DEFAULT_FILL_COLOR = 'black'
    DEFAULT_BACK_COLOR = 'white'
    
    def __init__(self, 
                 size: int = None,
                 border: int = None,
                 error_correction: str = None):
        """
        Initialize QR Generator.
        
        Args:
            size: Box size in pixels
            border: Border width in boxes
            error_correction: Error correction level (L/M/Q/H)
        """
        if not QR_AVAILABLE:
            raise ImportError(
                "qrcode library is required. "
                "Install with: pip install qrcode[pil]"
            )
        
        self.size = size or self.DEFAULT_SIZE
        self.border = border or self.DEFAULT_BORDER
        self.error_correction = self.ERROR_LEVELS.get(
            error_correction or self.DEFAULT_ERROR_CORRECTION,
            ERROR_CORRECT_M
        )
        
        logger.info("QR Generator initialized")
    
    def generate(self, data: str,
                 fill_color: str = None,
                 back_color: str = None) -> Image.Image:
        """
        Generate QR code image.
        
        Args:
            data: Data to encode (URL, text, etc.)
            fill_color: Foreground color
            back_color: Background color
            
        Returns:
            PIL Image object
        """
        fill = fill_color or self.DEFAULT_FILL_COLOR
        back = back_color or self.DEFAULT_BACK_COLOR
        
        # Create QR code
        qr = qrcode.QRCode(
            version=1,  # Auto-size
            error_correction=self.error_correction,
            box_size=self.size,
            border=self.border
        )
        
        qr.add_data(data)
        qr.make(fit=True)
        
        # Generate image
        img = qr.make_image(fill_color=fill, back_color=back)
        
        # Convert to PIL Image if needed
        if hasattr(img, 'get_image'):
            img = img.get_image()
        elif not isinstance(img, Image.Image):
            # Convert to RGB mode
            img = img.convert('RGB')
        
        logger.debug(f"Generated QR code for data: {data[:50]}...")
        
        return img
    
    def generate_base64(self, data: str,
                        fill_color: str = None,
                        back_color: str = None,
                        format: str = 'PNG') -> str:
        """
        Generate QR code as base64-encoded string.
        
        Args:
            data: Data to encode
            fill_color: Foreground color
            back_color: Background color
            format: Image format (PNG, JPEG)
            
        Returns:
            Base64-encoded image string (data URI format)
        """
        # Generate QR image
        img = self.generate(data, fill_color, back_color)
        
        # Convert to base64
        buffer = io.BytesIO()
        img.save(buffer, format=format)
        buffer.seek(0)
        
        b64 = base64.b64encode(buffer.getvalue()).decode('utf-8')
        
        # Create data URI
        mime_type = 'image/png' if format.upper() == 'PNG' else 'image/jpeg'
        data_uri = f'data:{mime_type};base64,{b64}'
        
        # Cleanup
        img.close()
        buffer.close()
        
        return data_uri
    
    def generate_file(self, data: str,
                      output_path: str,
                      fill_color: str = None,
                      back_color: str = None) -> bool:
        """
        Generate QR code and save to file.
        
        Args:
            data: Data to encode
            output_path: Output file path
            fill_color: Foreground color
            back_color: Background color
            
        Returns:
            True if successful
        """
        try:
            img = self.generate(data, fill_color, back_color)
            
            # Determine format from extension
            ext = output_path.rsplit('.', 1)[-1].upper()
            if ext not in ('PNG', 'JPEG', 'JPG', 'BMP'):
                ext = 'PNG'
            
            img.save(output_path, ext if ext != 'JPG' else 'JPEG')
            img.close()
            
            logger.info(f"QR code saved to: {output_path}")
            return True
            
        except Exception as e:
            logger.error(f"Failed to save QR code: {e}")
            return False
    
    def generate_with_logo(self, data: str,
                           logo_path: str,
                           logo_size_ratio: float = 0.3,
                           fill_color: str = None,
                           back_color: str = None) -> Image.Image:
        """
        Generate QR code with a logo in the center.
        
        Note: Use higher error correction (H) when adding logos.
        
        Args:
            data: Data to encode
            logo_path: Path to logo image
            logo_size_ratio: Logo size as ratio of QR size (0.0-0.5)
            fill_color: Foreground color
            back_color: Background color
            
        Returns:
            PIL Image with logo overlay
        """
        # Use high error correction for logo overlay
        original_ec = self.error_correction
        self.error_correction = ERROR_CORRECT_H if QR_AVAILABLE else 3
        
        try:
            # Generate QR code
            qr_img = self.generate(data, fill_color, back_color)
            
            # Convert to RGBA
            if qr_img.mode != 'RGBA':
                qr_img = qr_img.convert('RGBA')
            
            # Load and resize logo
            logo = Image.open(logo_path)
            
            # Calculate logo size
            qr_width, qr_height = qr_img.size
            logo_size = int(min(qr_width, qr_height) * logo_size_ratio)
            
            # Resize logo
            logo = logo.resize((logo_size, logo_size), Image.Resampling.LANCZOS)
            
            # Convert logo to RGBA if needed
            if logo.mode != 'RGBA':
                logo = logo.convert('RGBA')
            
            # Calculate position (center)
            pos_x = (qr_width - logo_size) // 2
            pos_y = (qr_height - logo_size) // 2
            
            # Create white background for logo
            bg = Image.new('RGBA', (logo_size + 10, logo_size + 10), 'white')
            
            # Paste logo on background
            bg.paste(logo, (5, 5), logo)
            
            # Paste on QR code
            qr_img.paste(bg, (pos_x - 5, pos_y - 5), bg)
            
            # Cleanup
            logo.close()
            bg.close()
            
            return qr_img
            
        finally:
            # Restore original error correction
            self.error_correction = original_ec
    
    def generate_share_qr(self, share_url: str,
                          include_pin: bool = False,
                          pin: str = None) -> Dict[str, Any]:
        """
        Generate QR code for a share link with metadata.
        
        Args:
            share_url: Share URL to encode
            include_pin: Whether to include PIN hint
            pin: PIN (for display purposes only)
            
        Returns:
            Dict with QR image and metadata
        """
        # Generate QR
        qr_base64 = self.generate_base64(share_url)
        
        result = {
            'qr_code': qr_base64,
            'url': share_url,
            'size': f'{self.size}px boxes',
            'error_correction': self._get_ec_name()
        }
        
        if include_pin and pin:
            result['pin'] = pin
        
        return result
    
    def _get_ec_name(self) -> str:
        """Get human-readable error correction level name"""
        for name, level in self.ERROR_LEVELS.items():
            if level == self.error_correction:
                return name
        return 'M'
    
    @staticmethod
    def get_optimal_settings(data_length: int) -> Dict[str, Any]:
        """
        Get optimal QR settings based on data length.
        
        Args:
            data_length: Length of data to encode
            
        Returns:
            Dict with recommended settings
        """
        if data_length < 50:
            return {
                'version': 1,
                'error_correction': 'H',
                'box_size': 10,
                'description': 'Small QR with high error correction'
            }
        elif data_length < 100:
            return {
                'version': 2,
                'error_correction': 'Q',
                'box_size': 8,
                'description': 'Medium QR with good error correction'
            }
        elif data_length < 200:
            return {
                'version': 4,
                'error_correction': 'M',
                'box_size': 6,
                'description': 'Larger QR with standard error correction'
            }
        else:
            return {
                'version': 6,
                'error_correction': 'L',
                'box_size': 4,
                'description': 'Large QR with basic error correction'
            }


class QRStyler:
    """
    QR Code styling utilities for custom appearances.
    """
    
    # Preset color schemes
    PRESETS = {
        'default': {'fill': 'black', 'back': 'white'},
        'blue': {'fill': '#1e40af', 'back': 'white'},
        'green': {'fill': '#059669', 'back': 'white'},
        'dark': {'fill': '#1f2937', 'back': '#f3f4f6'},
        'healthcare': {'fill': '#0891b2', 'back': 'white'},
        'secure': {'fill': '#dc2626', 'back': '#fef2f2'}
    }
    
    @classmethod
    def get_preset(cls, name: str) -> Dict[str, str]:
        """Get color preset"""
        return cls.PRESETS.get(name, cls.PRESETS['default'])
    
    @staticmethod
    def create_rounded_qr(qr_image: Image.Image, 
                          radius: int = 10) -> Image.Image:
        """
        Create QR code with rounded corners.
        
        Args:
            qr_image: Original QR image
            radius: Corner radius
            
        Returns:
            QR image with rounded corners
        """
        # Create mask with rounded corners
        mask = Image.new('L', qr_image.size, 0)
        draw = ImageDraw.Draw(mask)
        
        w, h = qr_image.size
        draw.rounded_rectangle(
            [0, 0, w, h],
            radius=radius,
            fill=255
        )
        
        # Apply mask
        output = Image.new('RGBA', qr_image.size, (255, 255, 255, 0))
        
        if qr_image.mode != 'RGBA':
            qr_image = qr_image.convert('RGBA')
        
        output.paste(qr_image, (0, 0), mask)
        
        return output
    
    @staticmethod
    def add_border(qr_image: Image.Image,
                   border_width: int = 5,
                   border_color: str = 'black') -> Image.Image:
        """
        Add a border around QR code.
        
        Args:
            qr_image: Original QR image
            border_width: Border width in pixels
            border_color: Border color
            
        Returns:
            QR image with border
        """
        w, h = qr_image.size
        new_size = (w + 2 * border_width, h + 2 * border_width)
        
        # Create new image with border color
        bordered = Image.new('RGB', new_size, border_color)
        
        # Paste QR in center
        if qr_image.mode != 'RGB':
            qr_image = qr_image.convert('RGB')
        
        bordered.paste(qr_image, (border_width, border_width))
        
        return bordered


# ========================================
# Utility Functions
# ========================================

def generate_qr_base64(url: str) -> str:
    """
    Quick function to generate QR code as base64.
    
    Args:
        url: URL to encode
        
    Returns:
        Base64 data URI string
    """
    generator = QRGenerator()
    return generator.generate_base64(url)


def generate_share_qr(share_url: str, pin: str = None) -> Dict[str, Any]:
    """
    Generate QR code for share link.
    
    Args:
        share_url: Share URL
        pin: Optional PIN
        
    Returns:
        Dict with QR data
    """
    generator = QRGenerator()
    return generator.generate_share_qr(
        share_url,
        include_pin=pin is not None,
        pin=pin
    )