"""
SecureDoc AI - Document Redaction Service
Applies visual redaction to images and PDFs based on PII detection.

Academic Focus:
- Image Processing: OpenCV-based text redaction
- PDF Manipulation: PyPDF2 and ReportLab integration
- Memory Management: Efficient processing for Raspberry Pi
- Visual Privacy: Black box redaction with optional labels

Supported Operations:
- Image redaction (PNG, JPG, JPEG, TIFF, BMP)
- PDF redaction (with page-by-page processing)
- Text replacement with masked values
- Bounding box-based visual redaction
"""

import os
import gc
import logging
import tempfile
import shutil
from typing import Dict, List, Optional, Tuple, Any
from io import BytesIO

try:
    from PIL import Image, ImageDraw, ImageFont
    PIL_AVAILABLE = True
except ImportError:
    PIL_AVAILABLE = False

try:
    import cv2
    import numpy as np
    OPENCV_AVAILABLE = True
except ImportError:
    OPENCV_AVAILABLE = False

try:
    from pdf2image import convert_from_path
    from PyPDF2 import PdfReader, PdfWriter
    from reportlab.pdfgen import canvas
    from reportlab.lib.pagesizes import letter
    from reportlab.lib.colors import black, white
    PDF_AVAILABLE = True
except ImportError:
    PDF_AVAILABLE = False

# Configure logging
logger = logging.getLogger(__name__)


class RedactorService:
    """
    Document Redaction Service for applying visual redaction.
    
    Features:
    - Black box redaction over sensitive areas
    - Text replacement with masked values
    - Support for images and PDFs
    - Memory-efficient processing for Raspberry Pi
    
    Redaction Styles:
    - BLACKOUT: Solid black rectangle
    - BLUR: Gaussian blur over area
    - PIXELATE: Pixelation effect
    - REPLACE: Replace with masked text
    """
    
    # Redaction styles
    STYLE_BLACKOUT = 'blackout'
    STYLE_BLUR = 'blur'
    STYLE_PIXELATE = 'pixelate'
    STYLE_REPLACE = 'replace'
    
    # Default colors
    REDACT_COLOR = (0, 0, 0)  # Black
    REDACT_TEXT_COLOR = (255, 255, 255)  # White text on black
    
    # Font settings
    DEFAULT_FONT_SIZE = 12
    
    def __init__(self, style: str = None):
        """
        Initialize Redactor Service.
        
        Args:
            style: Default redaction style
        """
        self.style = style or self.STYLE_BLACKOUT
        self.temp_dir = None
        
        # Check dependencies
        if not PIL_AVAILABLE:
            raise ImportError("Pillow is required. Install with: pip install Pillow")
        
        logger.info(f"Redactor Service initialized (style: {self.style})")
    
    def redact_document(self, input_path: str, output_path: str,
                        pii_items: List[Dict], file_type: str = None,
                        style: str = None) -> Dict:
        """
        Redact a document (image or PDF).
        
        Args:
            input_path: Path to input file
            output_path: Path for output file
            pii_items: List of PII items to redact
            file_type: File type (auto-detected if not provided)
            style: Redaction style (uses default if not provided)
            
        Returns:
            Dict with success status and details
        """
        if not os.path.exists(input_path):
            return {'success': False, 'error': f'File not found: {input_path}'}
        
        # Determine file type
        if not file_type:
            file_type = input_path.rsplit('.', 1)[-1].lower()
        
        style = style or self.style
        
        try:
            if file_type == 'pdf':
                return self._redact_pdf(input_path, output_path, pii_items, style)
            elif file_type in ('png', 'jpg', 'jpeg', 'tiff', 'bmp'):
                return self._redact_image(input_path, output_path, pii_items, style)
            else:
                return {'success': False, 'error': f'Unsupported file type: {file_type}'}
                
        except Exception as e:
            logger.error(f"Redaction failed: {e}")
            return {'success': False, 'error': str(e)}
        finally:
            self._cleanup()
            gc.collect()
    
    def _redact_image(self, input_path: str, output_path: str,
                      pii_items: List[Dict], style: str) -> Dict:
        """
        Redact an image file.
        
        Args:
            input_path: Input image path
            output_path: Output image path
            pii_items: PII items to redact
            style: Redaction style
            
        Returns:
            Result dict
        """
        logger.info(f"Redacting image: {input_path}")
        
        try:
            # Load image
            image = Image.open(input_path)
            
            # Convert to RGB if necessary
            if image.mode not in ('RGB', 'RGBA'):
                image = image.convert('RGB')
            
            # Apply redactions
            redacted_image = self._apply_redactions_to_image(image, pii_items, style)
            
            # Ensure output directory exists
            os.makedirs(os.path.dirname(output_path), exist_ok=True)
            
            # Save redacted image
            redacted_image.save(output_path, quality=95)
            
            # Cleanup
            image.close()
            redacted_image.close()
            
            return {
                'success': True,
                'output_path': output_path,
                'redaction_count': len(pii_items)
            }
            
        except Exception as e:
            logger.error(f"Image redaction failed: {e}")
            return {'success': False, 'error': str(e)}
    
    def _redact_pdf(self, input_path: str, output_path: str,
                    pii_items: List[Dict], style: str) -> Dict:
        """
        Redact a PDF file.
        
        Strategy: Convert PDF to images, redact, then rebuild PDF.
        This ensures visual redaction even for complex PDFs.
        
        Args:
            input_path: Input PDF path
            output_path: Output PDF path
            pii_items: PII items to redact
            style: Redaction style
            
        Returns:
            Result dict
        """
        if not PDF_AVAILABLE:
            return {'success': False, 'error': 'PDF libraries not installed'}
        
        logger.info(f"Redacting PDF: {input_path}")
        
        # Create temp directory
        self.temp_dir = tempfile.mkdtemp(prefix='securedoc_redact_')
        
        try:
            # Get page count
            reader = PdfReader(input_path)
            total_pages = len(reader.pages)
            logger.info(f"PDF has {total_pages} pages")
            
            # Process each page
            redacted_pages = []
            
            for page_num in range(total_pages):
                logger.debug(f"Processing page {page_num + 1}/{total_pages}")
                
                # Get PII items for this page
                page_pii = [
                    p for p in pii_items 
                    if p.get('page_number', 1) == page_num + 1 or 
                       p.get('page', 1) == page_num + 1
                ]
                
                if not page_pii:
                    # No PII on this page, just extract as-is
                    images = convert_from_path(
                        input_path,
                        dpi=150,
                        first_page=page_num + 1,
                        last_page=page_num + 1
                    )
                    if images:
                        page_path = os.path.join(self.temp_dir, f'page_{page_num}.png')
                        images[0].save(page_path, 'PNG')
                        redacted_pages.append(page_path)
                        images[0].close()
                else:
                    # Convert page to image
                    images = convert_from_path(
                        input_path,
                        dpi=150,
                        first_page=page_num + 1,
                        last_page=page_num + 1
                    )
                    
                    if images:
                        # Apply redactions
                        redacted = self._apply_redactions_to_image(
                            images[0], page_pii, style
                        )
                        
                        # Save redacted page
                        page_path = os.path.join(self.temp_dir, f'page_{page_num}.png')
                        redacted.save(page_path, 'PNG')
                        redacted_pages.append(page_path)
                        
                        # Cleanup
                        images[0].close()
                        redacted.close()
                
                # Force garbage collection
                gc.collect()
            
            # Combine pages into PDF
            self._images_to_pdf(redacted_pages, output_path)
            
            return {
                'success': True,
                'output_path': output_path,
                'page_count': total_pages,
                'redaction_count': len(pii_items)
            }
            
        except Exception as e:
            logger.error(f"PDF redaction failed: {e}")
            return {'success': False, 'error': str(e)}
    
    def _apply_redactions_to_image(self, image: Image.Image,
                                   pii_items: List[Dict],
                                   style: str) -> Image.Image:
        """
        Apply redactions to an image.
        
        Args:
            image: PIL Image object
            pii_items: PII items to redact
            style: Redaction style
            
        Returns:
            Redacted PIL Image
        """
        # Create a copy to work with
        redacted = image.copy()
        draw = ImageDraw.Draw(redacted)
        
        # Get image dimensions
        img_width, img_height = redacted.size
        
        # Try to load a font
        try:
            font = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", 
                                      self.DEFAULT_FONT_SIZE)
        except:
            font = ImageFont.load_default()
        
        for pii in pii_items:
            # Get bounding box or estimate from text
            bbox = self._get_bounding_box(pii, img_width, img_height)
            
            if not bbox:
                continue
            
            x, y, w, h = bbox
            
            # Ensure bounds are within image
            x = max(0, x)
            y = max(0, y)
            x2 = min(img_width, x + w)
            y2 = min(img_height, y + h)
            
            if x2 <= x or y2 <= y:
                continue
            
            # Apply redaction based on style
            if style == self.STYLE_BLACKOUT:
                # Draw black rectangle
                draw.rectangle([x, y, x2, y2], fill=self.REDACT_COLOR)
                
                # Optionally add masked text
                if pii.get('masked_value'):
                    self._draw_centered_text(
                        draw, pii['masked_value'], 
                        (x, y, x2, y2), font, self.REDACT_TEXT_COLOR
                    )
            
            elif style == self.STYLE_BLUR:
                if OPENCV_AVAILABLE:
                    redacted = self._apply_blur(redacted, (x, y, x2 - x, y2 - y))
                else:
                    # Fallback to blackout
                    draw.rectangle([x, y, x2, y2], fill=self.REDACT_COLOR)
            
            elif style == self.STYLE_PIXELATE:
                if OPENCV_AVAILABLE:
                    redacted = self._apply_pixelate(redacted, (x, y, x2 - x, y2 - y))
                else:
                    draw.rectangle([x, y, x2, y2], fill=self.REDACT_COLOR)
            
            elif style == self.STYLE_REPLACE:
                # Draw white background with black text
                draw.rectangle([x, y, x2, y2], fill=(255, 255, 255))
                if pii.get('masked_value'):
                    self._draw_centered_text(
                        draw, pii['masked_value'],
                        (x, y, x2, y2), font, (0, 0, 0)
                    )
        
        return redacted
    
    def _get_bounding_box(self, pii: Dict, img_width: int, 
                          img_height: int) -> Optional[Tuple[int, int, int, int]]:
        """
        Get bounding box for a PII item.
        
        Args:
            pii: PII item dict
            img_width: Image width
            img_height: Image height
            
        Returns:
            (x, y, width, height) or None
        """
        # Check if explicit bbox provided
        if all(key in pii for key in ('bbox_x', 'bbox_y', 'bbox_width', 'bbox_height')):
            return (
                pii['bbox_x'],
                pii['bbox_y'],
                pii['bbox_width'],
                pii['bbox_height']
            )
        
        # Estimate based on text position (if OCR data available)
        # This is a fallback - in production, proper OCR bbox should be used
        value = pii.get('value', pii.get('original_value', ''))
        if not value:
            return None
        
        # Estimate dimensions based on character count
        char_width = 10  # Approximate pixels per character
        char_height = 20  # Approximate line height
        
        estimated_width = len(value) * char_width
        estimated_height = char_height
        
        # If we have text position, use it
        if 'start' in pii and pii['start'] >= 0:
            # Very rough estimate - in real implementation, 
            # OCR should provide actual coordinates
            x = (pii['start'] * char_width) % img_width
            y = ((pii['start'] * char_width) // img_width) * char_height
            return (x, y, estimated_width, estimated_height)
        
        return None
    
    def _draw_centered_text(self, draw: ImageDraw.Draw, text: str,
                            bbox: Tuple[int, int, int, int],
                            font: ImageFont.ImageFont,
                            color: Tuple[int, int, int]):
        """
        Draw centered text within a bounding box.
        
        Args:
            draw: ImageDraw object
            text: Text to draw
            bbox: (x1, y1, x2, y2) bounding box
            font: Font to use
            color: Text color (RGB)
        """
        x1, y1, x2, y2 = bbox
        box_width = x2 - x1
        box_height = y2 - y1
        
        # Get text dimensions
        try:
            text_bbox = draw.textbbox((0, 0), text, font=font)
            text_width = text_bbox[2] - text_bbox[0]
            text_height = text_bbox[3] - text_bbox[1]
        except:
            # Fallback for older Pillow versions
            text_width, text_height = draw.textsize(text, font=font)
        
        # Truncate text if too long
        if text_width > box_width:
            # Estimate characters that fit
            char_ratio = box_width / text_width
            max_chars = int(len(text) * char_ratio) - 2
            if max_chars > 3:
                text = text[:max_chars] + '..'
        
        # Calculate position
        x = x1 + (box_width - text_width) // 2
        y = y1 + (box_height - text_height) // 2
        
        # Draw text
        draw.text((x, y), text, font=font, fill=color)
    
    def _apply_blur(self, image: Image.Image, 
                    region: Tuple[int, int, int, int]) -> Image.Image:
        """
        Apply Gaussian blur to a region.
        
        Args:
            image: PIL Image
            region: (x, y, width, height)
            
        Returns:
            Image with blurred region
        """
        x, y, w, h = region
        
        # Convert to numpy array
        img_array = np.array(image)
        
        # Extract region
        roi = img_array[y:y+h, x:x+w]
        
        # Apply blur
        blurred = cv2.GaussianBlur(roi, (51, 51), 0)
        
        # Put back
        img_array[y:y+h, x:x+w] = blurred
        
        return Image.fromarray(img_array)
    
    def _apply_pixelate(self, image: Image.Image,
                        region: Tuple[int, int, int, int],
                        pixel_size: int = 10) -> Image.Image:
        """
        Apply pixelation effect to a region.
        
        Args:
            image: PIL Image
            region: (x, y, width, height)
            pixel_size: Size of pixels
            
        Returns:
            Image with pixelated region
        """
        x, y, w, h = region
        
        # Extract region
        roi = image.crop((x, y, x + w, y + h))
        
        # Pixelate by resizing down and up
        small = roi.resize(
            (max(1, w // pixel_size), max(1, h // pixel_size)),
            Image.Resampling.NEAREST
        )
        pixelated = small.resize((w, h), Image.Resampling.NEAREST)
        
        # Put back
        result = image.copy()
        result.paste(pixelated, (x, y))
        
        return result
    
    def _images_to_pdf(self, image_paths: List[str], output_path: str):
        """
        Combine images into a PDF.
        
        Args:
            image_paths: List of image file paths
            output_path: Output PDF path
        """
        if not image_paths:
            raise ValueError("No images to combine")
        
        # Ensure output directory exists
        os.makedirs(os.path.dirname(output_path), exist_ok=True)
        
        # Open first image
        first_image = Image.open(image_paths[0])
        
        # Open remaining images
        other_images = []
        for path in image_paths[1:]:
            img = Image.open(path)
            if img.mode != 'RGB':
                img = img.convert('RGB')
            other_images.append(img)
        
        # Convert first image if needed
        if first_image.mode != 'RGB':
            first_image = first_image.convert('RGB')
        
        # Save as PDF
        if other_images:
            first_image.save(
                output_path, 'PDF',
                save_all=True,
                append_images=other_images,
                resolution=150.0
            )
        else:
            first_image.save(output_path, 'PDF', resolution=150.0)
        
        # Cleanup
        first_image.close()
        for img in other_images:
            img.close()
    
    def redact_text_in_string(self, text: str, pii_items: List[Dict]) -> str:
        """
        Redact PII in a text string by replacing with masked values.
        
        Args:
            text: Original text
            pii_items: PII items to redact
            
        Returns:
            Redacted text
        """
        if not pii_items:
            return text
        
        # Sort by start position (reverse order for replacement)
        sorted_items = sorted(
            pii_items,
            key=lambda x: x.get('start', 0),
            reverse=True
        )
        
        result = text
        
        for item in sorted_items:
            start = item.get('start', -1)
            end = item.get('end', -1)
            
            if start >= 0 and end > start:
                masked = item.get('masked_value', 'X' * (end - start))
                result = result[:start] + masked + result[end:]
        
        return result
    
    def _cleanup(self):
        """Clean up temporary files"""
        if self.temp_dir and os.path.exists(self.temp_dir):
            try:
                shutil.rmtree(self.temp_dir)
                logger.debug(f"Cleaned up temp directory: {self.temp_dir}")
            except Exception as e:
                logger.warning(f"Failed to clean up temp directory: {e}")
            finally:
                self.temp_dir = None
    
    def __del__(self):
        """Destructor for cleanup"""
        self._cleanup()


class TextRedactor:
    """
    Simple text-based redactor for plain text documents.
    
    Replaces PII with masked values or redaction markers.
    """
    
    @staticmethod
    def redact(text: str, pii_items: List[Dict], 
               use_masked: bool = True) -> str:
        """
        Redact PII in text.
        
        Args:
            text: Original text
            pii_items: List of PII items
            use_masked: Use masked values or generic markers
            
        Returns:
            Redacted text
        """
        if not pii_items:
            return text
        
        # Sort by position (reverse for replacement)
        sorted_items = sorted(
            [p for p in pii_items if p.get('start', -1) >= 0],
            key=lambda x: x['start'],
            reverse=True
        )
        
        result = text
        
        for item in sorted_items:
            start = item['start']
            end = item['end']
            
            if use_masked and item.get('masked_value'):
                replacement = item['masked_value']
            else:
                pii_type = item.get('type', 'PII')
                replacement = f'[{pii_type} REDACTED]'
            
            result = result[:start] + replacement + result[end:]
        
        return result
    
    @staticmethod
    def highlight(text: str, pii_items: List[Dict]) -> str:
        """
        Highlight PII in text for preview (HTML format).
        
        Args:
            text: Original text
            pii_items: List of PII items
            
        Returns:
            HTML with highlighted PII
        """
        if not pii_items:
            return text
        
        # Sort by position (reverse for replacement)
        sorted_items = sorted(
            [p for p in pii_items if p.get('start', -1) >= 0],
            key=lambda x: x['start'],
            reverse=True
        )
        
        result = text
        
        for item in sorted_items:
            start = item['start']
            end = item['end']
            pii_type = item.get('type', 'PII')
            
            highlighted = (
                f'<span class="pii-highlight pii-{pii_type.lower()}" '
                f'data-type="{pii_type}">{text[start:end]}</span>'
            )
            
            result = result[:start] + highlighted + result[end:]
        
        return result