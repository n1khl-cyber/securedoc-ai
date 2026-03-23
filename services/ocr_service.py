"""
SecureDoc AI - OCR Service
Tesseract-based Optical Character Recognition for document text extraction.

Academic Focus:
- Embedded Systems: Memory-efficient image processing on Raspberry Pi
- Image Processing: PDF to image conversion, preprocessing
- Threading: Concurrent page processing with worker limits

Optimizations for Raspberry Pi 5 (4GB RAM):
- Process pages sequentially to limit memory usage
- Use grayscale conversion to reduce memory footprint
- Clean up temporary files immediately
- Force garbage collection after large operations
"""

import os
import gc
import logging
import tempfile
import shutil
from typing import Dict, List, Optional, Tuple
from concurrent.futures import ThreadPoolExecutor, as_completed

try:
    import pytesseract
    from PIL import Image, ImageEnhance, ImageFilter
    TESSERACT_AVAILABLE = True
except ImportError:
    TESSERACT_AVAILABLE = False

try:
    from pdf2image import convert_from_path
    PDF2IMAGE_AVAILABLE = True
except ImportError:
    PDF2IMAGE_AVAILABLE = False

try:
    import cv2
    import numpy as np
    OPENCV_AVAILABLE = True
except ImportError:
    OPENCV_AVAILABLE = False

# Configure logging
logger = logging.getLogger(__name__)


class OCRService:
    """
    OCR Service for extracting text from images and PDFs.
    
    Optimized for Raspberry Pi 5 with 4GB RAM:
    - Sequential page processing
    - Memory-efficient image handling
    - Automatic cleanup of temporary files
    
    Supported formats: PDF, PNG, JPG, JPEG, TIFF, BMP
    """
    
    # Default Tesseract configuration
    DEFAULT_CONFIG = '--oem 3 --psm 6'  # LSTM OCR Engine, Assume uniform block
    
    # DPI for PDF conversion (lower = less memory, 150 is good balance)
    PDF_DPI = 150
    
    # Maximum workers for concurrent processing (limited for Pi)
    MAX_WORKERS = 2
    
    # Supported file types
    SUPPORTED_IMAGES = {'png', 'jpg', 'jpeg', 'tiff', 'bmp', 'gif'}
    SUPPORTED_PDFS = {'pdf'}
    
    def __init__(self, lang: str = 'eng', config: str = None):
        """
        Initialize OCR Service.
        
        Args:
            lang: Tesseract language code (default: 'eng')
            config: Tesseract configuration string
        """
        self.lang = lang
        self.config = config or self.DEFAULT_CONFIG
        self.temp_dir = None
        
        # Verify Tesseract is available
        if not TESSERACT_AVAILABLE:
            raise ImportError("pytesseract is not installed. Run: pip install pytesseract")
        
        # Set Tesseract path if needed
        tesseract_cmd = os.environ.get('TESSERACT_CMD', '/usr/bin/tesseract')
        if os.path.exists(tesseract_cmd):
            pytesseract.pytesseract.tesseract_cmd = tesseract_cmd
        
        # Verify Tesseract installation
        try:
            pytesseract.get_tesseract_version()
            logger.info(f"Tesseract OCR initialized (lang: {lang})")
        except Exception as e:
            logger.error(f"Tesseract not found: {e}")
            raise RuntimeError("Tesseract OCR is not installed or not in PATH")
    
    def extract_text(self, file_path: str) -> Dict:
        """
        Extract text from a document (image or PDF).
        
        Args:
            file_path: Path to the document file
            
        Returns:
            Dict with keys:
                - success: bool
                - text: extracted text (if successful)
                - page_count: number of pages
                - pages: list of page texts
                - error: error message (if failed)
        """
        if not os.path.exists(file_path):
            return {'success': False, 'error': f'File not found: {file_path}'}
        
        # Determine file type
        file_ext = file_path.rsplit('.', 1)[-1].lower()
        
        try:
            if file_ext in self.SUPPORTED_PDFS:
                return self._extract_from_pdf(file_path)
            elif file_ext in self.SUPPORTED_IMAGES:
                return self._extract_from_image(file_path)
            else:
                return {'success': False, 'error': f'Unsupported file type: {file_ext}'}
                
        except Exception as e:
            logger.error(f"OCR extraction failed: {e}")
            return {'success': False, 'error': str(e)}
        finally:
            # Cleanup and free memory
            self._cleanup()
            gc.collect()
    
    def _extract_from_image(self, image_path: str) -> Dict:
        """
        Extract text from a single image.
        
        Args:
            image_path: Path to image file
            
        Returns:
            Dict with extraction results
        """
        logger.info(f"Extracting text from image: {image_path}")
        
        try:
            # Load and preprocess image
            image = Image.open(image_path)
            
            # Convert to RGB if necessary
            if image.mode not in ('L', 'RGB'):
                image = image.convert('RGB')
            
            # Preprocess for better OCR accuracy
            processed_image = self._preprocess_image(image)
            
            # Extract text
            text = pytesseract.image_to_string(
                processed_image,
                lang=self.lang,
                config=self.config
            )
            
            # Clean up
            image.close()
            if processed_image != image:
                processed_image.close()
            
            return {
                'success': True,
                'text': text.strip(),
                'page_count': 1,
                'pages': [text.strip()]
            }
            
        except Exception as e:
            logger.error(f"Image OCR failed: {e}")
            return {'success': False, 'error': str(e)}
    
    def _extract_from_pdf(self, pdf_path: str) -> Dict:
        """
        Extract text from a PDF document.
        
        Args:
            pdf_path: Path to PDF file
            
        Returns:
            Dict with extraction results
        """
        if not PDF2IMAGE_AVAILABLE:
            return {'success': False, 'error': 'pdf2image not installed'}
        
        logger.info(f"Extracting text from PDF: {pdf_path}")
        
        # Create temporary directory for page images
        self.temp_dir = tempfile.mkdtemp(prefix='securedoc_ocr_')
        
        try:
            # Convert PDF to images (memory-efficient: one page at a time)
            pages_text = []
            page_count = 0
            
            # Get total page count first
            from pdf2image.pdf2image import pdfinfo_from_path
            try:
                pdf_info = pdfinfo_from_path(pdf_path)
                total_pages = pdf_info.get('Pages', 1)
            except:
                total_pages = 1
            
            logger.info(f"PDF has {total_pages} pages")
            
            # Process each page sequentially (memory efficient for Pi)
            for page_num in range(1, total_pages + 1):
                logger.debug(f"Processing page {page_num}/{total_pages}")
                
                # Convert single page
                images = convert_from_path(
                    pdf_path,
                    dpi=self.PDF_DPI,
                    first_page=page_num,
                    last_page=page_num,
                    grayscale=True,  # Save memory
                    thread_count=1,  # Limit threads on Pi
                    output_folder=self.temp_dir
                )
                
                if images:
                    image = images[0]
                    
                    # Preprocess and extract text
                    processed = self._preprocess_image(image)
                    
                    text = pytesseract.image_to_string(
                        processed,
                        lang=self.lang,
                        config=self.config
                    )
                    
                    pages_text.append(text.strip())
                    page_count += 1
                    
                    # Clean up immediately to free memory
                    image.close()
                    if processed != image:
                        processed.close()
                    del images
                    gc.collect()
            
            # Combine all pages
            full_text = '\n\n--- Page Break ---\n\n'.join(pages_text)
            
            return {
                'success': True,
                'text': full_text,
                'page_count': page_count,
                'pages': pages_text
            }
            
        except Exception as e:
            logger.error(f"PDF OCR failed: {e}")
            return {'success': False, 'error': str(e)}
        finally:
            self._cleanup()
    
    def _preprocess_image(self, image: Image.Image) -> Image.Image:
        """
        Preprocess image for better OCR accuracy.
        
        Techniques:
        - Convert to grayscale
        - Enhance contrast
        - Apply slight sharpening
        - Denoise (if OpenCV available)
        
        Args:
            image: PIL Image object
            
        Returns:
            Preprocessed PIL Image
        """
        try:
            # Convert to grayscale
            if image.mode != 'L':
                image = image.convert('L')
            
            # Enhance contrast
            enhancer = ImageEnhance.Contrast(image)
            image = enhancer.enhance(1.5)
            
            # Sharpen slightly
            image = image.filter(ImageFilter.SHARPEN)
            
            # Advanced preprocessing with OpenCV if available
            if OPENCV_AVAILABLE:
                image = self._opencv_preprocess(image)
            
            return image
            
        except Exception as e:
            logger.warning(f"Image preprocessing failed, using original: {e}")
            return image
    
    def _opencv_preprocess(self, image: Image.Image) -> Image.Image:
        """
        Advanced preprocessing using OpenCV.
        
        Args:
            image: PIL Image (grayscale)
            
        Returns:
            Preprocessed PIL Image
        """
        try:
            # Convert PIL to numpy array
            img_array = np.array(image)
            
            # Apply adaptive thresholding
            # This helps with varying lighting conditions
            thresh = cv2.adaptiveThreshold(
                img_array, 255,
                cv2.ADAPTIVE_THRESH_GAUSSIAN_C,
                cv2.THRESH_BINARY, 11, 2
            )
            
            # Denoise
            denoised = cv2.fastNlMeansDenoising(thresh, None, 10, 7, 21)
            
            # Convert back to PIL
            return Image.fromarray(denoised)
            
        except Exception as e:
            logger.warning(f"OpenCV preprocessing failed: {e}")
            return image
    
    def pdf_to_image(self, pdf_path: str, page: int = 0) -> Optional[str]:
        """
        Convert a specific PDF page to image for preview.
        
        Args:
            pdf_path: Path to PDF file
            page: Page number (0-indexed)
            
        Returns:
            Path to generated image or None
        """
        if not PDF2IMAGE_AVAILABLE:
            return None
        
        try:
            # Create temp directory if needed
            if not self.temp_dir:
                self.temp_dir = tempfile.mkdtemp(prefix='securedoc_preview_')
            
            # Convert specific page
            images = convert_from_path(
                pdf_path,
                dpi=100,  # Lower DPI for preview
                first_page=page + 1,
                last_page=page + 1,
                grayscale=False
            )
            
            if images:
                # Save preview image
                preview_path = os.path.join(self.temp_dir, f'preview_page_{page}.png')
                images[0].save(preview_path, 'PNG')
                images[0].close()
                return preview_path
            
            return None
            
        except Exception as e:
            logger.error(f"PDF to image conversion failed: {e}")
            return None
    
    def get_text_with_boxes(self, image_path: str) -> Dict:
        """
        Extract text with bounding box information.
        Useful for redaction positioning.
        
        Args:
            image_path: Path to image file
            
        Returns:
            Dict with text and bounding box data
        """
        try:
            image = Image.open(image_path)
            
            # Get detailed OCR data
            data = pytesseract.image_to_data(
                image,
                lang=self.lang,
                config=self.config,
                output_type=pytesseract.Output.DICT
            )
            
            # Build word list with positions
            words = []
            n_boxes = len(data['text'])
            
            for i in range(n_boxes):
                if int(data['conf'][i]) > 30:  # Confidence threshold
                    word = data['text'][i].strip()
                    if word:
                        words.append({
                            'text': word,
                            'x': data['left'][i],
                            'y': data['top'][i],
                            'width': data['width'][i],
                            'height': data['height'][i],
                            'confidence': data['conf'][i]
                        })
            
            image.close()
            
            return {
                'success': True,
                'words': words,
                'full_text': ' '.join(w['text'] for w in words)
            }
            
        except Exception as e:
            logger.error(f"OCR with boxes failed: {e}")
            return {'success': False, 'error': str(e)}
    
    def _cleanup(self):
        """Clean up temporary files and free memory"""
        if self.temp_dir and os.path.exists(self.temp_dir):
            try:
                shutil.rmtree(self.temp_dir)
                logger.debug(f"Cleaned up temp directory: {self.temp_dir}")
            except Exception as e:
                logger.warning(f"Failed to clean up temp directory: {e}")
            finally:
                self.temp_dir = None
        
        # Force garbage collection
        gc.collect()
    
    def __del__(self):
        """Destructor to ensure cleanup"""
        self._cleanup()


# ========================================
# Utility Functions
# ========================================

def get_tesseract_languages() -> List[str]:
    """Get list of available Tesseract languages"""
    try:
        langs = pytesseract.get_languages()
        return [l for l in langs if l != 'osd']
    except:
        return ['eng']


def check_tesseract_installation() -> Dict:
    """Check Tesseract installation status"""
    result = {
        'installed': False,
        'version': None,
        'languages': [],
        'error': None
    }
    
    try:
        version = pytesseract.get_tesseract_version()
        result['installed'] = True
        result['version'] = str(version)
        result['languages'] = get_tesseract_languages()
    except Exception as e:
        result['error'] = str(e)
    
    return result