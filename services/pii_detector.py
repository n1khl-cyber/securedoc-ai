"""
SecureDoc AI - PII Detection & Masking Service
Pattern-based and AI-powered PII detection with partial masking algorithms.

Academic Focus:
- Cryptography: Partial data masking algorithms
- Pattern Matching: Regex-based PII detection
- AI/ML Integration: Combining rule-based and LLM detection
- Data Privacy: Format-preserving redaction techniques

Supported PII Types:
- India: Aadhaar, PAN, IFSC, Phone (+91)
- Healthcare: UHID, Medical Conditions, Medications
- Generic: Email, Name, Address, DOB, Bank Account
"""

import re
import logging
from typing import Dict, List, Optional, Tuple, Any
from dataclasses import dataclass, field

# Configure logging
logger = logging.getLogger(__name__)


@dataclass
class PIIMatch:
    """Data class for PII match result"""
    type: str
    value: str
    start: int
    end: int
    confidence: float = 1.0
    source: str = 'regex'
    page: int = 1


class PIIMasker:
    """
    Partial data masking algorithms for different PII types.
    
    Masking Levels:
    - full: Complete redaction (XXXX-XXXX-XXXX)
    - last_4: Show only last 4 characters (XXXX-XXXX-1234)
    - first_2: Show only first 2 characters (12XX-XXXX-XXXX)
    - none: No masking (original value)
    """
    
    @staticmethod
    def mask_aadhaar(value: str, level: str = 'full') -> str:
        """
        Mask Aadhaar number (12-digit Indian ID).
        
        Format: XXXX-XXXX-XXXX or XXXX XXXX XXXX
        
        Args:
            value: Original Aadhaar number
            level: Masking level (full/last_4/first_2/none)
            
        Returns:
            Masked Aadhaar string
        """
        # Clean input - remove spaces and hyphens
        clean = re.sub(r'[\s\-]', '', value)
        
        if len(clean) != 12 or not clean.isdigit():
            return 'X' * len(value)  # Invalid format, mask completely
        
        if level == 'full':
            return 'XXXX-XXXX-XXXX'
        elif level == 'last_4':
            return f'XXXX-XXXX-{clean[-4:]}'
        elif level == 'first_2':
            return f'{clean[:2]}XX-XXXX-XXXX'
        else:  # none
            return f'{clean[:4]}-{clean[4:8]}-{clean[8:]}'
    
    @staticmethod
    def mask_pan(value: str, level: str = 'full') -> str:
        """
        Mask PAN card number (Indian Tax ID).
        
        Format: ABCDE1234F (5 letters, 4 digits, 1 letter)
        
        Args:
            value: Original PAN number
            level: Masking level
            
        Returns:
            Masked PAN string
        """
        clean = value.upper().strip()
        
        if len(clean) != 10:
            return 'X' * len(value)
        
        if level == 'full':
            return 'XXXXXXXXXX'
        elif level == 'last_4':
            return f'XXXXXX{clean[-4:]}'
        elif level == 'first_2':
            return f'{clean[:2]}XXXXXXXX'
        else:
            return clean
    
    @staticmethod
    def mask_phone(value: str, level: str = 'full') -> str:
        """
        Mask Indian phone number.
        
        Formats: +91XXXXXXXXXX, +91-XXXX-XXXXXX, etc.
        
        Args:
            value: Original phone number
            level: Masking level
            
        Returns:
            Masked phone string
        """
        # Extract digits only
        digits = re.sub(r'\D', '', value)
        
        # Handle country code
        if digits.startswith('91') and len(digits) == 12:
            digits = digits[2:]
        
        if len(digits) != 10:
            return 'X' * len(value)
        
        if level == 'full':
            return '+91-XXXXXXXXXX'
        elif level == 'last_4':
            return f'+91-XXXXXX{digits[-4:]}'
        elif level == 'first_2':
            return f'+91-{digits[:2]}XXXXXXXX'
        else:
            return f'+91-{digits}'
    
    @staticmethod
    def mask_email(value: str, level: str = 'full') -> str:
        """
        Mask email address.
        
        Args:
            value: Original email
            level: Masking level
            
        Returns:
            Masked email string
        """
        if '@' not in value:
            return 'X' * len(value)
        
        local, domain = value.rsplit('@', 1)
        
        if level == 'full':
            masked_local = 'X' * len(local)
            masked_domain = 'X' * len(domain.split('.')[0]) + '.' + 'XXX'
            return f'{masked_local}@{masked_domain}'
        elif level == 'last_4':
            # Show domain only
            return f'{"X" * len(local)}@{domain}'
        elif level == 'first_2':
            # Show first 2 chars of local part
            if len(local) > 2:
                return f'{local[:2]}{"X" * (len(local)-2)}@{"X" * len(domain)}'
            return f'{local}@{"X" * len(domain)}'
        else:
            return value
    
    @staticmethod
    def mask_name(value: str, level: str = 'full') -> str:
        """
        Mask person name.
        
        Args:
            value: Original name
            level: Masking level
            
        Returns:
            Masked name string
        """
        if not value or len(value) < 2:
            return 'X' * len(value) if value else ''
        
        if level == 'full':
            return 'X' * len(value)
        elif level == 'last_4':
            if len(value) > 4:
                return 'X' * (len(value) - 4) + value[-4:]
            return value
        elif level == 'first_2':
            if len(value) > 2:
                return value[:2] + 'X' * (len(value) - 2)
            return value
        else:
            return value
    
    @staticmethod
    def mask_address(value: str, level: str = 'full') -> str:
        """
        Mask physical address.
        
        Args:
            value: Original address
            level: Masking level
            
        Returns:
            Masked address string
        """
        if level == 'full':
            # Preserve rough length but mask completely
            words = value.split()
            return ' '.join(['X' * len(w) for w in words])
        elif level == 'last_4':
            # Show only PIN code if present
            pin_match = re.search(r'\d{6}', value)
            if pin_match:
                return f'XXXXX - {pin_match.group()}'
            return 'X' * min(len(value), 20) + '...'
        elif level == 'first_2':
            # Show first part
            words = value.split()
            if len(words) > 2:
                return ' '.join(words[:2]) + ' ' + ' '.join(['XXX' for _ in words[2:]])
            return value
        else:
            return value
    
    @staticmethod
    def mask_dob(value: str, level: str = 'full') -> str:
        """
        Mask date of birth.
        
        Args:
            value: Original DOB
            level: Masking level
            
        Returns:
            Masked DOB string
        """
        if level == 'full':
            return 'XX/XX/XXXX'
        elif level == 'last_4':
            # Show only year
            year_match = re.search(r'(19|20)\d{2}', value)
            if year_match:
                return f'XX/XX/{year_match.group()}'
            return 'XX/XX/XXXX'
        elif level == 'first_2':
            # Show only day
            day_match = re.search(r'^(\d{1,2})', value)
            if day_match:
                return f'{day_match.group()}/XX/XXXX'
            return 'XX/XX/XXXX'
        else:
            return value
    
    @staticmethod
    def mask_ifsc(value: str, level: str = 'full') -> str:
        """
        Mask IFSC code (Indian bank branch code).
        
        Format: AAAA0XXXXXX (4 letters, 0, 6 alphanumeric)
        
        Args:
            value: Original IFSC
            level: Masking level
            
        Returns:
            Masked IFSC string
        """
        clean = value.upper().strip()
        
        if len(clean) != 11:
            return 'X' * len(value)
        
        if level == 'full':
            return 'XXXXXXXXXXX'
        elif level == 'last_4':
            return f'XXXXXXX{clean[-4:]}'
        elif level == 'first_2':
            # Show bank code (first 4)
            return f'{clean[:4]}XXXXXXX'
        else:
            return clean
    
    @staticmethod
    def mask_bank_account(value: str, level: str = 'full') -> str:
        """
        Mask bank account number.
        
        Args:
            value: Original account number
            level: Masking level
            
        Returns:
            Masked account number
        """
        clean = re.sub(r'\D', '', value)
        
        if len(clean) < 8:
            return 'X' * len(value)
        
        if level == 'full':
            return 'X' * len(clean)
        elif level == 'last_4':
            return 'X' * (len(clean) - 4) + clean[-4:]
        elif level == 'first_2':
            return clean[:2] + 'X' * (len(clean) - 2)
        else:
            return clean
    
    @staticmethod
    def mask_uhid(value: str, level: str = 'full') -> str:
        """
        Mask UHID (Unique Health ID / Hospital ID).
        
        Args:
            value: Original UHID
            level: Masking level
            
        Returns:
            Masked UHID string
        """
        if level == 'full':
            return 'XXXX' + 'X' * (len(value) - 4) if len(value) > 4 else 'X' * len(value)
        elif level == 'last_4':
            if len(value) > 4:
                return 'X' * (len(value) - 4) + value[-4:]
            return value
        elif level == 'first_2':
            if len(value) > 2:
                return value[:2] + 'X' * (len(value) - 2)
            return value
        else:
            return value
    
    @staticmethod
    def mask_medical_condition(value: str, level: str = 'full') -> str:
        """
        Mask medical condition/diagnosis.
        
        Args:
            value: Original condition
            level: Masking level
            
        Returns:
            Masked condition string
        """
        if level == 'full':
            return '[MEDICAL CONDITION REDACTED]'
        elif level == 'last_4':
            # Show category hint
            return f'[...] {value[-4:]}' if len(value) > 4 else value
        elif level == 'first_2':
            if len(value) > 2:
                return value[:2] + '[...]'
            return value
        else:
            return value
    
    @staticmethod
    def mask_medication(value: str, level: str = 'full') -> str:
        """
        Mask medication name.
        
        Args:
            value: Original medication
            level: Masking level
            
        Returns:
            Masked medication string
        """
        if level == 'full':
            return '[MEDICATION REDACTED]'
        elif level == 'last_4':
            return f'[...]{value[-4:]}' if len(value) > 4 else value
        elif level == 'first_2':
            if len(value) > 2:
                return value[:2] + '[...]'
            return value
        else:
            return value
    
    @classmethod
    def mask_value(cls, value: str, pii_type: str, level: str = 'full') -> str:
        """
        Route to appropriate masking function based on PII type.
        
        Args:
            value: Original value
            pii_type: Type of PII
            level: Masking level (full/last_4/first_2/none)
            
        Returns:
            Masked value
        """
        # Normalize type
        pii_type = pii_type.upper().strip()
        level = level.lower().strip()
        
        # Validate level
        if level not in ('full', 'last_4', 'first_2', 'none'):
            level = 'full'
        
        # Masker mapping
        maskers = {
            'AADHAAR': cls.mask_aadhaar,
            'PAN': cls.mask_pan,
            'PHONE': cls.mask_phone,
            'EMAIL': cls.mask_email,
            'NAME': cls.mask_name,
            'ADDRESS': cls.mask_address,
            'DATE_OF_BIRTH': cls.mask_dob,
            'DOB': cls.mask_dob,
            'IFSC': cls.mask_ifsc,
            'BANK_ACCOUNT': cls.mask_bank_account,
            'UHID': cls.mask_uhid,
            'MEDICAL_CONDITION': cls.mask_medical_condition,
            'MEDICATION': cls.mask_medication
        }
        
        masker = maskers.get(pii_type)
        
        if masker:
            return masker(value, level)
        else:
            # Default masking for unknown types
            if level == 'full':
                return 'X' * len(value)
            elif level == 'last_4':
                return 'X' * (len(value) - 4) + value[-4:] if len(value) > 4 else value
            elif level == 'first_2':
                return value[:2] + 'X' * (len(value) - 2) if len(value) > 2 else value
            else:
                return value


class PIIDetector:
    """
    PII Detection service using regex patterns and LLM.
    
    Features:
    - Regex-based pattern matching for known PII formats
    - LLM integration for context-aware detection
    - Result merging and deduplication
    - Position tracking for redaction
    """
    
    # Regex patterns for Indian PII
    PATTERNS = {
        'AADHAAR': [
            r'\b[2-9]\d{3}[\s\-]?\d{4}[\s\-]?\d{4}\b',  # Standard format
            r'\b[2-9]\d{11}\b'  # Without separators
        ],
        'PAN': [
            r'\b[A-Z]{5}[0-9]{4}[A-Z]\b',  # Standard PAN format
            r'\b[A-Z]{3}[ABCFGHLJPT][A-Z][0-9]{4}[A-Z]\b'  # With 4th char validation
        ],
        'PHONE': [
            r'\+91[\s\-]?[6-9]\d{9}\b',  # +91 prefix
            r'\b91[\s\-]?[6-9]\d{9}\b',  # 91 prefix
            r'\b[6-9]\d{9}\b',  # 10 digits starting with 6-9
            r'\b[6-9]\d{4}[\s\-]?\d{5}\b'  # With separator
        ],
        'EMAIL': [
            r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'
        ],
        'IFSC': [
            r'\b[A-Z]{4}0[A-Z0-9]{6}\b'
        ],
        'DATE_OF_BIRTH': [
            r'\b\d{1,2}[-/]\d{1,2}[-/]\d{2,4}\b',  # DD-MM-YYYY or variants
            r'\b\d{2,4}[-/]\d{1,2}[-/]\d{1,2}\b',  # YYYY-MM-DD
            r'\b\d{1,2}\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\s+\d{2,4}\b',  # 15 Jan 1990
        ],
        'BANK_ACCOUNT': [
            r'\b\d{9,18}\b'  # Account numbers (9-18 digits)
        ],
        'UHID': [
            r'\b(?:UHID|MRN|HID|PID)[\s:\-]?[A-Z0-9]{4,15}\b',  # With prefix
            r'\bUH\d{8,12}\b',  # UHXXXXXXXX format
        ]
    }
    
    # Keywords for name detection
    NAME_KEYWORDS = [
        r'\b(?:Mr\.|Mrs\.|Ms\.|Dr\.|Shri|Smt|Master)\s+([A-Z][a-z]+(?:\s+[A-Z][a-z]+){1,3})',
        r'\bPatient(?:\s+Name)?[\s:\-]+([A-Z][a-z]+(?:\s+[A-Z][a-z]+){1,3})',
        r'\bName[\s:\-]+([A-Z][a-z]+(?:\s+[A-Z][a-z]+){1,3})',
        r'\bDoctor[\s:\-]+(?:Dr\.?\s+)?([A-Z][a-z]+(?:\s+[A-Z][a-z]+){1,2})'
    ]
    
    # Medical keywords
    MEDICAL_KEYWORDS = {
        'conditions': [
            'diabetes', 'hypertension', 'cancer', 'tuberculosis', 'hiv', 'aids',
            'hepatitis', 'malaria', 'dengue', 'covid', 'pneumonia', 'asthma',
            'arthritis', 'thyroid', 'cholesterol', 'obesity', 'depression',
            'anxiety', 'schizophrenia', 'epilepsy', 'stroke', 'heart disease',
            'kidney disease', 'liver disease', 'leukemia', 'lymphoma'
        ],
        'medications': [
            'paracetamol', 'ibuprofen', 'aspirin', 'metformin', 'amlodipine',
            'atorvastatin', 'omeprazole', 'pantoprazole', 'azithromycin',
            'amoxicillin', 'ciprofloxacin', 'insulin', 'metoprolol', 'losartan'
        ]
    }
    
    def __init__(self):
        """Initialize PII Detector"""
        self.masker = PIIMasker()
        logger.info("PII Detector initialized")
    
    def detect_pii_regex(self, text: str) -> List[Dict]:
        """
        Detect PII using regex patterns.
        
        Args:
            text: Text to analyze
            
        Returns:
            List of detected PII items
        """
        if not text:
            return []
        
        pii_items = []
        
        # Apply each pattern
        for pii_type, patterns in self.PATTERNS.items():
            for pattern in patterns:
                try:
                    for match in re.finditer(pattern, text, re.IGNORECASE):
                        value = match.group()
                        
                        # Validate match
                        if self._validate_pii(pii_type, value):
                            pii_items.append({
                                'type': pii_type,
                                'value': value,
                                'start': match.start(),
                                'end': match.end(),
                                'confidence': 0.95,
                                'source': 'regex'
                            })
                except re.error as e:
                    logger.warning(f"Regex error for {pii_type}: {e}")
        
        # Detect names
        pii_items.extend(self._detect_names(text))
        
        # Detect medical terms
        pii_items.extend(self._detect_medical_terms(text))
        
        # Remove duplicates and overlapping matches
        pii_items = self._deduplicate(pii_items)
        
        logger.info(f"Regex detected {len(pii_items)} PII items")
        return pii_items
    
    def _validate_pii(self, pii_type: str, value: str) -> bool:
        """
        Validate detected PII value.
        
        Args:
            pii_type: Type of PII
            value: Detected value
            
        Returns:
            True if valid
        """
        if pii_type == 'AADHAAR':
            clean = re.sub(r'\D', '', value)
            # First digit must be 2-9
            return len(clean) == 12 and clean[0] in '23456789'
        
        elif pii_type == 'PAN':
            # Fourth character indicates holder type
            return bool(re.match(r'^[A-Z]{5}[0-9]{4}[A-Z]$', value.upper()))
        
        elif pii_type == 'PHONE':
            digits = re.sub(r'\D', '', value)
            if digits.startswith('91'):
                digits = digits[2:]
            return len(digits) == 10 and digits[0] in '6789'
        
        elif pii_type == 'BANK_ACCOUNT':
            # Bank accounts should be 9-18 digits
            digits = re.sub(r'\D', '', value)
            return 9 <= len(digits) <= 18
        
        return True  # Accept other types
    
    def _detect_names(self, text: str) -> List[Dict]:
        """
        Detect person names using keyword patterns.
        
        Args:
            text: Text to analyze
            
        Returns:
            List of detected names
        """
        names = []
        
        for pattern in self.NAME_KEYWORDS:
            try:
                for match in re.finditer(pattern, text):
                    name = match.group(1) if match.groups() else match.group()
                    name = name.strip()
                    
                    # Validate name (at least 2 words, reasonable length)
                    if len(name.split()) >= 2 and 4 <= len(name) <= 50:
                        names.append({
                            'type': 'NAME',
                            'value': name,
                            'start': match.start(),
                            'end': match.end(),
                            'confidence': 0.85,
                            'source': 'regex'
                        })
            except re.error:
                continue
        
        return names
    
    def _detect_medical_terms(self, text: str) -> List[Dict]:
        """
        Detect medical conditions and medications.
        
        Args:
            text: Text to analyze
            
        Returns:
            List of detected medical terms
        """
        medical_items = []
        text_lower = text.lower()
        
        # Detect conditions
        for condition in self.MEDICAL_KEYWORDS['conditions']:
            pattern = rf'\b{re.escape(condition)}(?:s|ed|ing)?\b'
            for match in re.finditer(pattern, text_lower):
                # Get original case from text
                original = text[match.start():match.end()]
                medical_items.append({
                    'type': 'MEDICAL_CONDITION',
                    'value': original,
                    'start': match.start(),
                    'end': match.end(),
                    'confidence': 0.90,
                    'source': 'regex'
                })
        
        # Detect medications
        for medication in self.MEDICAL_KEYWORDS['medications']:
            pattern = rf'\b{re.escape(medication)}\b'
            for match in re.finditer(pattern, text_lower):
                original = text[match.start():match.end()]
                medical_items.append({
                    'type': 'MEDICATION',
                    'value': original,
                    'start': match.start(),
                    'end': match.end(),
                    'confidence': 0.90,
                    'source': 'regex'
                })
        
        return medical_items
    
    def _deduplicate(self, pii_items: List[Dict]) -> List[Dict]:
        """
        Remove duplicate and overlapping PII detections.
        
        Args:
            pii_items: List of PII items
            
        Returns:
            Deduplicated list
        """
        if not pii_items:
            return []
        
        # Sort by start position, then by length (longer first)
        sorted_items = sorted(
            pii_items, 
            key=lambda x: (x['start'], -(x['end'] - x['start']))
        )
        
        result = []
        last_end = -1
        
        for item in sorted_items:
            # Skip if overlaps with previous item
            if item['start'] < last_end:
                continue
            
            # Skip duplicates
            is_duplicate = any(
                r['type'] == item['type'] and r['value'] == item['value']
                for r in result
            )
            
            if not is_duplicate:
                result.append(item)
                last_end = item['end']
        
        return result
    
    def merge_pii_results(self, regex_results: List[Dict], 
                          llm_results: List[Dict]) -> List[Dict]:
        """
        Merge regex and LLM detection results.
        
        Args:
            regex_results: PII items from regex detection
            llm_results: PII items from LLM detection
            
        Returns:
            Merged and deduplicated list
        """
        # Start with regex results (higher confidence for known patterns)
        merged = list(regex_results)
        
        # Add LLM results that don't overlap
        for llm_item in llm_results:
            is_duplicate = False
            
            for existing in merged:
                # Check for value overlap
                if (llm_item['value'].lower() in existing['value'].lower() or
                    existing['value'].lower() in llm_item['value'].lower()):
                    is_duplicate = True
                    break
                
                # Check for position overlap
                if (llm_item.get('start', -1) >= 0 and 
                    existing.get('start', -1) >= 0):
                    if not (llm_item['end'] <= existing['start'] or 
                            llm_item['start'] >= existing['end']):
                        is_duplicate = True
                        break
            
            if not is_duplicate:
                merged.append(llm_item)
        
        return self._deduplicate(merged)
    
    def mask_value(self, value: str, pii_type: str, level: str = 'full') -> str:
        """
        Mask a PII value.
        
        Args:
            value: Original value
            pii_type: Type of PII
            level: Masking level
            
        Returns:
            Masked value
        """
        return PIIMasker.mask_value(value, pii_type, level)
    
    def get_pii_icon(self, pii_type: str) -> str:
        """
        Get emoji icon for PII type.
        
        Args:
            pii_type: Type of PII
            
        Returns:
            Emoji icon
        """
        icons = {
            'AADHAAR': '🪪',
            'PAN': '💳',
            'PHONE': '📱',
            'EMAIL': '📧',
            'NAME': '👤',
            'ADDRESS': '🏠',
            'DATE_OF_BIRTH': '🎂',
            'IFSC': '🏦',
            'BANK_ACCOUNT': '💰',
            'UHID': '🏥',
            'MEDICAL_CONDITION': '🩺',
            'MEDICATION': '💊'
        }
        return icons.get(pii_type.upper(), '📄')
    
    def get_pii_label(self, pii_type: str) -> str:
        """
        Get human-readable label for PII type.
        
        Args:
            pii_type: Type of PII
            
        Returns:
            Human-readable label
        """
        labels = {
            'AADHAAR': 'Aadhaar Number',
            'PAN': 'PAN Card',
            'PHONE': 'Phone Number',
            'EMAIL': 'Email Address',
            'NAME': 'Person Name',
            'ADDRESS': 'Address',
            'DATE_OF_BIRTH': 'Date of Birth',
            'IFSC': 'IFSC Code',
            'BANK_ACCOUNT': 'Bank Account',
            'UHID': 'Hospital ID',
            'MEDICAL_CONDITION': 'Medical Condition',
            'MEDICATION': 'Medication'
        }
        return labels.get(pii_type.upper(), pii_type)


# ========================================
# Utility Functions
# ========================================

def detect_pii_in_text(text: str, use_llm: bool = True) -> List[Dict]:
    """
    Convenience function to detect PII in text.
    
    Args:
        text: Text to analyze
        use_llm: Whether to use LLM detection
        
    Returns:
        List of detected PII items
    """
    detector = PIIDetector()
    
    # Regex detection
    pii_items = detector.detect_pii_regex(text)
    
    # LLM detection
    if use_llm:
        try:
            from services.llm_service import LLMService
            llm = LLMService()
            
            if llm.check_connection():
                llm_items = llm.detect_pii(text)
                pii_items = detector.merge_pii_results(pii_items, llm_items)
        except Exception as e:
            logger.warning(f"LLM detection skipped: {e}")
    
    return pii_items


def mask_pii_in_text(text: str, pii_items: List[Dict], 
                     level: str = 'full') -> str:
    """
    Mask all PII in text.
    
    Args:
        text: Original text
        pii_items: List of PII items with positions
        level: Masking level
        
    Returns:
        Text with PII masked
    """
    if not pii_items:
        return text
    
    # Sort by start position (reverse order for replacement)
    sorted_items = sorted(pii_items, key=lambda x: x.get('start', 0), reverse=True)
    
    result = text
    masker = PIIMasker()
    
    for item in sorted_items:
        start = item.get('start', -1)
        end = item.get('end', -1)
        
        if start >= 0 and end > start:
            masked = masker.mask_value(item['value'], item['type'], level)
            result = result[:start] + masked + result[end:]
    
    return result