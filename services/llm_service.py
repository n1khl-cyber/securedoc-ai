"""
SecureDoc AI - LLM Service
Ollama integration for local LLM-based PII detection.

Academic Focus:
- AI/ML: Local LLM deployment on edge devices
- NLP: Named Entity Recognition (NER) for healthcare data
- Prompt Engineering: Optimized prompts for PII extraction
- Memory Management: Efficient inference on 4GB RAM

Model: Llama 3.2 1B (quantized for Raspberry Pi)
Framework: Ollama (local inference server)
"""

import os
import re
import json
import logging
import requests
from typing import Dict, List, Optional, Any
from dataclasses import dataclass

# Configure logging
logger = logging.getLogger(__name__)


@dataclass
class PIIEntity:
    """Data class for detected PII entity"""
    type: str
    value: str
    confidence: float = 1.0
    start: int = -1
    end: int = -1
    context: str = ""


class LLMService:
    """
    LLM Service for AI-powered PII detection using Ollama.
    
    Features:
    - Local inference (no cloud dependencies)
    - Optimized prompts for healthcare PII
    - Fallback handling for offline scenarios
    - Memory-efficient processing
    
    Requirements:
    - Ollama installed and running
    - Llama 3.2 1B model pulled
    """
    
    # Default Ollama configuration
    DEFAULT_HOST = 'http://localhost:11434'
    DEFAULT_MODEL = 'llama3.2:1b'
    DEFAULT_TIMEOUT = 300  # 5 minutes (LLM can be slow on Pi)
    
    # PII types to detect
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
    
    # System prompt for PII detection
    SYSTEM_PROMPT = """You are a healthcare data privacy expert. Your task is to identify Personally Identifiable Information (PII) in medical documents.

Identify and extract the following types of PII:
- AADHAAR: 12-digit Indian ID number (format: XXXX XXXX XXXX)
- PAN: Indian tax ID (format: ABCDE1234F - 5 letters, 4 digits, 1 letter)
- PHONE: Indian phone numbers (+91 or 10 digits starting with 6-9)
- EMAIL: Email addresses
- NAME: Full names of patients, doctors, or staff
- ADDRESS: Physical addresses
- DATE_OF_BIRTH: Birth dates in any format
- UHID: Hospital ID numbers (Unique Health ID)
- IFSC: Bank IFSC codes (format: AAAA0XXXXXX)
- BANK_ACCOUNT: Bank account numbers
- MEDICAL_CONDITION: Diseases, diagnoses, health conditions
- MEDICATION: Drug names, prescriptions

For each PII found, respond in this exact JSON format:
{
    "pii_found": [
        {"type": "PII_TYPE", "value": "actual_value", "confidence": 0.95},
        ...
    ]
}

Only include items you are confident about. If no PII is found, return:
{"pii_found": []}

Be thorough but precise. Extract exact values as they appear in the text."""
    
    def __init__(self, host: str = None, model: str = None, timeout: int = None):
        """
        Initialize LLM Service.
        
        Args:
            host: Ollama server URL
            model: Model name to use
            timeout: Request timeout in seconds
        """
        self.host = host or os.environ.get('OLLAMA_HOST', self.DEFAULT_HOST)
        self.model = model or os.environ.get('OLLAMA_MODEL', self.DEFAULT_MODEL)
        self.timeout = timeout or self.DEFAULT_TIMEOUT
        
        # API endpoints
        self.generate_url = f"{self.host}/api/generate"
        self.tags_url = f"{self.host}/api/tags"
        
        logger.info(f"LLM Service initialized (model: {self.model}, host: {self.host})")
    
    def check_connection(self) -> bool:
        """
        Check if Ollama server is running and model is available.
        
        Returns:
            True if connection successful
        """
        try:
            response = requests.get(self.tags_url, timeout=5)
            
            if response.status_code == 200:
                data = response.json()
                models = [m['name'] for m in data.get('models', [])]
                
                # Check if our model is available
                model_name = self.model.split(':')[0]
                if any(model_name in m for m in models):
                    logger.info(f"Ollama connected, model {self.model} available")
                    return True
                else:
                    logger.warning(f"Model {self.model} not found. Available: {models}")
                    return False
            
            return False
            
        except requests.exceptions.RequestException as e:
            logger.error(f"Ollama connection failed: {e}")
            return False
    
    def detect_pii(self, text: str, max_length: int = 4000) -> List[Dict]:
        """
        Detect PII in text using LLM.
        
        Args:
            text: Text to analyze
            max_length: Maximum text length to process (for memory)
            
        Returns:
            List of detected PII items
        """
        if not text or not text.strip():
            return []
        
        # Truncate text if too long (memory constraint)
        if len(text) > max_length:
            logger.warning(f"Text truncated from {len(text)} to {max_length} chars")
            text = text[:max_length]
        
        try:
            # Build prompt
            user_prompt = f"""Analyze the following document text and identify all PII:

---
{text}
---

Extract all PII and respond with JSON only."""
            
            # Call Ollama
            response = self._generate(user_prompt)
            
            if not response:
                logger.warning("Empty response from LLM")
                return []
            
            # Parse response
            pii_items = self._parse_llm_response(response, text)
            
            logger.info(f"LLM detected {len(pii_items)} PII items")
            return pii_items
            
        except Exception as e:
            logger.error(f"LLM PII detection failed: {e}")
            return []
    
    def _generate(self, prompt: str, temperature: float = 0.1) -> Optional[str]:
        """
        Generate response from Ollama.
        
        Args:
            prompt: User prompt
            temperature: LLM temperature (lower = more deterministic)
            
        Returns:
            Generated text or None
        """
        payload = {
            'model': self.model,
            'prompt': prompt,
            'system': self.SYSTEM_PROMPT,
            'stream': False,
            'options': {
                'temperature': temperature,
                'num_predict': 1024,  # Limit output tokens
                'top_p': 0.9,
                'num_ctx': 2048  # Context window (limited for memory)
            }
        }
        
        try:
            logger.debug(f"Sending request to Ollama ({len(prompt)} chars)")
            
            response = requests.post(
                self.generate_url,
                json=payload,
                timeout=self.timeout
            )
            
            if response.status_code == 200:
                data = response.json()
                return data.get('response', '')
            else:
                logger.error(f"Ollama error: {response.status_code} - {response.text}")
                return None
                
        except requests.exceptions.Timeout:
            logger.error("Ollama request timed out")
            return None
        except requests.exceptions.RequestException as e:
            logger.error(f"Ollama request failed: {e}")
            return None
    
    def _parse_llm_response(self, response: str, original_text: str) -> List[Dict]:
        """
        Parse LLM response to extract PII items.
        
        Args:
            response: LLM response text
            original_text: Original document text (for position finding)
            
        Returns:
            List of PII dictionaries
        """
        pii_items = []
        
        try:
            # Try to extract JSON from response
            json_match = re.search(r'\{[\s\S]*\}', response)
            
            if json_match:
                json_str = json_match.group()
                data = json.loads(json_str)
                
                pii_found = data.get('pii_found', [])
                
                for item in pii_found:
                    pii_type = item.get('type', '').upper()
                    value = item.get('value', '').strip()
                    confidence = item.get('confidence', 0.8)
                    
                    # Validate
                    if not value or len(value) < 2:
                        continue
                    
                    if pii_type not in self.PII_TYPES:
                        # Try to map to known type
                        pii_type = self._map_pii_type(pii_type)
                        if not pii_type:
                            continue
                    
                    # Find position in original text
                    start = original_text.find(value)
                    end = start + len(value) if start >= 0 else -1
                    
                    pii_items.append({
                        'type': pii_type,
                        'value': value,
                        'confidence': float(confidence),
                        'start': start,
                        'end': end,
                        'source': 'llm'
                    })
            
        except json.JSONDecodeError as e:
            logger.warning(f"Failed to parse LLM JSON response: {e}")
            # Try fallback parsing
            pii_items = self._fallback_parse(response, original_text)
        
        return pii_items
    
    def _fallback_parse(self, response: str, original_text: str) -> List[Dict]:
        """
        Fallback parsing when JSON extraction fails.
        Uses regex to find PII mentions in response.
        
        Args:
            response: LLM response text
            original_text: Original document text
            
        Returns:
            List of PII dictionaries
        """
        pii_items = []
        
        # Pattern to find "TYPE: value" or "TYPE - value"
        pattern = r'(AADHAAR|PAN|PHONE|EMAIL|NAME|ADDRESS|DOB|UHID|IFSC)[:\-\s]+([^\n,]+)'
        
        matches = re.findall(pattern, response, re.IGNORECASE)
        
        for pii_type, value in matches:
            value = value.strip().strip('"\'')
            if len(value) >= 2:
                start = original_text.find(value)
                pii_items.append({
                    'type': pii_type.upper(),
                    'value': value,
                    'confidence': 0.6,  # Lower confidence for fallback
                    'start': start,
                    'end': start + len(value) if start >= 0 else -1,
                    'source': 'llm_fallback'
                })
        
        return pii_items
    
    def _map_pii_type(self, pii_type: str) -> Optional[str]:
        """Map alternative PII type names to standard types"""
        mappings = {
            'AADHAR': 'AADHAAR',
            'ADHAAR': 'AADHAAR',
            'UID': 'AADHAAR',
            'PANCARD': 'PAN',
            'PAN_CARD': 'PAN',
            'MOBILE': 'PHONE',
            'PHONE_NUMBER': 'PHONE',
            'TELEPHONE': 'PHONE',
            'MAIL': 'EMAIL',
            'EMAIL_ADDRESS': 'EMAIL',
            'PATIENT_NAME': 'NAME',
            'DOCTOR_NAME': 'NAME',
            'FULL_NAME': 'NAME',
            'DOB': 'DATE_OF_BIRTH',
            'BIRTH_DATE': 'DATE_OF_BIRTH',
            'BIRTHDATE': 'DATE_OF_BIRTH',
            'HOSPITAL_ID': 'UHID',
            'MRN': 'UHID',
            'PATIENT_ID': 'UHID',
            'DISEASE': 'MEDICAL_CONDITION',
            'DIAGNOSIS': 'MEDICAL_CONDITION',
            'CONDITION': 'MEDICAL_CONDITION',
            'DRUG': 'MEDICATION',
            'MEDICINE': 'MEDICATION',
            'PRESCRIPTION': 'MEDICATION'
        }
        return mappings.get(pii_type.upper())
    
    def analyze_document_type(self, text: str) -> Dict:
        """
        Analyze document to determine its type.
        
        Args:
            text: Document text
            
        Returns:
            Dict with document type and confidence
        """
        prompt = """Analyze this document and determine its type. 
Respond with JSON: {"type": "TYPE", "confidence": 0.95}

Possible types:
- PRESCRIPTION: Medical prescription
- LAB_REPORT: Laboratory test results
- DISCHARGE_SUMMARY: Hospital discharge summary
- MEDICAL_CERTIFICATE: Medical fitness certificate
- INSURANCE_CLAIM: Insurance claim form
- PATIENT_RECORD: General patient record
- REFERRAL: Doctor referral letter
- OTHER: Unknown document type

Document text:
---
""" + text[:2000] + """
---"""
        
        try:
            response = self._generate(prompt)
            
            if response:
                json_match = re.search(r'\{[^}]+\}', response)
                if json_match:
                    return json.loads(json_match.group())
            
            return {'type': 'OTHER', 'confidence': 0.5}
            
        except Exception as e:
            logger.error(f"Document type analysis failed: {e}")
            return {'type': 'OTHER', 'confidence': 0.0}
    
    def get_model_info(self) -> Dict:
        """Get information about the current model"""
        try:
            response = requests.get(self.tags_url, timeout=5)
            
            if response.status_code == 200:
                data = response.json()
                for model in data.get('models', []):
                    if self.model in model.get('name', ''):
                        return {
                            'name': model.get('name'),
                            'size': model.get('size'),
                            'modified': model.get('modified_at'),
                            'available': True
                        }
            
            return {'name': self.model, 'available': False}
            
        except Exception as e:
            return {'name': self.model, 'available': False, 'error': str(e)}


# ========================================
# Utility Functions
# ========================================

def check_ollama_status() -> Dict:
    """Check Ollama server status"""
    service = LLMService()
    
    return {
        'connected': service.check_connection(),
        'host': service.host,
        'model': service.model,
        'model_info': service.get_model_info()
    }


def pull_model(model_name: str = 'llama3.2:1b') -> bool:
    """Pull a model from Ollama registry"""
    try:
        host = os.environ.get('OLLAMA_HOST', 'http://localhost:11434')
        response = requests.post(
            f"{host}/api/pull",
            json={'name': model_name},
            timeout=600  # 10 minutes for download
        )
        return response.status_code == 200
    except Exception as e:
        logger.error(f"Failed to pull model: {e}")
        return False