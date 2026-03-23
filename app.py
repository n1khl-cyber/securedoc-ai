"""
SecureDoc AI - Main Flask Application
Healthcare Document Privacy System for Raspberry Pi 5

Academic Project Demonstrating:
1. Embedded Systems: Raspberry Pi optimization, memory management
2. AI/ML: Local LLM (Ollama + Llama 3.2 1B) for PII detection
3. Cryptography: AES-256 encryption, PBKDF2 key derivation

Author: [Your Name]
University: [Your University]
"""

import os
import sys
import uuid
import json
import logging
import secrets
import gc
from datetime import datetime, timedelta
from functools import wraps
from typing import Optional, Dict, List, Any

from flask import (
    Flask, render_template, request, redirect, url_for,
    flash, session, jsonify, send_file, abort, g, Response
)
from werkzeug.utils import secure_filename
from werkzeug.security import check_password_hash

# Local imports
from config import Config, get_config
from utils.database import DatabaseManager, get_db
from utils.auth import (
    AuthManager, login_required, role_required, 
    permission_required, init_auth_context
)
from utils.validators import Validators, validate_request_json

# ========================================
# Application Factory
# ========================================

def create_app(config_class=None):
    """
    Application factory pattern for Flask app creation.
    
    Args:
        config_class: Configuration class to use
        
    Returns:
        Configured Flask application
    """
    app = Flask(__name__)
    
    # Load configuration
    if config_class is None:
        config_class = get_config()
    
    app.config.from_object(config_class)
    config_class.init_app(app)
    
    # Configure logging
    configure_logging(app)
    
    # Initialize database
    with app.app_context():
        db = get_db()
        db.initialize_database()
    
    # Initialize auth context processors
    init_auth_context(app)
    
    # Register error handlers
    register_error_handlers(app)
    
    # Register routes
    register_routes(app)
    
    # Register teardown
    @app.teardown_appcontext
    def close_db_connection(exception):
        """Close database connection after each request"""
        db = get_db()
        db.close_connection()
        # Force garbage collection on Pi to free memory
        if exception is None:
            gc.collect()
    
    app.logger.info("SecureDoc AI application initialized successfully")
    
    return app


def configure_logging(app):
    """Configure application logging"""
    log_level = getattr(logging, app.config.get('LOG_LEVEL', 'INFO'))
    
    # Console handler
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setLevel(log_level)
    console_formatter = logging.Formatter(
        '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )
    console_handler.setFormatter(console_formatter)
    
    # File handler
    log_file = app.config.get('LOG_FILE', 'securedoc.log')
    file_handler = logging.FileHandler(log_file)
    file_handler.setLevel(log_level)
    file_handler.setFormatter(console_formatter)
    
    # Apply to app logger
    app.logger.addHandler(console_handler)
    app.logger.addHandler(file_handler)
    app.logger.setLevel(log_level)
    
    # Also configure root logger for libraries
    logging.basicConfig(level=log_level, handlers=[console_handler])


def register_error_handlers(app):
    """Register error handlers"""
    
    @app.errorhandler(400)
    def bad_request(error):
        if request.is_json:
            return jsonify({'error': 'Bad request', 'message': str(error)}), 400
        flash('Bad request. Please check your input.', 'danger')
        return redirect(url_for('index'))
    
    @app.errorhandler(403)
    def forbidden(error):
        if request.is_json:
            return jsonify({'error': 'Forbidden', 'message': 'Access denied'}), 403
        flash('You do not have permission to access this resource.', 'danger')
        return redirect(url_for('index'))
    
    @app.errorhandler(404)
    def not_found(error):
        if request.is_json:
            return jsonify({'error': 'Not found'}), 404
        flash('The requested page was not found.', 'warning')
        return redirect(url_for('index'))
    
    @app.errorhandler(500)
    def internal_error(error):
        app.logger.error(f"Internal server error: {error}")
        if request.is_json:
            return jsonify({'error': 'Internal server error'}), 500
        flash('An internal error occurred. Please try again.', 'danger')
        return redirect(url_for('index'))


# ========================================
# Route Registration
# ========================================

def register_routes(app):
    """Register all application routes"""
    
    # ========================================
    # Public Routes
    # ========================================
    
    @app.route('/login', methods=['GET', 'POST'])
    def login():
        """User login page"""
        # Redirect if already logged in
        if AuthManager.is_logged_in():
            return redirect_by_role()
        
        if request.method == 'POST':
            username = request.form.get('username', '').strip()
            password = request.form.get('password', '')
            
            if not username or not password:
                flash('Please enter both username and password.', 'warning')
                return render_template('login.html')
            
            user = AuthManager.authenticate(username, password)
            
            if user:
                AuthManager.login_user(user)
                flash(f'Welcome back, {user.get("full_name", username)}!', 'success')
                
                # Redirect to intended page or default by role
                next_page = request.args.get('next')
                if next_page and next_page.startswith('/'):
                    return redirect(next_page)
                return redirect_by_role()
            else:
                flash('Invalid username or password.', 'danger')
        
        return render_template('login.html')
    
    @app.route('/logout')
    def logout():
        """User logout"""
        AuthManager.logout_user()
        flash('You have been logged out successfully.', 'info')
        return redirect(url_for('login'))
    
    @app.route('/share/<token>', methods=['GET'])
    def view_share(token):
        """Public share link view"""
        db = get_db()
        share = db.get_share_link(token)
        
        if not share:
            flash('This share link is invalid or has expired.', 'danger')
            return render_template('share.html', error=True)
        
        # Check expiry
        if not share['never_expires'] and share['expires_at']:
            expiry = datetime.fromisoformat(share['expires_at'])
            if datetime.now() > expiry:
                flash('This share link has expired.', 'warning')
                return render_template('share.html', error=True, expired=True)
        
        # Check if PIN required
        if share['has_pin']:
            return render_template('share.html', 
                                   token=token, 
                                   requires_pin=True,
                                   share=share)
        
        # No PIN required, show document
        return render_share_document(share, db)
    
    @app.route('/share/<token>/verify', methods=['POST'])
    def verify_share_pin(token):
        """Verify share link PIN"""
        db = get_db()
        share = db.get_share_link(token)
        
        if not share:
            return jsonify({'success': False, 'message': 'Invalid share link'}), 404
        
        pin = request.form.get('pin', '')
        
        # Validate PIN format
        valid, msg = Validators.validate_pin(pin, 4)
        if not valid:
            return jsonify({'success': False, 'message': msg}), 400
        
        # Import encryption service for PIN verification
        from services.encryption import EncryptionService
        enc_service = EncryptionService()
        
        if not enc_service.verify_pin(pin, share['pin_hash']):
            # Log failed attempt
            db.log_audit(
                action='share_pin_failed',
                resource_type='share',
                resource_id=share['id'],
                details=f'Failed PIN attempt for token: {token[:8]}...',
                ip_address=request.remote_addr
            )
            return jsonify({'success': False, 'message': 'Incorrect PIN'}), 401
        
        # PIN correct, increment access count
        db.increment_share_access(token)
        
        # Store verification in session
        session[f'share_verified_{token}'] = True
        
        return jsonify({'success': True, 'redirect': url_for('view_share_document', token=token)})
    
    @app.route('/share/<token>/document')
    def view_share_document(token):
        """View shared document after PIN verification"""
        db = get_db()
        share = db.get_share_link(token)
        
        if not share:
            flash('Invalid share link.', 'danger')
            return redirect(url_for('login'))
        
        # Check PIN verification if required
        if share['has_pin'] and not session.get(f'share_verified_{token}'):
            return redirect(url_for('view_share', token=token))
        
        return render_share_document(share, db)
    
    @app.route('/share/<token>/download')
    def download_share(token):
        """Download shared document"""
        db = get_db()
        share = db.get_share_link(token)
        
        if not share:
            abort(404)
        
        # Check PIN verification
        if share['has_pin'] and not session.get(f'share_verified_{token}'):
            abort(403)
        
        # Get redacted document
        if share['redacted_document_id']:
            redacted = db.get_redacted_document(share['redacted_document_id'])
            if redacted and os.path.exists(redacted['file_path']):
                # Log download
                db.log_audit(
                    action='share_download',
                    resource_type='share',
                    resource_id=share['id'],
                    ip_address=request.remote_addr
                )
                
                return send_file(
                    redacted['file_path'],
                    as_attachment=True,
                    download_name=redacted['filename']
                )
        
        abort(404)
    
    # ========================================
    # Protected Routes - Upload (Admin, Reception)
    # ========================================
    
    @app.route('/')
    @login_required
    def index():
        """Main page - Upload for admin/reception, redirect for doctor"""
        user_role = AuthManager.get_user_role()
        
        if user_role == 'doctor':
            return redirect(url_for('dashboard'))
        
        db = get_db()
        user_id = session.get('user_id')
        
        # Get recent documents
        recent_docs = db.get_documents_by_user(user_id, limit=10)
        
        return render_template('index.html', 
                               recent_documents=recent_docs,
                               allowed_extensions=Config.ALLOWED_EXTENSIONS)
    
    @app.route('/upload', methods=['POST'])
    @login_required
    @role_required('admin', 'reception')
    def upload_file():
        """Handle file upload"""
        if 'file' not in request.files:
            flash('No file selected.', 'warning')
            return redirect(url_for('index'))
        
        file = request.files['file']
        
        if file.filename == '':
            flash('No file selected.', 'warning')
            return redirect(url_for('index'))
        
        # Validate file
        valid, msg = Validators.validate_file(file)
        if not valid:
            flash(msg, 'danger')
            return redirect(url_for('index'))
        
        # Generate secure filename
        original_filename = file.filename
        file_ext = original_filename.rsplit('.', 1)[1].lower()
        stored_filename = f"{uuid.uuid4().hex}.{file_ext}"
        
        # Save file
        file_path = os.path.join(app.config['UPLOAD_FOLDER'], stored_filename)
        file.save(file_path)
        
        # Get file size
        file_size = os.path.getsize(file_path)
        
        # Create database record
        db = get_db()
        user_id = session.get('user_id')
        
        doc_id = db.create_document(
            original_filename=original_filename,
            stored_filename=stored_filename,
            file_type=file_ext,
            file_size=file_size,
            uploaded_by=user_id
        )
        
        # Log audit
        db.log_audit(
            action='document_upload',
            user_id=user_id,
            username=session.get('username'),
            resource_type='document',
            resource_id=doc_id,
            details=f'Uploaded: {original_filename}',
            ip_address=request.remote_addr
        )
        
        flash('File uploaded successfully! Processing...', 'success')
        
        # Redirect to edit page for processing
        return redirect(url_for('edit_document', doc_id=doc_id))
    
    # ========================================
    # Protected Routes - Edit/Redact (Admin, Reception)
    # ========================================
    
    @app.route('/edit/<int:doc_id>')
    @login_required
    @role_required('admin', 'reception')
    def edit_document(doc_id):
        """Edit/Redact document page"""
        db = get_db()
        document = db.get_document(doc_id)
        
        if not document:
            flash('Document not found.', 'danger')
            return redirect(url_for('index'))
        
        # Get PII detections
        pii_items = db.get_pii_detections(doc_id)
        
        # Get file path for preview
        file_path = os.path.join(app.config['UPLOAD_FOLDER'], document['stored_filename'])
        
        # Check if processing is needed
        needs_processing = document['status'] in ['uploaded', 'processing']
        
        # Get redacted versions if any
        redacted_docs = db.get_redacted_documents_for_doc(doc_id)
        
        # Get share links
        share_links = db.get_share_links_for_document(doc_id)
        
        return render_template('edit.html',
                               document=document,
                               pii_items=pii_items,
                               needs_processing=needs_processing,
                               redacted_documents=redacted_docs,
                               share_links=share_links,
                               redaction_levels=Config.REDACTION_LEVELS,
                               expiry_options=list(Config.SHARE_EXPIRY_OPTIONS.keys()))
    
    @app.route('/edit/<int:doc_id>/process', methods=['POST'])
    @login_required
    @role_required('admin', 'reception')
    def process_document(doc_id):
        """Process document: OCR + PII Detection"""
        db = get_db()
        document = db.get_document(doc_id)
        
        if not document:
            return jsonify({'success': False, 'message': 'Document not found'}), 404
        
        try:
            # Update status to processing
            db.update_document_status(doc_id, 'processing')
            
            file_path = os.path.join(app.config['UPLOAD_FOLDER'], document['stored_filename'])
            
            # Import services
            from services.ocr_service import OCRService
            from services.llm_service import LLMService
            from services.pii_detector import PIIDetector
            
            # Step 1: OCR
            app.logger.info(f"Starting OCR for document {doc_id}")
            ocr_service = OCRService()
            ocr_result = ocr_service.extract_text(file_path)
            
            if not ocr_result['success']:
                raise Exception(f"OCR failed: {ocr_result.get('error', 'Unknown error')}")
            
            ocr_text = ocr_result['text']
            page_count = ocr_result.get('page_count', 1)
            
            # Update document with OCR text
            db.update_document_ocr(doc_id, ocr_text, page_count)
            
            # Step 2: PII Detection (Regex + LLM)
            app.logger.info(f"Starting PII detection for document {doc_id}")
            pii_detector = PIIDetector()
            
            # Regex-based detection first
            pii_items = pii_detector.detect_pii_regex(ocr_text)
            
            # LLM-based detection for additional context
            try:
                llm_service = LLMService()
                llm_pii = llm_service.detect_pii(ocr_text)
                
                # Merge LLM findings with regex findings
                pii_items = pii_detector.merge_pii_results(pii_items, llm_pii)
            except Exception as llm_error:
                app.logger.warning(f"LLM detection failed, using regex only: {llm_error}")
            
            # Step 3: Save PII detections to database
            for pii in pii_items:
                masked_value = pii_detector.mask_value(
                    pii['value'], 
                    pii['type'], 
                    'full'
                )
                
                db.add_pii_detection(
                    document_id=doc_id,
                    pii_type=pii['type'],
                    original_value=pii['value'],
                    masked_value=masked_value,
                    confidence=pii.get('confidence', 1.0),
                    start_pos=pii.get('start'),
                    end_pos=pii.get('end'),
                    page_number=pii.get('page', 1)
                )
            
            # Update document status
            db.update_document_status(doc_id, 'pii_detected')
            
            # Log audit
            db.log_audit(
                action='document_processed',
                user_id=session.get('user_id'),
                username=session.get('username'),
                resource_type='document',
                resource_id=doc_id,
                details=f'Found {len(pii_items)} PII items',
                ip_address=request.remote_addr
            )
            
            # Force garbage collection after processing
            gc.collect()
            
            return jsonify({
                'success': True,
                'message': f'Processing complete. Found {len(pii_items)} PII items.',
                'pii_count': len(pii_items),
                'page_count': page_count
            })
            
        except Exception as e:
            app.logger.error(f"Document processing failed: {e}")
            db.update_document_status(doc_id, 'error', str(e))
            return jsonify({
                'success': False,
                'message': f'Processing failed: {str(e)}'
            }), 500
    
    @app.route('/edit/<int:doc_id>/redact', methods=['POST'])
    @login_required
    @role_required('admin', 'reception')
    def apply_redaction(doc_id):
        """Apply redaction to document"""
        db = get_db()
        document = db.get_document(doc_id)
        
        if not document:
            return jsonify({'success': False, 'message': 'Document not found'}), 404
        
        try:
            # Get redaction data from request
            redaction_data = request.get_json()
            
            if not redaction_data or 'items' not in redaction_data:
                return jsonify({'success': False, 'message': 'No redaction data provided'}), 400
            
            items = redaction_data['items']
            
            # Validate redaction request
            valid, msg = Validators.validate_pii_redaction_request(items)
            if not valid:
                return jsonify({'success': False, 'message': msg}), 400
            
            # Import services
            from services.pii_detector import PIIDetector
            from services.redactor import RedactorService
            
            pii_detector = PIIDetector()
            
            # Update PII detection records with new redaction levels
            update_items = []
            for item in items:
                pii_record = db.fetch_one(
                    "SELECT * FROM pii_detections WHERE id = ? AND document_id = ?",
                    (item['id'], doc_id)
                )
                
                if pii_record:
                    # Calculate masked value
                    masked_value = pii_detector.mask_value(
                        pii_record['original_value'],
                        pii_record['pii_type'],
                        item.get('level', 'full')
                    )
                    
                    update_items.append({
                        'id': item['id'],
                        'level': item.get('level', 'full'),
                        'selected': item.get('selected', True),
                        'masked_value': masked_value
                    })
            
            # Batch update PII records
            db.update_pii_redaction_levels(doc_id, update_items)
            
            # Generate redacted document
            file_path = os.path.join(app.config['UPLOAD_FOLDER'], document['stored_filename'])
            
            redactor = RedactorService()
            
            # Get updated PII items
            pii_items = db.get_pii_detections(doc_id)
            selected_pii = [p for p in pii_items if p['is_selected']]
            
            # Create redacted file
            redacted_filename = f"redacted_{uuid.uuid4().hex[:8]}_{document['original_filename']}"
            redacted_path = os.path.join(app.config['PROCESSED_FOLDER'], redacted_filename)
            
            redact_result = redactor.redact_document(
                input_path=file_path,
                output_path=redacted_path,
                pii_items=selected_pii,
                file_type=document['file_type']
            )
            
            if not redact_result['success']:
                raise Exception(redact_result.get('error', 'Redaction failed'))
            
            # Save redacted document record
            redacted_size = os.path.getsize(redacted_path)
            
            redacted_doc_id = db.create_redacted_document(
                document_id=doc_id,
                filename=redacted_filename,
                file_path=redacted_path,
                file_size=redacted_size,
                tier=1
            )
            
            # Mark PII as redacted
            db.mark_pii_redacted(doc_id)
            
            # Update document status
            db.update_document_status(doc_id, 'redacted')
            
            # Log audit
            db.log_audit(
                action='document_redacted',
                user_id=session.get('user_id'),
                username=session.get('username'),
                resource_type='document',
                resource_id=doc_id,
                details=f'Redacted {len(selected_pii)} PII items',
                ip_address=request.remote_addr
            )
            
            # Force garbage collection
            gc.collect()
            
            return jsonify({
                'success': True,
                'message': 'Redaction applied successfully',
                'redacted_document_id': redacted_doc_id,
                'redacted_filename': redacted_filename
            })
            
        except Exception as e:
            app.logger.error(f"Redaction failed: {e}")
            return jsonify({
                'success': False,
                'message': f'Redaction failed: {str(e)}'
            }), 500
    
    @app.route('/edit/<int:doc_id>/share', methods=['POST'])
    @login_required
    @role_required('admin', 'reception')
    def create_share_link(doc_id):
        """Create share link for document"""
        db = get_db()
        document = db.get_document(doc_id)
        
        if not document:
            return jsonify({'success': False, 'message': 'Document not found'}), 404
        
        try:
            data = request.get_json()
            
            # Get options
            use_pin = data.get('use_pin', False)
            expiry_option = data.get('expiry', '24h')
            redacted_doc_id = data.get('redacted_document_id')
            
            # Validate expiry
            valid, msg = Validators.validate_expiry(expiry_option)
            if not valid:
                return jsonify({'success': False, 'message': msg}), 400
            
            # Generate token
            token = secrets.token_urlsafe(Config.SHARE_LINK_LENGTH)
            
            # Calculate expiry
            expiry_delta = Config.SHARE_EXPIRY_OPTIONS.get(expiry_option)
            expires_at = None
            never_expires = expiry_option == 'never'
            
            if expiry_delta:
                expires_at = datetime.now() + expiry_delta
            
            # Generate PIN if requested
            pin = None
            pin_hash = None
            
            if use_pin:
                from services.encryption import EncryptionService
                enc_service = EncryptionService()
                pin = enc_service.generate_pin()
                pin_hash = enc_service.hash_pin(pin)
            
            # Create share link record
            share_id = db.create_share_link(
                token=token,
                document_id=doc_id,
                created_by=session.get('user_id'),
                redacted_document_id=redacted_doc_id,
                pin_hash=pin_hash,
                expires_at=expires_at.isoformat() if expires_at else None,
                never_expires=1 if never_expires else 0
            )
            
            # Generate full URL
            share_url = url_for('view_share', token=token, _external=True)
            
            # Generate QR code
            from services.qr_generator import QRGenerator
            qr_gen = QRGenerator()
            qr_base64 = qr_gen.generate_base64(share_url)
            
            # Log audit
            db.log_audit(
                action='share_created',
                user_id=session.get('user_id'),
                username=session.get('username'),
                resource_type='share',
                resource_id=share_id,
                details=f'Share link created for document {doc_id}',
                ip_address=request.remote_addr
            )
            
            return jsonify({
                'success': True,
                'share_url': share_url,
                'token': token,
                'pin': pin,
                'expires_at': expires_at.isoformat() if expires_at else None,
                'never_expires': never_expires,
                'qr_code': qr_base64
            })
            
        except Exception as e:
            app.logger.error(f"Share link creation failed: {e}")
            return jsonify({
                'success': False,
                'message': f'Failed to create share link: {str(e)}'
            }), 500
    
    # ========================================
    # Protected Routes - Dashboard (Admin, Doctor)
    # ========================================
    
    @app.route('/dashboard')
    @login_required
    @role_required('admin', 'doctor')
    def dashboard():
        """Dashboard with statistics and recent activity"""
        db = get_db()
        
        # Get statistics
        doc_stats = db.get_document_stats()
        pii_stats = db.get_pii_stats()
        active_shares = db.get_active_shares_count()
        user_count = len(db.get_all_users())
        
        # Get recent documents
        recent_docs = db.get_all_documents(limit=10)
        
        # Get recent activity
        recent_activity = db.get_recent_activity(limit=15)
        
        # Get PII type breakdown
        pii_breakdown = db.fetch_all("""
            SELECT pii_type, COUNT(*) as count 
            FROM pii_detections 
            GROUP BY pii_type 
            ORDER BY count DESC 
            LIMIT 10
        """)
        
        # Get documents by status
        status_breakdown = db.fetch_all("""
            SELECT status, COUNT(*) as count 
            FROM documents 
            GROUP BY status
        """)
        
        return render_template('dashboard.html',
                               doc_stats=doc_stats,
                               pii_stats=pii_stats,
                               active_shares=active_shares,
                               user_count=user_count,
                               recent_documents=recent_docs,
                               recent_activity=recent_activity,
                               pii_breakdown=pii_breakdown,
                               status_breakdown=status_breakdown)
    
    # ========================================
    # Protected Routes - Admin Panel (Admin Only)
    # ========================================
    
    @app.route('/admin/users')
    @login_required
    @role_required('admin')
    def admin_users():
        """User management page"""
        db = get_db()
        users = db.get_all_users(include_inactive=True)
        
        return render_template('admin/users.html',
                               users=users,
                               roles=['admin', 'reception', 'doctor'])
    
    @app.route('/admin/users/create', methods=['POST'])
    @login_required
    @role_required('admin')
    def admin_create_user():
        """Create new user"""
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        role = request.form.get('role', '')
        full_name = request.form.get('full_name', '').strip()
        email = request.form.get('email', '').strip()
        
        # Validate inputs
        errors = {}
        
        valid, msg = Validators.validate_username(username)
        if not valid:
            errors['username'] = msg
        
        valid, msg = Validators.validate_password(password)
        if not valid:
            errors['password'] = msg
        
        valid, msg = Validators.validate_role(role)
        if not valid:
            errors['role'] = msg
        
        if email:
            valid, msg = Validators.validate_email(email)
            if not valid:
                errors['email'] = msg
        
        if errors:
            for field, msg in errors.items():
                flash(f'{field}: {msg}', 'danger')
            return redirect(url_for('admin_users'))
        
        # Create user
        success, message, user_id = AuthManager.create_user(
            username=username,
            password=password,
            role=role,
            full_name=full_name or None,
            email=email or None,
            created_by=session.get('user_id')
        )
        
        if success:
            flash(f'User "{username}" created successfully.', 'success')
        else:
            flash(message, 'danger')
        
        return redirect(url_for('admin_users'))
    
    @app.route('/admin/users/<int:user_id>/delete', methods=['POST'])
    @login_required
    @role_required('admin')
    def admin_delete_user(user_id):
        """Delete (deactivate) user"""
        success, message = AuthManager.delete_user(
            user_id=user_id,
            deleted_by=session.get('user_id')
        )
        
        if success:
            flash(message, 'success')
        else:
            flash(message, 'danger')
        
        return redirect(url_for('admin_users'))
    
    @app.route('/admin/users/<int:user_id>/toggle', methods=['POST'])
    @login_required
    @role_required('admin')
    def admin_toggle_user(user_id):
        """Toggle user active status"""
        db = get_db()
        user = db.get_user_by_id(user_id)
        
        if not user:
            flash('User not found.', 'danger')
            return redirect(url_for('admin_users'))
        
        # Can't deactivate yourself
        if user_id == session.get('user_id'):
            flash('Cannot deactivate your own account.', 'danger')
            return redirect(url_for('admin_users'))
        
        new_status = 0 if user['active'] else 1
        db.update_user(user_id, active=new_status)
        
        action = 'activated' if new_status else 'deactivated'
        flash(f'User "{user["username"]}" {action}.', 'success')
        
        # Log audit
        db.log_audit(
            action=f'user_{action}',
            user_id=session.get('user_id'),
            username=session.get('username'),
            resource_type='user',
            resource_id=user_id,
            ip_address=request.remote_addr
        )
        
        return redirect(url_for('admin_users'))
    
    @app.route('/admin/audit')
    @login_required
    @role_required('admin')
    def admin_audit():
        """View audit logs"""
        db = get_db()
        
        # Get filter parameters
        action_filter = request.args.get('action')
        limit = request.args.get('limit', 100, type=int)
        
        logs = db.get_audit_logs(limit=limit, action=action_filter)
        
        # Get unique actions for filter dropdown
        actions = db.fetch_all("SELECT DISTINCT action FROM audit_logs ORDER BY action")
        
        return render_template('admin/audit.html',
                               logs=logs,
                               actions=[a['action'] for a in actions],
                               current_filter=action_filter)
    
    # ========================================
    # API Routes
    # ========================================
    
    @app.route('/api/status')
    def api_status():
        """System status check"""
        status = {
            'status': 'online',
            'timestamp': datetime.now().isoformat(),
            'version': '1.0.0'
        }
        
        # Check Ollama
        try:
            from services.llm_service import LLMService
            llm = LLMService()
            ollama_status = llm.check_connection()
            status['ollama'] = 'connected' if ollama_status else 'disconnected'
        except:
            status['ollama'] = 'error'
        
        # Check database
        try:
            db = get_db()
            db.fetch_one("SELECT 1")
            status['database'] = 'connected'
        except:
            status['database'] = 'error'
        
        return jsonify(status)
    
    @app.route('/api/document/<int:doc_id>')
    @login_required
    def api_get_document(doc_id):
        """Get document details"""
        db = get_db()
        document = db.get_document(doc_id)
        
        if not document:
            return jsonify({'error': 'Document not found'}), 404
        
        pii_items = db.get_pii_detections(doc_id)
        
        return jsonify({
            'document': dict(document),
            'pii_items': [dict(p) for p in pii_items]
        })
    
    @app.route('/api/document/<int:doc_id>/preview')
    @login_required
    def api_document_preview(doc_id):
        """Get document preview image"""
        db = get_db()
        document = db.get_document(doc_id)
        
        if not document:
            abort(404)
        
        file_path = os.path.join(app.config['UPLOAD_FOLDER'], document['stored_filename'])
        
        if not os.path.exists(file_path):
            abort(404)
        
        # For images, return directly
        if document['file_type'] in ['png', 'jpg', 'jpeg', 'bmp']:
            return send_file(file_path)
        
        # For PDF, generate preview
        if document['file_type'] == 'pdf':
            from services.ocr_service import OCRService
            ocr = OCRService()
            preview_path = ocr.pdf_to_image(file_path, page=0)
            
            if preview_path and os.path.exists(preview_path):
                return send_file(preview_path)
        
        abort(404)
    
    @app.route('/api/pii/<int:doc_id>/mask-preview', methods=['POST'])
    @login_required
    def api_mask_preview(doc_id):
        """Preview mask for a PII item with different levels"""
        data = request.get_json()
        
        pii_id = data.get('pii_id')
        level = data.get('level', 'full')
        
        db = get_db()
        pii_item = db.fetch_one(
            "SELECT * FROM pii_detections WHERE id = ? AND document_id = ?",
            (pii_id, doc_id)
        )
        
        if not pii_item:
            return jsonify({'error': 'PII item not found'}), 404
        
        from services.pii_detector import PIIDetector
        detector = PIIDetector()
        
        masked = detector.mask_value(
            pii_item['original_value'],
            pii_item['pii_type'],
            level
        )
        
        return jsonify({
            'original': pii_item['original_value'],
            'masked': masked,
            'level': level,
            'type': pii_item['pii_type']
        })
    
    @app.route('/api/stats')
    @login_required
    @role_required('admin', 'doctor')
    def api_stats():
        """Get system statistics"""
        db = get_db()
        
        doc_stats = db.get_document_stats()
        pii_stats = db.get_pii_stats()
        
        return jsonify({
            'documents': doc_stats,
            'pii': dict(pii_stats) if pii_stats else {},
            'active_shares': db.get_active_shares_count(),
            'users': len(db.get_all_users())
        })
    
    # ========================================
    # Utility Routes
    # ========================================
    
    @app.route('/download/<int:doc_id>/<doc_type>')
    @login_required
    @role_required('admin', 'reception')
    def download_document(doc_id, doc_type):
        """Download original or redacted document"""
        db = get_db()
        
        if doc_type == 'original':
            document = db.get_document(doc_id)
            if not document:
                abort(404)
            
            file_path = os.path.join(app.config['UPLOAD_FOLDER'], document['stored_filename'])
            download_name = document['original_filename']
            
        elif doc_type == 'redacted':
            # Get latest redacted version
            redacted_docs = db.get_redacted_documents_for_doc(doc_id)
            if not redacted_docs:
                flash('No redacted version available.', 'warning')
                return redirect(url_for('edit_document', doc_id=doc_id))
            
            redacted = redacted_docs[0]  # Latest
            file_path = redacted['file_path']
            download_name = redacted['filename']
        
        else:
            abort(400)
        
        if not os.path.exists(file_path):
            flash('File not found.', 'danger')
            return redirect(url_for('edit_document', doc_id=doc_id))
        
        # Log download
        db.log_audit(
            action=f'document_download_{doc_type}',
            user_id=session.get('user_id'),
            username=session.get('username'),
            resource_type='document',
            resource_id=doc_id,
            ip_address=request.remote_addr
        )
        
        return send_file(file_path, as_attachment=True, download_name=download_name)
    
    @app.route('/profile', methods=['GET', 'POST'])
    @login_required
    def profile():
        """User profile page"""
        db = get_db()
        user = AuthManager.get_current_user()
        
        if request.method == 'POST':
            action = request.form.get('action')
            
            if action == 'update_profile':
                full_name = request.form.get('full_name', '').strip()
                email = request.form.get('email', '').strip()
                
                if email:
                    valid, msg = Validators.validate_email(email)
                    if not valid:
                        flash(msg, 'danger')
                        return redirect(url_for('profile'))
                
                db.update_user(user['id'], full_name=full_name, email=email)
                flash('Profile updated successfully.', 'success')
                
            elif action == 'change_password':
                old_password = request.form.get('old_password', '')
                new_password = request.form.get('new_password', '')
                confirm_password = request.form.get('confirm_password', '')
                
                if new_password != confirm_password:
                    flash('New passwords do not match.', 'danger')
                    return redirect(url_for('profile'))
                
                success, message = AuthManager.change_password(
                    user['id'], old_password, new_password
                )
                
                if success:
                    flash(message, 'success')
                else:
                    flash(message, 'danger')
            
            return redirect(url_for('profile'))
        
        # Get user's activity
        user_activity = db.get_audit_logs(limit=20, user_id=user['id'])
        
        return render_template('profile.html', 
                               user=user,
                               activity=user_activity)


# ========================================
# Helper Functions
# ========================================

def redirect_by_role():
    """Redirect user to appropriate page based on role"""
    role = AuthManager.get_user_role()
    
    if role == 'doctor':
        return redirect(url_for('dashboard'))
    else:
        return redirect(url_for('index'))


def render_share_document(share, db):
    """Render shared document view"""
    # Get document
    document = db.get_document(share['document_id'])
    
    if not document:
        return render_template('share.html', error=True)
    
    # Get redacted document if available
    redacted_doc = None
    if share['redacted_document_id']:
        redacted_doc = db.get_redacted_document(share['redacted_document_id'])
    
    # Increment access count
    db.increment_share_access(share['token'])
    
    # Log access
    db.log_audit(
        action='share_accessed',
        resource_type='share',
        resource_id=share['id'],
        ip_address=request.remote_addr
    )
    
    return render_template('share.html',
                           share=share,
                           document=document,
                           redacted_document=redacted_doc,
                           show_document=True)


# ========================================
# Application Entry Point
# ========================================

app = create_app()

if __name__ == '__main__':
    # Development server
    print("""
    ╔═══════════════════════════════════════════════════════════╗
    ║                                                           ║
    ║   🏥 SecureDoc AI - Healthcare Document Privacy System    ║
    ║                                                           ║
    ║   Running on: http://localhost:5555                       ║
    ║   Press Ctrl+C to stop                                    ║
    ║                                                           ║
    ║   Default Login:                                          ║
    ║   Username: admin                                         ║
    ║   Password: admin123                                      ║
    ║                                                           ║
    ╚═══════════════════════════════════════════════════════════╝
    """)
    
    app.run(
        host='0.0.0.0',
        port=5555,
        debug=app.config['DEBUG'],
        threaded=True
    )