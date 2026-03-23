"""
SecureDoc AI - Database Manager
SQLite database wrapper with connection pooling and thread safety.

Academic Focus:
- Embedded Systems: Efficient SQLite usage for limited resources
- Thread Safety: Proper connection management for Flask
- Memory Management: Connection pooling to prevent leaks
"""

import sqlite3
import os
import threading
import logging
from contextlib import contextmanager
from datetime import datetime
from typing import Optional, List, Dict, Any, Tuple
from werkzeug.security import generate_password_hash

# Configure logging
logger = logging.getLogger(__name__)


class DatabaseManager:
    """
    Thread-safe SQLite database manager optimized for Raspberry Pi.
    
    Features:
    - Connection pooling per thread
    - Automatic schema initialization
    - Query logging for debugging
    - Transaction support
    """
    
    _instance = None
    _lock = threading.Lock()
    _local = threading.local()
    
    def __new__(cls, db_path: str = None):
        """Singleton pattern for database manager"""
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    cls._instance = super().__new__(cls)
                    cls._instance._initialized = False
        return cls._instance
    
    def __init__(self, db_path: str = None):
        """Initialize database manager"""
        if self._initialized:
            return
        
        # Set database path
        if db_path is None:
            base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            db_path = os.path.join(base_dir, 'database', 'securedoc.db')
        
        self.db_path = db_path
        
        # Ensure directory exists
        os.makedirs(os.path.dirname(db_path), exist_ok=True)
        
        self._initialized = True
        logger.info(f"Database manager initialized: {db_path}")
    
    def get_connection(self) -> sqlite3.Connection:
        """
        Get thread-local database connection.
        Creates new connection if none exists for current thread.
        """
        if not hasattr(self._local, 'connection') or self._local.connection is None:
            self._local.connection = sqlite3.connect(
                self.db_path,
                detect_types=sqlite3.PARSE_DECLTYPES | sqlite3.PARSE_COLNAMES,
                check_same_thread=False
            )
            # Enable foreign keys
            self._local.connection.execute("PRAGMA foreign_keys = ON")
            # Return rows as dictionaries
            self._local.connection.row_factory = sqlite3.Row
            # Optimize for Raspberry Pi
            self._local.connection.execute("PRAGMA journal_mode = WAL")
            self._local.connection.execute("PRAGMA synchronous = NORMAL")
            self._local.connection.execute("PRAGMA cache_size = -2000")  # 2MB cache
            
            logger.debug(f"New connection created for thread {threading.current_thread().name}")
        
        return self._local.connection
    
    def close_connection(self):
        """Close thread-local connection"""
        if hasattr(self._local, 'connection') and self._local.connection:
            self._local.connection.close()
            self._local.connection = None
            logger.debug(f"Connection closed for thread {threading.current_thread().name}")
    
    @contextmanager
    def transaction(self):
        """Context manager for database transactions"""
        conn = self.get_connection()
        try:
            yield conn
            conn.commit()
        except Exception as e:
            conn.rollback()
            logger.error(f"Transaction rolled back: {e}")
            raise
    
    def execute(self, query: str, params: tuple = ()) -> sqlite3.Cursor:
        """Execute a query and return cursor"""
        conn = self.get_connection()
        try:
            cursor = conn.execute(query, params)
            conn.commit()
            return cursor
        except sqlite3.Error as e:
            logger.error(f"Query error: {e}\nQuery: {query}\nParams: {params}")
            raise
    
    def fetch_one(self, query: str, params: tuple = ()) -> Optional[Dict[str, Any]]:
        """Execute query and fetch single result as dictionary"""
        cursor = self.execute(query, params)
        row = cursor.fetchone()
        return dict(row) if row else None
    
    def fetch_all(self, query: str, params: tuple = ()) -> List[Dict[str, Any]]:
        """Execute query and fetch all results as list of dictionaries"""
        cursor = self.execute(query, params)
        return [dict(row) for row in cursor.fetchall()]
    
    def insert(self, table: str, data: Dict[str, Any]) -> int:
        """Insert row and return last row ID"""
        columns = ', '.join(data.keys())
        placeholders = ', '.join(['?' for _ in data])
        query = f"INSERT INTO {table} ({columns}) VALUES ({placeholders})"
        cursor = self.execute(query, tuple(data.values()))
        return cursor.lastrowid
    
    def update(self, table: str, data: Dict[str, Any], 
               where: str, where_params: tuple) -> int:
        """Update rows and return affected row count"""
        set_clause = ', '.join([f"{k} = ?" for k in data.keys()])
        query = f"UPDATE {table} SET {set_clause} WHERE {where}"
        cursor = self.execute(query, tuple(data.values()) + where_params)
        return cursor.rowcount
    
    def delete(self, table: str, where: str, where_params: tuple) -> int:
        """Delete rows and return affected row count"""
        query = f"DELETE FROM {table} WHERE {where}"
        cursor = self.execute(query, where_params)
        return cursor.rowcount
    
    def initialize_database(self):
        """Create all tables and default data"""
        schema = """
        -- Users Table
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT CHECK(role IN ('admin', 'reception', 'doctor')) NOT NULL,
            full_name TEXT,
            email TEXT,
            active INTEGER DEFAULT 1,
            last_login TIMESTAMP,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        
        -- Documents Table
        CREATE TABLE IF NOT EXISTS documents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            original_filename TEXT NOT NULL,
            stored_filename TEXT NOT NULL,
            file_type TEXT,
            file_size INTEGER,
            document_type TEXT,
            status TEXT DEFAULT 'uploaded' CHECK(status IN (
                'uploaded', 'processing', 'ocr_complete', 
                'pii_detected', 'redacted', 'error'
            )),
            ocr_text TEXT,
            page_count INTEGER DEFAULT 1,
            uploaded_by INTEGER,
            uploaded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            processed_at TIMESTAMP,
            error_message TEXT,
            FOREIGN KEY (uploaded_by) REFERENCES users(id) ON DELETE SET NULL
        );
        
        -- PII Detections Table
        CREATE TABLE IF NOT EXISTS pii_detections (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            document_id INTEGER NOT NULL,
            pii_type TEXT NOT NULL,
            original_value TEXT NOT NULL,
            masked_value TEXT,
            redaction_level TEXT DEFAULT 'full' CHECK(redaction_level IN (
                'full', 'last_4', 'first_2', 'none'
            )),
            confidence REAL DEFAULT 1.0,
            start_pos INTEGER,
            end_pos INTEGER,
            bbox_x INTEGER,
            bbox_y INTEGER,
            bbox_width INTEGER,
            bbox_height INTEGER,
            page_number INTEGER DEFAULT 1,
            is_selected INTEGER DEFAULT 1,
            is_redacted INTEGER DEFAULT 0,
            detected_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (document_id) REFERENCES documents(id) ON DELETE CASCADE
        );
        
        -- Redacted Documents Table (Future-ready for tiers)
        CREATE TABLE IF NOT EXISTS redacted_documents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            document_id INTEGER NOT NULL,
            tier INTEGER DEFAULT 1,
            filename TEXT NOT NULL,
            file_path TEXT NOT NULL,
            file_size INTEGER,
            is_encrypted INTEGER DEFAULT 0,
            encryption_salt BLOB,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (document_id) REFERENCES documents(id) ON DELETE CASCADE
        );
        
        -- Share Links Table
        CREATE TABLE IF NOT EXISTS shared_links (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            token TEXT UNIQUE NOT NULL,
            document_id INTEGER NOT NULL,
            redacted_document_id INTEGER,
            pin_hash TEXT,
            has_pin INTEGER DEFAULT 0,
            expires_at TIMESTAMP,
            never_expires INTEGER DEFAULT 0,
            access_count INTEGER DEFAULT 0,
            max_access_count INTEGER,
            last_accessed_at TIMESTAMP,
            created_by INTEGER,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            is_active INTEGER DEFAULT 1,
            FOREIGN KEY (document_id) REFERENCES documents(id) ON DELETE CASCADE,
            FOREIGN KEY (redacted_document_id) REFERENCES redacted_documents(id) ON DELETE SET NULL,
            FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL
        );
        
        -- Audit Logs Table
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            user_id INTEGER,
            username TEXT,
            action TEXT NOT NULL,
            resource_type TEXT,
            resource_id INTEGER,
            details TEXT,
            ip_address TEXT,
            user_agent TEXT,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
        );
        
        -- Sessions Table (for tracking active sessions)
        CREATE TABLE IF NOT EXISTS sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            session_token TEXT UNIQUE NOT NULL,
            ip_address TEXT,
            user_agent TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            expires_at TIMESTAMP,
            is_active INTEGER DEFAULT 1,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        
        -- Create indexes for performance
        CREATE INDEX IF NOT EXISTS idx_documents_status ON documents(status);
        CREATE INDEX IF NOT EXISTS idx_documents_uploaded_by ON documents(uploaded_by);
        CREATE INDEX IF NOT EXISTS idx_pii_document ON pii_detections(document_id);
        CREATE INDEX IF NOT EXISTS idx_shared_links_token ON shared_links(token);
        CREATE INDEX IF NOT EXISTS idx_shared_links_document ON shared_links(document_id);
        CREATE INDEX IF NOT EXISTS idx_audit_logs_user ON audit_logs(user_id);
        CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp ON audit_logs(timestamp);
        """
        
        conn = self.get_connection()
        conn.executescript(schema)
        conn.commit()
        
        logger.info("Database schema initialized successfully")
        
        # Create default admin user if not exists
        self._create_default_admin()
    
    def _create_default_admin(self):
        """Create default admin user"""
        existing = self.fetch_one("SELECT id FROM users WHERE username = ?", ('admin',))
        
        if not existing:
            admin_data = {
                'username': 'admin',
                'password_hash': generate_password_hash('admin123'),
                'role': 'admin',
                'full_name': 'System Administrator',
                'email': 'admin@securedoc.local',
                'active': 1
            }
            self.insert('users', admin_data)
            logger.info("Default admin user created (username: admin, password: admin123)")
    
    # ========================================
    # User Management Methods
    # ========================================
    
    def get_user_by_id(self, user_id: int) -> Optional[Dict]:
        """Get user by ID"""
        return self.fetch_one("SELECT * FROM users WHERE id = ?", (user_id,))
    
    def get_user_by_username(self, username: str) -> Optional[Dict]:
        """Get user by username"""
        return self.fetch_one("SELECT * FROM users WHERE username = ?", (username,))
    
    def get_all_users(self, include_inactive: bool = False) -> List[Dict]:
        """Get all users"""
        if include_inactive:
            return self.fetch_all("SELECT * FROM users ORDER BY created_at DESC")
        return self.fetch_all("SELECT * FROM users WHERE active = 1 ORDER BY created_at DESC")
    
    def create_user(self, username: str, password: str, role: str, 
                    full_name: str = None, email: str = None) -> int:
        """Create new user"""
        data = {
            'username': username,
            'password_hash': generate_password_hash(password),
            'role': role,
            'full_name': full_name,
            'email': email,
            'active': 1
        }
        return self.insert('users', data)
    
    def update_user(self, user_id: int, **kwargs) -> bool:
        """Update user details"""
        if 'password' in kwargs:
            kwargs['password_hash'] = generate_password_hash(kwargs.pop('password'))
        kwargs['updated_at'] = datetime.now()
        return self.update('users', kwargs, 'id = ?', (user_id,)) > 0
    
    def deactivate_user(self, user_id: int) -> bool:
        """Deactivate user (soft delete)"""
        return self.update('users', {'active': 0}, 'id = ?', (user_id,)) > 0
    
    def update_last_login(self, user_id: int):
        """Update user's last login timestamp"""
        self.update('users', {'last_login': datetime.now()}, 'id = ?', (user_id,))
    
    # ========================================
    # Document Management Methods
    # ========================================
    
    def create_document(self, original_filename: str, stored_filename: str,
                        file_type: str, file_size: int, uploaded_by: int) -> int:
        """Create new document record"""
        data = {
            'original_filename': original_filename,
            'stored_filename': stored_filename,
            'file_type': file_type,
            'file_size': file_size,
            'uploaded_by': uploaded_by,
            'status': 'uploaded'
        }
        return self.insert('documents', data)
    
    def get_document(self, doc_id: int) -> Optional[Dict]:
        """Get document by ID"""
        return self.fetch_one("SELECT * FROM documents WHERE id = ?", (doc_id,))
    
    def get_documents_by_user(self, user_id: int, limit: int = 50) -> List[Dict]:
        """Get documents uploaded by user"""
        return self.fetch_all(
            "SELECT * FROM documents WHERE uploaded_by = ? ORDER BY uploaded_at DESC LIMIT ?",
            (user_id, limit)
        )
    
    def get_all_documents(self, limit: int = 100, offset: int = 0) -> List[Dict]:
        """Get all documents with pagination"""
        return self.fetch_all(
            """SELECT d.*, u.username as uploader_name 
               FROM documents d 
               LEFT JOIN users u ON d.uploaded_by = u.id 
               ORDER BY d.uploaded_at DESC 
               LIMIT ? OFFSET ?""",
            (limit, offset)
        )
    
    def update_document_status(self, doc_id: int, status: str, 
                               error_message: str = None) -> bool:
        """Update document processing status"""
        data = {'status': status}
        if status in ['ocr_complete', 'pii_detected', 'redacted']:
            data['processed_at'] = datetime.now()
        if error_message:
            data['error_message'] = error_message
        return self.update('documents', data, 'id = ?', (doc_id,)) > 0
    
    def update_document_ocr(self, doc_id: int, ocr_text: str, 
                            page_count: int = 1) -> bool:
        """Update document OCR text"""
        data = {
            'ocr_text': ocr_text,
            'page_count': page_count,
            'status': 'ocr_complete'
        }
        return self.update('documents', data, 'id = ?', (doc_id,)) > 0
    
    def delete_document(self, doc_id: int) -> bool:
        """Delete document and related records (cascade)"""
        return self.delete('documents', 'id = ?', (doc_id,)) > 0
    
    def get_document_stats(self) -> Dict:
        """Get document statistics for dashboard"""
        stats = self.fetch_one("""
            SELECT 
                COUNT(*) as total_documents,
                SUM(CASE WHEN status = 'redacted' THEN 1 ELSE 0 END) as redacted_count,
                SUM(CASE WHEN status = 'processing' THEN 1 ELSE 0 END) as processing_count,
                SUM(CASE WHEN status = 'error' THEN 1 ELSE 0 END) as error_count,
                SUM(file_size) as total_size
            FROM documents
        """)
        return dict(stats) if stats else {}
    
    # ========================================
    # PII Detection Methods
    # ========================================
    
    def add_pii_detection(self, document_id: int, pii_type: str, 
                          original_value: str, **kwargs) -> int:
        """Add PII detection record"""
        data = {
            'document_id': document_id,
            'pii_type': pii_type,
            'original_value': original_value,
            'redaction_level': kwargs.get('redaction_level', 'full'),
            'confidence': kwargs.get('confidence', 1.0),
            'start_pos': kwargs.get('start_pos'),
            'end_pos': kwargs.get('end_pos'),
            'bbox_x': kwargs.get('bbox_x'),
            'bbox_y': kwargs.get('bbox_y'),
            'bbox_width': kwargs.get('bbox_width'),
            'bbox_height': kwargs.get('bbox_height'),
            'page_number': kwargs.get('page_number', 1),
            'is_selected': kwargs.get('is_selected', 1)
        }
        return self.insert('pii_detections', data)
    
    def get_pii_detections(self, document_id: int) -> List[Dict]:
        """Get all PII detections for document"""
        return self.fetch_all(
            "SELECT * FROM pii_detections WHERE document_id = ? ORDER BY page_number, id",
            (document_id,)
        )
    
    def update_pii_detection(self, pii_id: int, **kwargs) -> bool:
        """Update PII detection (redaction level, selection, etc.)"""
        return self.update('pii_detections', kwargs, 'id = ?', (pii_id,)) > 0
    
    def update_pii_redaction_levels(self, document_id: int, 
                                    redaction_data: List[Dict]) -> bool:
        """Batch update PII redaction levels"""
        conn = self.get_connection()
        try:
            for item in redaction_data:
                conn.execute(
                    """UPDATE pii_detections 
                       SET redaction_level = ?, is_selected = ?, masked_value = ?
                       WHERE id = ? AND document_id = ?""",
                    (item['level'], item['selected'], item.get('masked_value'),
                     item['id'], document_id)
                )
            conn.commit()
            return True
        except Exception as e:
            conn.rollback()
            logger.error(f"Batch PII update failed: {e}")
            return False
    
    def mark_pii_redacted(self, document_id: int) -> bool:
        """Mark all selected PII items as redacted"""
        return self.execute(
            "UPDATE pii_detections SET is_redacted = 1 WHERE document_id = ? AND is_selected = 1",
            (document_id,)
        ).rowcount > 0
    
    def get_pii_stats(self) -> Dict:
        """Get PII detection statistics"""
        return self.fetch_one("""
            SELECT 
                COUNT(*) as total_pii,
                COUNT(DISTINCT document_id) as documents_with_pii,
                SUM(CASE WHEN is_redacted = 1 THEN 1 ELSE 0 END) as redacted_pii,
                COUNT(DISTINCT pii_type) as pii_types_found
            FROM pii_detections
        """)
    
    # ========================================
    # Redacted Documents Methods
    # ========================================
    
    def create_redacted_document(self, document_id: int, filename: str, 
                                 file_path: str, **kwargs) -> int:
        """Create redacted document record"""
        data = {
            'document_id': document_id,
            'filename': filename,
            'file_path': file_path,
            'tier': kwargs.get('tier', 1),
            'file_size': kwargs.get('file_size'),
            'is_encrypted': kwargs.get('is_encrypted', 0),
            'encryption_salt': kwargs.get('encryption_salt')
        }
        return self.insert('redacted_documents', data)
    
    def get_redacted_document(self, redacted_id: int) -> Optional[Dict]:
        """Get redacted document by ID"""
        return self.fetch_one(
            "SELECT * FROM redacted_documents WHERE id = ?", 
            (redacted_id,)
        )
    
    def get_redacted_documents_for_doc(self, document_id: int) -> List[Dict]:
        """Get all redacted versions of a document"""
        return self.fetch_all(
            "SELECT * FROM redacted_documents WHERE document_id = ? ORDER BY tier, created_at DESC",
            (document_id,)
        )
    
    # ========================================
    # Share Links Methods
    # ========================================
    
    def create_share_link(self, token: str, document_id: int, 
                          created_by: int, **kwargs) -> int:
        """Create share link"""
        data = {
            'token': token,
            'document_id': document_id,
            'created_by': created_by,
            'redacted_document_id': kwargs.get('redacted_document_id'),
            'pin_hash': kwargs.get('pin_hash'),
            'has_pin': 1 if kwargs.get('pin_hash') else 0,
            'expires_at': kwargs.get('expires_at'),
            'never_expires': kwargs.get('never_expires', 0),
            'max_access_count': kwargs.get('max_access_count'),
            'is_active': 1
        }
        return self.insert('shared_links', data)
    
    def get_share_link(self, token: str) -> Optional[Dict]:
        """Get share link by token"""
        return self.fetch_one(
            "SELECT * FROM shared_links WHERE token = ? AND is_active = 1",
            (token,)
        )
    
    def get_share_links_for_document(self, document_id: int) -> List[Dict]:
        """Get all share links for a document"""
        return self.fetch_all(
            "SELECT * FROM shared_links WHERE document_id = ? ORDER BY created_at DESC",
            (document_id,)
        )
    
    def increment_share_access(self, token: str) -> bool:
        """Increment share link access count"""
        return self.execute(
            """UPDATE shared_links 
               SET access_count = access_count + 1, last_accessed_at = ? 
               WHERE token = ?""",
            (datetime.now(), token)
        ).rowcount > 0
    
    def deactivate_share_link(self, link_id: int) -> bool:
        """Deactivate share link"""
        return self.update('shared_links', {'is_active': 0}, 'id = ?', (link_id,)) > 0
    
    def get_active_shares_count(self) -> int:
        """Get count of active share links"""
        result = self.fetch_one(
            "SELECT COUNT(*) as count FROM shared_links WHERE is_active = 1"
        )
        return result['count'] if result else 0
    
    # ========================================
    # Audit Logging Methods
    # ========================================
    
    def log_audit(self, action: str, user_id: int = None, username: str = None,
                  resource_type: str = None, resource_id: int = None,
                  details: str = None, ip_address: str = None, 
                  user_agent: str = None) -> int:
        """Log audit event"""
        data = {
            'action': action,
            'user_id': user_id,
            'username': username,
            'resource_type': resource_type,
            'resource_id': resource_id,
            'details': details,
            'ip_address': ip_address,
            'user_agent': user_agent
        }
        return self.insert('audit_logs', data)
    
    def get_audit_logs(self, limit: int = 100, user_id: int = None,
                       action: str = None) -> List[Dict]:
        """Get audit logs with optional filters"""
        query = "SELECT * FROM audit_logs WHERE 1=1"
        params = []
        
        if user_id:
            query += " AND user_id = ?"
            params.append(user_id)
        
        if action:
            query += " AND action = ?"
            params.append(action)
        
        query += " ORDER BY timestamp DESC LIMIT ?"
        params.append(limit)
        
        return self.fetch_all(query, tuple(params))
    
    def get_recent_activity(self, limit: int = 10) -> List[Dict]:
        """Get recent activity for dashboard"""
        return self.fetch_all("""
            SELECT al.*, u.full_name 
            FROM audit_logs al
            LEFT JOIN users u ON al.user_id = u.id
            ORDER BY al.timestamp DESC
            LIMIT ?
        """, (limit,))


# Global database instance getter
_db_instance = None

def get_db() -> DatabaseManager:
    """Get global database instance"""
    global _db_instance
    if _db_instance is None:
        _db_instance = DatabaseManager()
    return _db_instance