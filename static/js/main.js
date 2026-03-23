/**
 * SecureDoc AI - Main JavaScript
 * Healthcare Document Privacy System
 * 
 * Features:
 * - Sidebar navigation
 * - Mobile menu handling
 * - Flash message auto-dismiss
 * - System status checking
 * - Utility functions
 * - Event handlers
 */

// ============================================
// Global State & Configuration
// ============================================

const SecureDoc = {
    config: {
        apiBase: '',
        statusCheckInterval: 30000, // 30 seconds
        alertDismissTime: 5000, // 5 seconds
        debounceDelay: 300
    },
    state: {
        sidebarOpen: true,
        isProcessing: false,
        systemStatus: null
    }
};

// ============================================
// DOM Ready Handler
// ============================================

document.addEventListener('DOMContentLoaded', function () {
    console.log('🏥 SecureDoc AI initialized');

    // Initialize components
    initSidebar();
    initMobileMenu();
    initFlashMessages();
    initSystemStatus();
    initFormValidation();
    initTooltips();
    initKeyboardShortcuts();

    // Page-specific initializations
    initPageSpecific();
});

// ============================================
// Sidebar Navigation
// ============================================

function initSidebar() {
    const sidebar = document.getElementById('sidebar');
    const sidebarToggle = document.getElementById('sidebarToggle');
    const mainContent = document.getElementById('mainContent');

    if (!sidebar || !sidebarToggle) return;

    // Load saved state
    const savedState = localStorage.getItem('sidebarCollapsed');
    if (savedState === 'true') {
        collapseSidebar();
    }

    sidebarToggle.addEventListener('click', function () {
        if (SecureDoc.state.sidebarOpen) {
            collapseSidebar();
        } else {
            expandSidebar();
        }
    });

    function collapseSidebar() {
        sidebar.classList.add('collapsed');
        if (mainContent) {
            mainContent.style.marginLeft = '80px';
        }
        SecureDoc.state.sidebarOpen = false;
        localStorage.setItem('sidebarCollapsed', 'true');

        // Rotate toggle icon
        const icon = sidebarToggle.querySelector('svg');
        if (icon) icon.style.transform = 'rotate(180deg)';
    }

    function expandSidebar() {
        sidebar.classList.remove('collapsed');
        if (mainContent) {
            mainContent.style.marginLeft = '';
        }
        SecureDoc.state.sidebarOpen = true;
        localStorage.setItem('sidebarCollapsed', 'false');

        // Reset toggle icon
        const icon = sidebarToggle.querySelector('svg');
        if (icon) icon.style.transform = '';
    }
}

// ============================================
// Mobile Menu
// ============================================

function initMobileMenu() {
    const mobileMenuBtn = document.getElementById('mobileMenuBtn');
    const sidebar = document.getElementById('sidebar');

    if (!mobileMenuBtn || !sidebar) return;

    // Create overlay
    const overlay = document.createElement('div');
    overlay.className = 'sidebar-overlay';
    overlay.style.cssText = `
        position: fixed;
        inset: 0;
        background: rgba(0, 0, 0, 0.5);
        z-index: 99;
        display: none;
        opacity: 0;
        transition: opacity 0.3s ease;
    `;
    document.body.appendChild(overlay);

    mobileMenuBtn.addEventListener('click', function () {
        openMobileMenu();
    });

    overlay.addEventListener('click', function () {
        closeMobileMenu();
    });

    // Close on escape key
    document.addEventListener('keydown', function (e) {
        if (e.key === 'Escape' && sidebar.classList.contains('open')) {
            closeMobileMenu();
        }
    });

    function openMobileMenu() {
        sidebar.classList.add('open');
        overlay.style.display = 'block';
        setTimeout(() => overlay.style.opacity = '1', 10);
        document.body.style.overflow = 'hidden';
    }

    function closeMobileMenu() {
        sidebar.classList.remove('open');
        overlay.style.opacity = '0';
        setTimeout(() => overlay.style.display = 'none', 300);
        document.body.style.overflow = '';
    }

    // Close menu on window resize (if going to desktop)
    window.addEventListener('resize', debounce(function () {
        if (window.innerWidth > 992 && sidebar.classList.contains('open')) {
            closeMobileMenu();
        }
    }, 250));
}

// ============================================
// Flash Messages
// ============================================

function initFlashMessages() {
    const alerts = document.querySelectorAll('.alert');

    alerts.forEach(alert => {
        // Auto-dismiss after configured time
        setTimeout(() => {
            dismissAlert(alert);
        }, SecureDoc.config.alertDismissTime);

        // Close button handler
        const closeBtn = alert.querySelector('.alert-close');
        if (closeBtn) {
            closeBtn.addEventListener('click', () => dismissAlert(alert));
        }
    });
}

function dismissAlert(alert) {
    if (!alert) return;

    alert.style.opacity = '0';
    alert.style.transform = 'translateY(-10px)';

    setTimeout(() => {
        alert.remove();
    }, 300);
}

function showAlert(message, type = 'info', container = null) {
    const icons = {
        success: '✅',
        danger: '❌',
        error: '❌',
        warning: '⚠️',
        info: 'ℹ️'
    };

    const alert = document.createElement('div');
    alert.className = `alert alert-${type} alert-dismissible`;
    alert.innerHTML = `
        <span class="alert-icon">${icons[type] || icons.info}</span>
        <span class="alert-message">${escapeHtml(message)}</span>
        <button class="alert-close" aria-label="Close">×</button>
    `;

    // Find container
    let flashContainer = container || document.querySelector('.flash-messages');
    if (!flashContainer) {
        flashContainer = document.createElement('div');
        flashContainer.className = 'flash-messages';
        const contentWrapper = document.querySelector('.content-wrapper');
        if (contentWrapper) {
            contentWrapper.prepend(flashContainer);
        } else {
            document.body.prepend(flashContainer);
        }
    }

    flashContainer.appendChild(alert);

    // Setup dismiss
    const closeBtn = alert.querySelector('.alert-close');
    closeBtn.addEventListener('click', () => dismissAlert(alert));

    setTimeout(() => dismissAlert(alert), SecureDoc.config.alertDismissTime);

    return alert;
}

// ============================================
// System Status
// ============================================

function initSystemStatus() {
    const statusIndicator = document.getElementById('systemStatus');
    if (!statusIndicator) return;

    // Initial check
    checkSystemStatus();

    // Periodic checks
    setInterval(checkSystemStatus, SecureDoc.config.statusCheckInterval);
}

async function checkSystemStatus() {
    const statusIndicator = document.getElementById('systemStatus');
    if (!statusIndicator) return;

    const dot = statusIndicator.querySelector('.status-dot');
    const text = statusIndicator.querySelector('.status-text');

    try {
        const response = await fetch('/api/status', {
            method: 'GET',
            headers: {
                'Accept': 'application/json'
            }
        });

        if (response.ok) {
            const data = await response.json();
            SecureDoc.state.systemStatus = data;

            if (dot) {
                dot.classList.remove('offline', 'checking');
                dot.classList.add('online');
            }
            if (text) {
                text.textContent = 'Online';
            }

            // Update dashboard status if present
            updateDashboardStatus(data);

        } else {
            throw new Error('Status check failed');
        }

    } catch (error) {
        console.warn('System status check failed:', error);

        if (dot) {
            dot.classList.remove('online', 'checking');
            dot.classList.add('offline');
        }
        if (text) {
            text.textContent = 'Offline';
        }
    }
}

function updateDashboardStatus(data) {
    // Update Ollama status
    const ollamaStatus = document.querySelector('#statusOllama');
    if (ollamaStatus) {
        const dot = ollamaStatus.querySelector('.status-dot');
        const info = ollamaStatus.querySelector('.status-info p');

        if (data.ollama === 'connected') {
            dot.className = 'status-dot online';
            info.textContent = 'Llama 3.2 1B Ready';
        } else {
            dot.className = 'status-dot offline';
            info.textContent = 'Not connected';
        }
    }

    // Update Database status
    const dbStatus = document.querySelector('#statusDb');
    if (dbStatus) {
        const dot = dbStatus.querySelector('.status-dot');
        const info = dbStatus.querySelector('.status-info p');

        if (data.database === 'connected') {
            dot.className = 'status-dot online';
            info.textContent = 'Connected';
        } else {
            dot.className = 'status-dot offline';
            info.textContent = 'Error';
        }
    }
}

// ============================================
// Form Validation
// ============================================

function initFormValidation() {
    // Add custom validation styles
    const forms = document.querySelectorAll('form');

    forms.forEach(form => {
        const inputs = form.querySelectorAll('input, select, textarea');

        inputs.forEach(input => {
            // Show validation on blur
            input.addEventListener('blur', function () {
                validateInput(this);
            });

            // Clear error on input
            input.addEventListener('input', function () {
                clearInputError(this);
            });
        });

        // Form submit validation
        form.addEventListener('submit', function (e) {
            let isValid = true;

            inputs.forEach(input => {
                if (!validateInput(input)) {
                    isValid = false;
                }
            });

            if (!isValid) {
                e.preventDefault();
                showAlert('Please fix the errors in the form.', 'warning');
            }
        });
    });
}

function validateInput(input) {
    // Skip if no validation required
    if (!input.required && !input.pattern && !input.minLength) {
        return true;
    }

    let isValid = input.checkValidity();

    if (!isValid) {
        showInputError(input, input.validationMessage);
    } else {
        clearInputError(input);
    }

    return isValid;
}

function showInputError(input, message) {
    input.classList.add('error');
    input.style.borderColor = '#ef4444';

    // Add or update error message
    let errorEl = input.parentNode.querySelector('.input-error');
    if (!errorEl) {
        errorEl = document.createElement('span');
        errorEl.className = 'input-error';
        errorEl.style.cssText = 'color: #ef4444; font-size: 0.75rem; margin-top: 0.25rem; display: block;';
        input.parentNode.appendChild(errorEl);
    }
    errorEl.textContent = message;
}

function clearInputError(input) {
    input.classList.remove('error');
    input.style.borderColor = '';

    const errorEl = input.parentNode.querySelector('.input-error');
    if (errorEl) {
        errorEl.remove();
    }
}

// ============================================
// Tooltips
// ============================================

function initTooltips() {
    const tooltipElements = document.querySelectorAll('[title]');

    tooltipElements.forEach(el => {
        const title = el.getAttribute('title');
        if (!title) return;

        el.removeAttribute('title');
        el.setAttribute('data-tooltip', title);

        el.addEventListener('mouseenter', showTooltip);
        el.addEventListener('mouseleave', hideTooltip);
    });
}

function showTooltip(e) {
    const el = e.currentTarget;
    const text = el.getAttribute('data-tooltip');
    if (!text) return;

    const tooltip = document.createElement('div');
    tooltip.className = 'tooltip';
    tooltip.textContent = text;
    tooltip.style.cssText = `
        position: fixed;
        background: #1e293b;
        color: white;
        padding: 0.5rem 0.75rem;
        border-radius: 6px;
        font-size: 0.75rem;
        z-index: 1000;
        pointer-events: none;
        white-space: nowrap;
        box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.1);
    `;

    document.body.appendChild(tooltip);

    // Position tooltip
    const rect = el.getBoundingClientRect();
    const tooltipRect = tooltip.getBoundingClientRect();

    tooltip.style.left = `${rect.left + (rect.width - tooltipRect.width) / 2}px`;
    tooltip.style.top = `${rect.top - tooltipRect.height - 8}px`;

    el._tooltip = tooltip;
}

function hideTooltip(e) {
    const el = e.currentTarget;
    if (el._tooltip) {
        el._tooltip.remove();
        el._tooltip = null;
    }
}

// ============================================
// Keyboard Shortcuts
// ============================================

function initKeyboardShortcuts() {
    document.addEventListener('keydown', function (e) {
        // Skip if typing in input
        if (['INPUT', 'TEXTAREA', 'SELECT'].includes(e.target.tagName)) {
            return;
        }

        // Ctrl/Cmd + K: Quick search (future feature)
        if ((e.ctrlKey || e.metaKey) && e.key === 'k') {
            e.preventDefault();
            console.log('Quick search - Coming soon');
        }

        // Escape: Close modals/overlays
        if (e.key === 'Escape') {
            closeActiveOverlays();
        }

        // ?: Show keyboard shortcuts (future)
        if (e.key === '?' && e.shiftKey) {
            e.preventDefault();
            console.log('Keyboard shortcuts - Coming soon');
        }
    });
}

function closeActiveOverlays() {
    // Close mobile menu
    const sidebar = document.getElementById('sidebar');
    if (sidebar && sidebar.classList.contains('open')) {
        sidebar.classList.remove('open');
        const overlay = document.querySelector('.sidebar-overlay');
        if (overlay) {
            overlay.style.opacity = '0';
            setTimeout(() => overlay.style.display = 'none', 300);
        }
        document.body.style.overflow = '';
    }

    // Close loading overlay
    const loadingOverlay = document.getElementById('loadingOverlay');
    if (loadingOverlay && loadingOverlay.classList.contains('active')) {
        // Don't close if actually loading
        if (!SecureDoc.state.isProcessing) {
            loadingOverlay.classList.remove('active');
        }
    }
}

// ============================================
// Page-Specific Initialization
// ============================================

function initPageSpecific() {
    const path = window.location.pathname;

    // Dashboard page
    if (path === '/dashboard') {
        initDashboard();
    }

    // Edit page
    if (path.startsWith('/edit/')) {
        initEditPage();
    }

    // Admin users page
    if (path === '/admin/users') {
        initAdminUsers();
    }
}

function initDashboard() {
    // Animate stat cards on load
    const statCards = document.querySelectorAll('.stat-card');
    statCards.forEach((card, index) => {
        card.style.opacity = '0';
        card.style.transform = 'translateY(20px)';

        setTimeout(() => {
            card.style.transition = 'opacity 0.5s ease, transform 0.5s ease';
            card.style.opacity = '1';
            card.style.transform = 'translateY(0)';
        }, index * 100);
    });

    // Animate chart bars
    const chartBars = document.querySelectorAll('.chart-bar');
    chartBars.forEach((bar, index) => {
        const width = bar.style.width;
        bar.style.width = '0';

        setTimeout(() => {
            bar.style.transition = 'width 0.8s ease';
            bar.style.width = width;
        }, 300 + index * 100);
    });
}

function initEditPage() {
    // This is handled by inline scripts in edit.html
    // But we can add global edit page functionality here

    // Warn before leaving with unsaved changes
    let hasChanges = false;

    document.querySelectorAll('.pii-select, .redaction-level').forEach(el => {
        el.addEventListener('change', () => {
            hasChanges = true;
        });
    });

    window.addEventListener('beforeunload', function (e) {
        if (hasChanges) {
            e.preventDefault();
            e.returnValue = '';
        }
    });

    // Clear warning after save
    document.getElementById('applyRedactionBtn')?.addEventListener('click', function () {
        hasChanges = false;
    });
}

function initAdminUsers() {
    // User row animations
    const userRows = document.querySelectorAll('.user-row');
    userRows.forEach((row, index) => {
        row.style.opacity = '0';

        setTimeout(() => {
            row.style.transition = 'opacity 0.3s ease';
            row.style.opacity = '1';
        }, index * 50);
    });
}

// ============================================
// Loading Overlay
// ============================================

function showLoading(message = 'Processing...') {
    const overlay = document.getElementById('loadingOverlay');
    if (overlay) {
        const textEl = overlay.querySelector('.loading-text');
        if (textEl) {
            textEl.textContent = message;
        }
        overlay.classList.add('active');
        overlay.style.display = 'flex';
        SecureDoc.state.isProcessing = true;
    }
}

function hideLoading() {
    const overlay = document.getElementById('loadingOverlay');
    if (overlay) {
        overlay.classList.remove('active');
        overlay.style.display = 'none';
        SecureDoc.state.isProcessing = false;
    }
}

// ============================================
// API Helpers
// ============================================

async function apiRequest(url, options = {}) {
    const defaultOptions = {
        headers: {
            'Content-Type': 'application/json',
            'Accept': 'application/json'
        }
    };

    const mergedOptions = {
        ...defaultOptions,
        ...options,
        headers: {
            ...defaultOptions.headers,
            ...options.headers
        }
    };

    try {
        const response = await fetch(url, mergedOptions);
        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.message || data.error || 'Request failed');
        }

        return data;

    } catch (error) {
        console.error('API request failed:', error);
        throw error;
    }
}

async function apiGet(url) {
    return apiRequest(url, { method: 'GET' });
}

async function apiPost(url, data) {
    return apiRequest(url, {
        method: 'POST',
        body: JSON.stringify(data)
    });
}

// ============================================
// Utility Functions
// ============================================

function debounce(func, wait) {
    let timeout;
    return function executedFunction(...args) {
        const later = () => {
            clearTimeout(timeout);
            func(...args);
        };
        clearTimeout(timeout);
        timeout = setTimeout(later, wait);
    };
}

function throttle(func, limit) {
    let inThrottle;
    return function (...args) {
        if (!inThrottle) {
            func.apply(this, args);
            inThrottle = true;
            setTimeout(() => inThrottle = false, limit);
        }
    };
}

function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}

function formatBytes(bytes, decimals = 2) {
    if (bytes === 0) return '0 Bytes';

    const k = 1024;
    const dm = decimals < 0 ? 0 : decimals;
    const sizes = ['Bytes', 'KB', 'MB', 'GB', 'TB'];

    const i = Math.floor(Math.log(bytes) / Math.log(k));

    return parseFloat((bytes / Math.pow(k, i)).toFixed(dm)) + ' ' + sizes[i];
}

function formatDate(dateString) {
    const date = new Date(dateString);
    return date.toLocaleDateString('en-IN', {
        year: 'numeric',
        month: 'short',
        day: 'numeric',
        hour: '2-digit',
        minute: '2-digit'
    });
}

function copyToClipboard(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
        return navigator.clipboard.writeText(text);
    }

    // Fallback for older browsers
    const textarea = document.createElement('textarea');
    textarea.value = text;
    textarea.style.position = 'fixed';
    textarea.style.opacity = '0';
    document.body.appendChild(textarea);
    textarea.select();

    try {
        document.execCommand('copy');
        return Promise.resolve();
    } catch (err) {
        return Promise.reject(err);
    } finally {
        document.body.removeChild(textarea);
    }
}

function generateUUID() {
    return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, function (c) {
        const r = Math.random() * 16 | 0;
        const v = c === 'x' ? r : (r & 0x3 | 0x8);
        return v.toString(16);
    });
}

// ============================================
// File Helpers
// ============================================

function getFileIcon(fileType) {
    const icons = {
        'pdf': '📕',
        'png': '🖼️',
        'jpg': '🖼️',
        'jpeg': '🖼️',
        'tiff': '🖼️',
        'bmp': '🖼️',
        'doc': '📘',
        'docx': '📘',
        'txt': '📄'
    };
    return icons[fileType?.toLowerCase()] || '📄';
}

function isValidFileType(filename, allowedTypes = ['pdf', 'png', 'jpg', 'jpeg', 'tiff', 'bmp']) {
    const ext = filename.split('.').pop()?.toLowerCase();
    return allowedTypes.includes(ext);
}

function getFileSizeString(bytes) {
    return formatBytes(bytes);
}

// ============================================
// PII Helpers
// ============================================

function getPIIIcon(piiType) {
    const icons = {
        'AADHAAR': '🪪',
        'PAN': '💳',
        'PHONE': '📱',
        'EMAIL': '📧',
        'NAME': '👤',
        'ADDRESS': '🏠',
        'DATE_OF_BIRTH': '🎂',
        'DOB': '🎂',
        'UHID': '🏥',
        'IFSC': '🏦',
        'BANK_ACCOUNT': '💰',
        'MEDICAL_CONDITION': '🩺',
        'MEDICATION': '💊'
    };
    return icons[piiType?.toUpperCase()] || '📄';
}

function getPIILabel(piiType) {
    const labels = {
        'AADHAAR': 'Aadhaar Number',
        'PAN': 'PAN Card',
        'PHONE': 'Phone Number',
        'EMAIL': 'Email Address',
        'NAME': 'Person Name',
        'ADDRESS': 'Address',
        'DATE_OF_BIRTH': 'Date of Birth',
        'DOB': 'Date of Birth',
        'UHID': 'Hospital ID',
        'IFSC': 'IFSC Code',
        'BANK_ACCOUNT': 'Bank Account',
        'MEDICAL_CONDITION': 'Medical Condition',
        'MEDICATION': 'Medication'
    };
    return labels[piiType?.toUpperCase()] || piiType;
}

// ============================================
// Status Helpers
// ============================================

function getStatusBadge(status) {
    const badges = {
        'uploaded': { class: 'status-uploaded', icon: '⏳', label: 'Uploaded' },
        'processing': { class: 'status-processing', icon: '🔄', label: 'Processing' },
        'ocr_complete': { class: 'status-ocr_complete', icon: '📝', label: 'OCR Done' },
        'pii_detected': { class: 'status-pii_detected', icon: '🔍', label: 'PII Found' },
        'redacted': { class: 'status-redacted', icon: '✅', label: 'Redacted' },
        'error': { class: 'status-error', icon: '❌', label: 'Error' }
    };
    return badges[status] || { class: '', icon: '❓', label: status };
}

// ============================================
// Confirmation Dialogs
// ============================================

function confirmAction(message, onConfirm, onCancel = null) {
    if (confirm(message)) {
        if (onConfirm) onConfirm();
    } else {
        if (onCancel) onCancel();
    }
}

async function confirmAsync(message) {
    return new Promise((resolve) => {
        resolve(confirm(message));
    });
}

// ============================================
// Local Storage Helpers
// ============================================

const Storage = {
    get(key, defaultValue = null) {
        try {
            const item = localStorage.getItem(key);
            return item ? JSON.parse(item) : defaultValue;
        } catch (e) {
            console.warn('Storage.get error:', e);
            return defaultValue;
        }
    },

    set(key, value) {
        try {
            localStorage.setItem(key, JSON.stringify(value));
            return true;
        } catch (e) {
            console.warn('Storage.set error:', e);
            return false;
        }
    },

    remove(key) {
        try {
            localStorage.removeItem(key);
            return true;
        } catch (e) {
            console.warn('Storage.remove error:', e);
            return false;
        }
    },

    clear() {
        try {
            localStorage.clear();
            return true;
        } catch (e) {
            console.warn('Storage.clear error:', e);
            return false;
        }
    }
};

// ============================================
// Event Bus (Simple Pub/Sub)
// ============================================

const EventBus = {
    events: {},

    on(event, callback) {
        if (!this.events[event]) {
            this.events[event] = [];
        }
        this.events[event].push(callback);

        // Return unsubscribe function
        return () => {
            this.events[event] = this.events[event].filter(cb => cb !== callback);
        };
    },

    emit(event, data) {
        if (this.events[event]) {
            this.events[event].forEach(callback => {
                try {
                    callback(data);
                } catch (e) {
                    console.error('EventBus callback error:', e);
                }
            });
        }
    },

    off(event, callback) {
        if (this.events[event]) {
            if (callback) {
                this.events[event] = this.events[event].filter(cb => cb !== callback);
            } else {
                delete this.events[event];
            }
        }
    }
};

// ============================================
// Document Processing Helpers
// ============================================

async function processDocument(docId, onProgress = null) {
    try {
        if (onProgress) onProgress('starting', 0);

        const response = await fetch(`/edit/${docId}/process`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            }
        });

        const data = await response.json();

        if (data.success) {
            if (onProgress) onProgress('complete', 100);
            return data;
        } else {
            throw new Error(data.message || 'Processing failed');
        }

    } catch (error) {
        if (onProgress) onProgress('error', 0);
        throw error;
    }
}

async function applyRedaction(docId, items) {
    try {
        const response = await fetch(`/edit/${docId}/redact`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({ items })
        });

        const data = await response.json();

        if (data.success) {
            return data;
        } else {
            throw new Error(data.message || 'Redaction failed');
        }

    } catch (error) {
        throw error;
    }
}

async function createShareLink(docId, options = {}) {
    try {
        const response = await fetch(`/edit/${docId}/share`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify(options)
        });

        const data = await response.json();

        if (data.success) {
            return data;
        } else {
            throw new Error(data.message || 'Share link creation failed');
        }

    } catch (error) {
        throw error;
    }
}

// ============================================
// Export for global access
// ============================================

window.SecureDoc = SecureDoc;
window.showAlert = showAlert;
window.showLoading = showLoading;
window.hideLoading = hideLoading;
window.copyToClipboard = copyToClipboard;
window.formatBytes = formatBytes;
window.formatDate = formatDate;
window.Storage = Storage;
window.EventBus = EventBus;
window.apiGet = apiGet;
window.apiPost = apiPost;
window.processDocument = processDocument;
window.applyRedaction = applyRedaction;
window.createShareLink = createShareLink;
window.getPIIIcon = getPIIIcon;
window.getPIILabel = getPIILabel;
window.getFileIcon = getFileIcon;
window.getStatusBadge = getStatusBadge;
window.debounce = debounce;
window.throttle = throttle;
window.escapeHtml = escapeHtml;

// ============================================
// Console welcome message
// ============================================

console.log(`
%c🏥 SecureDoc AI %cv1.0.0

%cHealthcare Document Privacy System
%cRunning on Raspberry Pi 5

%cFeatures:
• AI-powered PII detection (Llama 3.2 1B)
• Partial data masking
• PIN-protected sharing
• AES-256 encryption

%c© Academic Project
`,
    'color: #3b82f6; font-size: 20px; font-weight: bold;',
    'color: #64748b; font-size: 12px;',
    'color: #1e40af; font-size: 14px;',
    'color: #64748b; font-size: 12px;',
    'color: #10b981; font-size: 12px;',
    'color: #94a3b8; font-size: 10px;'
);