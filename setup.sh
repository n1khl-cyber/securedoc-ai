#!/bin/bash

# ============================================
# SecureDoc AI - Raspberry Pi 5 Setup Script
# ============================================

set -e  # Exit on error

echo "🚀 Starting SecureDoc AI Setup..."
echo "=================================="

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Check if running on Raspberry Pi
if [ ! -f /proc/device-tree/model ] || ! grep -q "Raspberry Pi" /proc/device-tree/model; then
    echo -e "${YELLOW}⚠️  Warning: This script is optimized for Raspberry Pi 5${NC}"
    read -p "Continue anyway? (y/n) " -n 1 -r
    echo
    if [[ ! $REPLY =~ ^[Yy]$ ]]; then
        exit 1
    fi
fi

# Update system
echo -e "${GREEN}📦 Updating system packages...${NC}"
sudo apt-get update
sudo apt-get upgrade -y

# Install system dependencies
echo -e "${GREEN}📚 Installing system dependencies...${NC}"
sudo apt-get install -y \
    python3-pip \
    python3-dev \
    python3-venv \
    tesseract-ocr \
    tesseract-ocr-eng \
    libtesseract-dev \
    poppler-utils \
    libopencv-dev \
    python3-opencv \
    git \
    curl \
    build-essential \
    libssl-dev \
    libffi-dev

# Create virtual environment
echo -e "${GREEN}🐍 Creating Python virtual environment...${NC}"
python3 -m venv venv
source venv/bin/activate

# Upgrade pip
pip install --upgrade pip setuptools wheel

# Install Python dependencies
echo -e "${GREEN}📦 Installing Python packages...${NC}"
pip install -r requirements.txt

# Install Ollama
echo -e "${GREEN}🤖 Installing Ollama...${NC}"
if ! command -v ollama &> /dev/null; then
    curl -fsSL https://ollama.com/install.sh | sh
else
    echo "Ollama already installed"
fi

# Pull Llama 3.2 1B model
echo -e "${GREEN}📥 Pulling Llama 3.2 1B model (optimized for 4GB RAM)...${NC}"
ollama pull llama3.2:1b

# Start Ollama service
echo -e "${GREEN}🔧 Starting Ollama service...${NC}"
sudo systemctl enable ollama
sudo systemctl start ollama

# Create database
echo -e "${GREEN}🗄️  Initializing database...${NC}"
python3 << EOF
from utils.database import DatabaseManager
from werkzeug.security import generate_password_hash

db = DatabaseManager()
db.initialize_database()

# Create default admin user
db.execute("""
    INSERT OR IGNORE INTO users (username, password_hash, role, full_name, active)
    VALUES (?, ?, ?, ?, ?)
""", ('admin', generate_password_hash('admin123'), 'admin', 'System Administrator', 1))

print("✅ Database initialized with admin user")
print("   Username: admin")
print("   Password: admin123")
print("   ⚠️  CHANGE THIS PASSWORD IMMEDIATELY!")
EOF

# Set permissions
echo -e "${GREEN}🔐 Setting permissions...${NC}"
chmod 755 app.py
chmod 755 setup.sh
chmod -R 755 services utils
chmod -R 777 uploads processed database

# Create systemd service
echo -e "${GREEN}⚙️  Creating systemd service...${NC}"
sudo tee /etc/systemd/system/securedoc.service > /dev/null << EOF
[Unit]
Description=SecureDoc AI - Healthcare Document Privacy System
After=network.target ollama.service

[Service]
Type=simple
User=$USER
WorkingDirectory=$(pwd)
Environment="PATH=$(pwd)/venv/bin"
ExecStart=$(pwd)/venv/bin/python app.py
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF

# Reload systemd
sudo systemctl daemon-reload

# Configure memory limits for Pi
echo -e "${GREEN}💾 Configuring memory limits...${NC}"
sudo tee -a /boot/config.txt > /dev/null << EOF

# SecureDoc AI Memory Configuration
gpu_mem=128
EOF

# Display completion message
echo -e "${GREEN}"
echo "=================================="
echo "✅ Setup Complete!"
echo "=================================="
echo -e "${NC}"
echo "📝 Next Steps:"
echo ""
echo "1. Activate virtual environment:"
echo "   source venv/bin/activate"
echo ""
echo "2. Start the application:"
echo "   python app.py"
echo ""
echo "   OR use systemd service:"
echo "   sudo systemctl start securedoc"
echo "   sudo systemctl enable securedoc"
echo ""
echo "3. Access the application:"
echo "   http://localhost:5555"
echo "   or"
echo "   http://$(hostname -I | awk '{print $1}'):5555"
echo ""
echo "4. Login credentials:"
echo "   Username: admin"
echo "   Password: admin123"
echo "   ⚠️  CHANGE PASSWORD IMMEDIATELY!"
echo ""
echo "5. Check Ollama status:"
echo "   ollama list"
echo "   curl http://localhost:11434/api/tags"
echo ""
echo -e "${YELLOW}⚠️  Important: Reboot recommended for memory settings to take effect${NC}"
echo ""
read -p "Reboot now? (y/n) " -n 1 -r
echo
if [[ $REPLY =~ ^[Yy]$ ]]; then
    sudo reboot
fi