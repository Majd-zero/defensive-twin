#!/bin/bash
# Defensive Twin - System Setup Script
# Installs all dependencies and configures the system

set -e

echo "🛡️ Defensive Twin - Automated Setup"
echo "===================================="

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Check OS
if [[ ! -f /etc/os-release ]]; then
    echo -e "${RED}❌ Unsupported OS. This script supports Debian/Ubuntu only.${NC}"
    exit 1
fi

source /etc/os-release

if [[ "$ID" != "debian" && "$ID" != "ubuntu" ]]; then
    echo -e "${RED}❌ Unsupported distribution: $ID${NC}"
    exit 1
fi

echo -e "${GREEN}✓ Detected: $PRETTY_NAME${NC}"

# Check Python version
echo ""
echo "Checking Python version..."
if ! command -v python3 &> /dev/null; then
    echo -e "${RED}❌ Python 3 not found. Installing...${NC}"
    sudo apt-get update
    sudo apt-get install -y python3 python3-pip python3-venv
fi

PYTHON_VERSION=$(python3 --version | cut -d' ' -f2)
echo -e "${GREEN}✓ Python $PYTHON_VERSION${NC}"

# Update system
echo ""
echo "Updating system packages..."
sudo apt-get update
sudo apt-get upgrade -y

# Install system dependencies
echo ""
echo "Installing system tools..."
sudo apt-get install -y \
    arp-scan \
    nmap \
    tshark \
    iw \
    wireless-tools \
    git \
    curl \
    build-essential

echo -e "${GREEN}✓ System tools installed${NC}"

# Setup Python environment
echo ""
echo "Setting up Python virtual environment..."
if [[ ! -d "venv" ]]; then
    python3 -m venv venv
    echo -e "${GREEN}✓ Virtual environment created${NC}"
else
    echo -e "${YELLOW}⚠ Virtual environment already exists${NC}"
fi

source venv/bin/activate

# Upgrade pip
pip install --upgrade pip setuptools wheel

# Install Python dependencies
echo ""
echo "Installing Python dependencies..."
pip install -r requirements.txt

echo -e "${GREEN}✓ Python dependencies installed${NC}"

# Setup capabilities
echo ""
echo "Setting up permissions..."
sudo setcap cap_net_raw=ep /usr/bin/arp-scan 2>/dev/null || true
sudo usermod -a -G wireshark $USER 2>/dev/null || true

echo -e "${GREEN}✓ Permissions configured${NC}"

# Create directories
echo ""
echo "Creating directories..."
mkdir -p db
mkdir -p logs
mkdir -p reports/output
mkdir -p data

echo -e "${GREEN}✓ Directories created${NC}"

# Check for OUI database
echo ""
echo "Downloading OUI database (for vendor lookup)..."
if [[ ! -f data/oui.txt ]]; then
    curl -s http://standards-oui.ieee.org/oui/oui.txt -o data/oui.txt
    if [[ -f data/oui.txt ]]; then
        echo -e "${GREEN}✓ OUI database downloaded${NC}"
    else
        echo -e "${YELLOW}⚠ Failed to download OUI database. Vendor names will be unavailable.${NC}"
    fi
else
    echo -e "${YELLOW}⚠ OUI database already exists${NC}"
fi

# Setup secrets
echo ""
echo "Setting up secrets..."
if [[ ! -f config/secrets.env ]]; then
    cp config/secrets.env.example config/secrets.env
    chmod 600 config/secrets.env
    echo -e "${YELLOW}⚠ Created config/secrets.env - Please edit with your credentials${NC}"
    echo -e "${YELLOW}  1. Get Telegram bot token from @BotFather${NC}"
    echo -e "${YELLOW}  2. Get your Telegram chat ID${NC}"
    echo -e "${YELLOW}  3. Set your router admin password${NC}"
else
    echo -e "${YELLOW}⚠ secrets.env already exists${NC}"
fi

# Initialize database
echo ""
echo "Initializing database..."
python3 -c "
from config import init_config
from db import init_database

try:
    init_config()
    init_database()
    print('✓ Database initialized successfully')
except Exception as e:
    print(f'⚠ Database initialization: {e}')
"

# Create .gitignore entries
if [[ ! $(grep -q "secrets.env" .gitignore) ]]; then
    echo "secrets.env" >> .gitignore
fi

# Final checks
echo ""
echo "Final verification..."

# Check tools
TOOLS=("arp-scan" "nmap" "tshark" "iw")
for tool in "${TOOLS[@]}"; do
    if command -v "$tool" &> /dev/null; then
        echo -e "${GREEN}✓ $tool${NC}"
    else
        echo -e "${RED}❌ $tool not found${NC}"
    fi
done

# Test imports
echo ""
python3 -c "
import yaml
import sqlalchemy
import requests
try:
    import telegram
    print('✓ All Python imports OK')
except ImportError:
    print('⚠ python-telegram-bot may not be fully configured')
"

echo ""
echo "===================================="
echo -e "${GREEN}✅ Setup Complete!${NC}"
echo ""
echo "Next steps:"
echo "1. Edit config/config.yaml with your router's BSSID and settings"
echo "2. Edit config/secrets.env with your Telegram credentials"
echo "3. Test Telegram: python3 -c \"from config import init_config; from notifications.telegram_alert import TelegramAlert; init_config(); TelegramAlert().send_test_alert()\""
echo "4. Run: python3 scheduler.py"
echo ""
echo "Documentation: See README.md and ETHICAL_GUIDELINES.md"
echo ""
