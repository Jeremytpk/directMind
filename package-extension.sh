#!/bin/bash

# DirectMind Extension Packaging Script
# This script creates a clean ZIP file for Chrome Web Store submission

echo "🛡️  DirectMind Extension Packager"
echo "=================================="
echo ""

# Set version from manifest.json
VERSION="1.0.0"
OUTPUT_FILE="directmind-${VERSION}.zip"

# Colors for output
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m' # No Color

# Check if we're in the right directory
if [ ! -f "manifest.json" ]; then
    echo -e "${RED}Error: manifest.json not found!${NC}"
    echo "Please run this script from the directMind directory."
    exit 1
fi

echo -e "${YELLOW}Packaging DirectMind v${VERSION}...${NC}"
echo ""

# Remove old package if exists
if [ -f "$OUTPUT_FILE" ]; then
    echo "Removing old package..."
    rm "$OUTPUT_FILE"
fi

# Create the ZIP file, excluding unnecessary files
echo "Creating ZIP package..."
zip -r "$OUTPUT_FILE" . \
    -x "*.git*" \
    -x "*node_modules*" \
    -x "*.DS_Store*" \
    -x "*.claude*" \
    -x "*package-extension.sh" \
    -x "*CHROME_WEB_STORE_SUBMISSION.md" \
    -x "*PRIVACY_POLICY.md" \
    -x "*README.md" \
    -x "*.zip" \
    -q

# Check if ZIP was created successfully
if [ -f "$OUTPUT_FILE" ]; then
    FILE_SIZE=$(du -h "$OUTPUT_FILE" | cut -f1)
    echo -e "${GREEN}✓ Package created successfully!${NC}"
    echo ""
    echo "📦 Package Details:"
    echo "   File: $OUTPUT_FILE"
    echo "   Size: $FILE_SIZE"
    echo ""
    
    # List contents
    echo "📋 Package Contents:"
    unzip -l "$OUTPUT_FILE" | grep -E "manifest.json|icons/|popup/|background/|content/|settings/" | head -20
    echo "   ..."
    echo ""
    
    # Verify required files
    echo "✓ Verification:"
    
    if unzip -l "$OUTPUT_FILE" | grep -q "manifest.json"; then
        echo -e "  ${GREEN}✓${NC} manifest.json found"
    else
        echo -e "  ${RED}✗${NC} manifest.json missing!"
    fi
    
    if unzip -l "$OUTPUT_FILE" | grep -q "icons/icon16.png"; then
        echo -e "  ${GREEN}✓${NC} icon16.png found"
    else
        echo -e "  ${RED}✗${NC} icon16.png missing!"
    fi
    
    if unzip -l "$OUTPUT_FILE" | grep -q "icons/icon48.png"; then
        echo -e "  ${GREEN}✓${NC} icon48.png found"
    else
        echo -e "  ${RED}✗${NC} icon48.png missing!"
    fi
    
    if unzip -l "$OUTPUT_FILE" | grep -q "icons/icon128.png"; then
        echo -e "  ${GREEN}✓${NC} icon128.png found"
    else
        echo -e "  ${RED}✗${NC} icon128.png missing!"
    fi
    
    echo ""
    echo -e "${GREEN}✓ Package ready for Chrome Web Store submission!${NC}"
    echo ""
    echo "📌 Next Steps:"
    echo "   1. Go to: https://chrome.google.com/webstore/devconsole"
    echo "   2. Click 'New Item'"
    echo "   3. Upload: $OUTPUT_FILE"
    echo "   4. Fill in store listing details"
    echo "   5. Submit for review"
    echo ""
    echo "📚 See CHROME_WEB_STORE_SUBMISSION.md for detailed instructions"
    
else
    echo -e "${RED}✗ Failed to create package!${NC}"
    exit 1
fi
