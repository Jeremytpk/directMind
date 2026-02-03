# DirectMind Promotional Assets

This folder contains HTML templates for creating promotional images for the Chrome Web Store.

## How to Create the Images

### Method 1: Using Browser Screenshots

1. **Open each HTML file** in Chrome/Edge
2. **Set browser window to exact size** (or use browser dev tools)
3. **Take screenshot**:
   - Mac: Cmd+Shift+4, then spacebar to capture window
   - Windows: Use Snipping Tool or Snagit
   - Or use browser extensions like "Full Page Screen Capture"

### Method 2: Using Browser DevTools (Recommended)

1. Open the HTML file in Chrome
2. Press F12 to open DevTools
3. Press Cmd+Shift+P (Mac) or Ctrl+Shift+P (Windows)
4. Type "Capture screenshot"
5. Select "Capture node screenshot" and click on the main element

### Required Screenshots

#### 1. Screenshots for Store Listing (1280x800 or 640x400)
- **screenshot-1-popup.html** → Save as `screenshot-1.png`
  - Shows the main popup interface
  
- **screenshot-2-settings.html** → Save as `screenshot-2.png`
  - Shows the settings page

- **Create 1-3 more screenshots** from your actual extension:
  - Blocked page example
  - Gmail features
  - Threat history

#### 2. Small Promotional Tile (440x280 - REQUIRED)
- **promo-tile-440x280.html** → Save as `promo-small.png`
  - Must be exactly 440x280 pixels
  - PNG or JPEG format

#### 3. Marquee Promotional Tile (1400x560 - Optional but Recommended)
- **promo-marquee-1400x560.html** → Save as `promo-marquee.png`
  - Must be exactly 1400x560 pixels
  - PNG or JPEG format

## Quick Screenshot Instructions

### For Screenshots (1280x800):
```bash
# 1. Open file in browser
open screenshot-1-popup.html

# 2. Set exact window size (Chrome DevTools)
# - Open DevTools (F12)
# - Toggle device toolbar (Cmd+Shift+M)
# - Select "Responsive"
# - Set dimensions to 1280x800
# - Take screenshot (Cmd+Shift+P → "Capture screenshot")
```

### For Promotional Tiles (exact sizes):
```bash
# For 440x280 tile
open promo-tile-440x280.html
# DevTools → Set 440x280 → Capture screenshot

# For 1400x560 marquee
open promo-marquee-1400x560.html
# DevTools → Set 1400x560 → Capture screenshot
```

## Using Screenshot Tools

### Mac - Built-in Screenshot
1. Cmd+Shift+5 → Options → Show Mouse Pointer (disable)
2. Select area and capture

### Windows - Snipping Tool
1. Open Snipping Tool
2. New → Rectangular Snip
3. Save as PNG

### Browser Extension - Awesome Screenshot
1. Install "Awesome Screenshot" extension
2. Select "Visible part of page"
3. Save with exact dimensions

## File Checklist

Before submitting to Chrome Web Store, ensure you have:

- [ ] At least 1 screenshot (1280x800 or 640x400)
- [ ] Small promotional tile (440x280) - REQUIRED
- [ ] Marquee tile (1400x560) - Optional but recommended
- [ ] icon16.png (already in /icons)
- [ ] icon48.png (already in /icons)
- [ ] icon128.png (already in /icons)

## Tips for Best Results

1. **Use PNG format** for better quality
2. **Ensure exact dimensions** - Chrome Web Store is strict about sizes
3. **High contrast** - Make sure text is readable
4. **Show actual features** - Use real screenshots when possible
5. **Professional appearance** - No watermarks or copyrighted content

## Alternative: Use Figma or Canva

If you prefer design tools:

1. **Figma** (free): Create frames with exact dimensions
2. **Canva** (free): Use custom dimensions
3. **Photoshop**: Create new documents with exact sizes

Copy the design from the HTML templates and recreate in your preferred tool.

## Quick Start (Easiest Method)

1. Open Chrome
2. Load each HTML file
3. F12 → Cmd+Shift+P → "Capture node screenshot"
4. Click the main container element
5. Save with appropriate name
6. Verify dimensions before uploading

---

**Need help?** Check CHROME_WEB_STORE_SUBMISSION.md for full submission guide.
