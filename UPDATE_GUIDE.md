# DirectMind Update Guide

## How to Push Updates to Users

Chrome extensions update automatically through the Chrome Web Store. Here's how to release updates:

## Update Process (Step-by-Step)

### 1. Make Your Changes
Edit your extension files as needed (bug fixes, new features, etc.)

### 2. Update Version Number
**IMPORTANT**: You MUST increment the version in `manifest.json`

```json
{
  "version": "1.0.1"  // Changed from "1.0.0"
}
```

**Version Numbering Rules:**
- **1.0.1** - Bug fixes, minor changes
- **1.1.0** - New features (backwards compatible)
- **2.0.0** - Major changes, breaking updates

### 3. Test Your Changes
```bash
# Load unpacked extension in Chrome
# chrome://extensions/ → Enable Developer Mode → Load Unpacked
# Test all functionality
```

### 4. Package New Version
```bash
cd /Users/tpk/Documents/directMind
./package-extension.sh
```

This creates: `directmind-1.0.1.zip` (or whatever version you set)

### 5. Upload to Chrome Web Store
1. Go to [Chrome Web Store Developer Dashboard](https://chrome.google.com/webstore/devconsole)
2. Click on your **DirectMind** extension
3. Click **"Package"** tab
4. Click **"Upload new package"**
5. Select your new ZIP file (`directmind-1.0.1.zip`)
6. Click **"Submit for review"**

### 6. Wait for Review
- **Minor updates**: Usually 1-2 days
- **Major updates**: Can take 3-7 days
- **Status tracking**: Check dashboard for approval status

### 7. Automatic Distribution
Once approved:
- ✅ Update goes live on Chrome Web Store
- ✅ Chrome automatically pushes to all users within ~5 hours
- ✅ No action needed from users

## Update Timeline

```
You submit update → Review (1-7 days) → Approved → Live on store
                                                   ↓
                                    Chrome auto-updates users (5 hours)
```

## User Update Experience

### What Users See:
1. **Silent update**: Most users never notice (happens in background)
2. **Extension reloads**: Automatically when browser restarts
3. **No data loss**: Settings and data preserved (using chrome.storage)

### When Updates Apply:
- Browser restart
- Extension reload
- Automatic background update (every ~5 hours)

## Emergency Updates (Hot Fixes)

If you need to push a critical bug fix quickly:

### Fast Update Process:
```bash
# 1. Fix the critical bug
# 2. Increment version (e.g., 1.0.0 → 1.0.1)
vim manifest.json  # Change version

# 3. Package immediately
./package-extension.sh

# 4. Upload to Chrome Web Store with note
# In submission notes: "Critical security fix for [issue]"

# 5. Priority review
# Google may expedite critical security fixes
```

## Version Update Examples

### Example 1: Bug Fix
```json
// Before
"version": "1.0.0"

// After (fixed crash on popup)
"version": "1.0.1"
```

### Example 2: New Feature
```json
// Before
"version": "1.0.1"

// After (added dark mode)
"version": "1.1.0"
```

### Example 3: Major Update
```json
// Before
"version": "1.5.3"

// After (complete redesign)
"version": "2.0.0"
```

## Communicating Updates to Users

### 1. Update Notes in Store Listing
When uploading, you can add "What's new":
```
Version 1.0.1
- Fixed popup crash on Chrome 120+
- Improved threat detection speed
- Updated Gmail integration
```

### 2. In-Extension Notifications (Optional)
You can show a "What's New" message to users:

```javascript
// In background/service-worker.js
chrome.runtime.onInstalled.addListener((details) => {
  if (details.reason === 'update') {
    const previousVersion = details.previousVersion;
    const currentVersion = chrome.runtime.getManifest().version;
    
    console.log(`Updated from ${previousVersion} to ${currentVersion}`);
    
    // Optional: Show notification or badge
    chrome.action.setBadgeText({ text: 'NEW' });
    chrome.action.setBadgeBackgroundColor({ color: '#4CAF50' });
    
    // Optional: Open changelog page
    // chrome.tabs.create({ url: 'changelog.html' });
  }
});
```

### 3. Changelog File (Recommended)
Create a `CHANGELOG.md` in your project:

```markdown
# Changelog

## [1.0.1] - 2026-02-04
### Fixed
- Popup crash on Chrome 120+
- Gmail detection accuracy

### Improved
- Threat detection speed by 20%

## [1.0.0] - 2026-02-03
- Initial release
```

## Cannot Update Same Version

**IMPORTANT**: You **cannot** push updates without changing version number.

❌ **This will NOT work:**
```json
// Keep version 1.0.0
// Make changes
// Upload → Chrome Web Store will reject
```

✅ **Always increment version:**
```json
// Change to 1.0.1
// Make changes
// Upload → Chrome Web Store accepts
```

## Update Best Practices

### 1. Test Before Publishing
```bash
# Always test in Chrome before submitting
# Load unpacked → Test → Package → Upload
```

### 2. Gradual Rollout (Optional)
Chrome Web Store doesn't support gradual rollouts natively, but you can:
- Submit update
- Monitor crash reports
- If issues found, quickly push 1.0.2 fix

### 3. Keep Backward Compatibility
```javascript
// Good: Check for new data structure
const settings = await chrome.storage.sync.get('settings');
if (!settings.newFeature) {
  settings.newFeature = 'default';
}

// Bad: Assume new structure exists
// This will break for users on old version during update
```

### 4. Migration Scripts
If data structure changes:

```javascript
chrome.runtime.onInstalled.addListener(async (details) => {
  if (details.reason === 'update') {
    const previousVersion = details.previousVersion;
    
    // Migrate data from old to new format
    if (previousVersion === '1.0.0') {
      const oldData = await chrome.storage.local.get('oldFormat');
      const newData = migrateToNewFormat(oldData);
      await chrome.storage.local.set({ newFormat: newData });
      await chrome.storage.local.remove('oldFormat');
    }
  }
});
```

## Quick Update Checklist

Before submitting an update:

- [ ] Version number incremented in manifest.json
- [ ] All changes tested locally
- [ ] No console errors
- [ ] Extension works in Chrome (latest version)
- [ ] Data migration script added (if needed)
- [ ] Changelog updated
- [ ] Package created with `./package-extension.sh`
- [ ] Uploaded to Chrome Web Store
- [ ] "What's new" section filled out

## Force Users to Update (Advanced)

If you need to **require** users to update (rare):

```javascript
// In background/service-worker.js
const MINIMUM_VERSION = '1.0.5';
const CURRENT_VERSION = chrome.runtime.getManifest().version;

function compareVersions(v1, v2) {
  const parts1 = v1.split('.').map(Number);
  const parts2 = v2.split('.').map(Number);
  
  for (let i = 0; i < 3; i++) {
    if (parts1[i] > parts2[i]) return 1;
    if (parts1[i] < parts2[i]) return -1;
  }
  return 0;
}

if (compareVersions(CURRENT_VERSION, MINIMUM_VERSION) < 0) {
  // Show update required message
  chrome.action.setPopup({ popup: 'update-required.html' });
}
```

## Monitoring Updates

### Check Update Status
```javascript
// In background script
chrome.runtime.requestUpdateCheck((status) => {
  if (status === 'update_available') {
    console.log('Update available!');
  } else if (status === 'no_update') {
    console.log('Already up to date');
  } else if (status === 'throttled') {
    console.log('Update check throttled');
  }
});
```

## Summary

- ✅ Chrome handles all updates automatically
- ✅ You must increment version number for each update
- ✅ Users get updates within ~5 hours of approval
- ✅ No OTA system needed - Chrome Web Store does it all
- ✅ Use semantic versioning (MAJOR.MINOR.PATCH)
- ✅ Test thoroughly before each release

---

**Need to update?** Just increment version → package → upload → done!

**Users never have to manually update** - Chrome does it automatically.
