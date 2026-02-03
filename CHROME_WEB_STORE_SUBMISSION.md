# Chrome Web Store Submission Guide for DirectMind

## Prerequisites

1. **Google Account**: You need a Google account to access the Chrome Web Store Developer Dashboard
2. **Developer Fee**: One-time $5 registration fee
3. **Extension Files**: Your extension must be packaged as a ZIP file

## Step-by-Step Submission Process

### Step 1: Register as a Chrome Web Store Developer

1. Go to [Chrome Web Store Developer Dashboard](https://chrome.google.com/webstore/devconsole)
2. Sign in with your Google account
3. Accept the developer agreement
4. Pay the one-time $5 developer registration fee

### Step 2: Prepare Your Extension Package

1. **Create a ZIP file** of your extension:
   ```bash
   cd /Users/tpk/Documents/directMind
   zip -r directmind-1.0.0.zip . -x "*.git*" -x "*node_modules*" -x "*.DS_Store" -x "CHROME_WEB_STORE_SUBMISSION.md" -x ".claude/*"
   ```

2. **Verify the ZIP contents** include:
   - manifest.json
   - All folders (background, blocked, content, data, icons, lib, popup, settings)
   - All required icons (16x16, 48x48, 128x128)

### Step 3: Prepare Required Assets

You need the following promotional images:

#### Required Images:
1. **Icon** (Already have ✓)
   - 128x128 PNG (icon128.png)

2. **Small Promotional Tile** (REQUIRED)
   - Size: 440x280 pixels
   - Format: PNG or JPEG
   - Purpose: Shown in Chrome Web Store search results

3. **Screenshots** (At least 1, maximum 5)
   - Size: 1280x800 or 640x400 pixels
   - Format: PNG or JPEG
   - Purpose: Show your extension in action
   - Recommended: 3-5 screenshots showing key features

#### Optional but Recommended:
4. **Marquee Promotional Tile**
   - Size: 1400x560 pixels
   - Format: PNG or JPEG
   - Purpose: Featured placement in Chrome Web Store

### Step 4: Prepare Store Listing Information

#### Basic Information:
- **Name**: DirectMind
- **Version**: 1.0.0
- **Description** (Short - max 132 characters):
  "Protect yourself from malicious websites, suspicious scripts, and dangerous downloads"

#### Detailed Description (what users will see):
```
DirectMind is your comprehensive browser security guardian that provides real-time protection against web-based threats.

🛡️ KEY FEATURES:

• Real-time URL Threat Detection - Block malicious websites before they load
• Crypto Mining Prevention - Detect and stop crypto mining scripts
• Keylogger & Clipboard Protection - Prevent data theft attempts
• Advanced Behavior Analysis - Monitor suspicious JavaScript activities
• Download File Scanning - Scan files for threats before they reach your computer
• Gmail Integration - Enhanced email security and smart inbox management
• Customizable Protection Levels - Choose from full page blocks, popups, or banners
• Comprehensive Threat History - Track all blocked threats

🔒 MULTI-LAYER PROTECTION:

DirectMind uses a sophisticated multi-layer security system that:
- Monitors URLs against local blacklists and external threat intelligence
- Analyzes webpage behavior patterns in real-time
- Detects phishing attempts and suspicious redirects
- Prevents form hijacking and data exfiltration
- Scans downloads for malicious content

💼 PERFECT FOR:

- Privacy-conscious users
- Security professionals
- Businesses protecting their data
- Anyone who wants safe browsing

📊 SMART GMAIL FEATURES:

- Automatic important email detection
- Low-engagement sender recommendations
- Unsubscribe link finder
- Email engagement tracking

Created by Jeremy Topaka | Jerttech
Contact: support@directmind.com

Your personal security guardian on the web.
```

#### Category:
- Primary: **Productivity** or **Privacy & Security**

#### Language:
- English (United States)

#### Privacy Policy:
You need to provide a privacy policy URL or create one. See PRIVACY_POLICY.md

### Step 5: Submit for Review

1. **Upload ZIP file** to Chrome Web Store Developer Dashboard
2. **Add store listing details**:
   - Extension name
   - Description
   - Category
   - Language
   - Screenshots
   - Promotional images
   - Privacy policy link
   - Support URL (optional): Your website or GitHub
   
3. **Set pricing**: Free

4. **Select regions**: Worldwide or specific countries

5. **Preview your listing**

6. **Submit for review**

### Step 6: Review Process

- **Review Time**: Typically 1-3 business days (can be longer)
- **Automated Checks**: Google runs automated security and policy checks
- **Manual Review**: Human review for policy compliance
- **Status Updates**: Check dashboard for status updates

### Step 7: After Approval

Once approved:
1. Your extension will be live on Chrome Web Store
2. You'll get a unique extension URL
3. Users can install it directly from the store
4. You can track installations, ratings, and reviews

## Important Notes

### Permissions Justification
Your extension requests these permissions:
- **webNavigation**: Required to monitor navigation and detect threats
- **tabs**: Required to check URLs and update badge status
- **storage**: Required to save settings and threat history
- **downloads**: Required to scan downloaded files
- **activeTab**: Required to interact with current page
- **scripting**: Required to inject content scripts
- **alarms**: Required for periodic security checks
- **host_permissions (<all_urls>)**: Required to protect all websites

Be prepared to justify these permissions if asked during review.

### Single Purpose Policy
Your extension must have a clear, single purpose. DirectMind's purpose is:
**"Web security and threat protection"**

### Policy Compliance
Ensure your extension:
- ✓ Clearly states what it does
- ✓ Requests only necessary permissions
- ✓ Doesn't collect personal data without consent
- ✓ Has a privacy policy
- ✓ Doesn't include obfuscated code
- ✓ Doesn't manipulate Chrome functionality

## Updating Your Extension

To update after initial publication:
1. Update version number in manifest.json
2. Create new ZIP file
3. Upload to Chrome Web Store Developer Dashboard
4. Submit for review
5. Updates are typically reviewed faster (1-2 days)

## Resources

- [Chrome Web Store Developer Dashboard](https://chrome.google.com/webstore/devconsole)
- [Developer Program Policies](https://developer.chrome.com/docs/webstore/program-policies/)
- [Best Practices](https://developer.chrome.com/docs/webstore/best_practices/)
- [Branding Guidelines](https://developer.chrome.com/docs/webstore/branding/)

## Support

For issues during submission:
- Check Chrome Web Store Developer Support
- Review rejection reasons carefully
- Fix issues and resubmit

---

**Created**: February 3, 2026
**Extension**: DirectMind v1.0.0
**Developer**: Jeremy Topaka | Jerttech
