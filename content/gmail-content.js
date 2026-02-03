/**
 * DirectMind Gmail Content Script
 * Provides email security scanning, smart management, and unsubscribe features for Gmail
 */

console.log('DirectMind Gmail: Script loaded on', window.location.href);

(function() {
  'use strict';

  // Prevent multiple injections
  if (window.__directMindGmailInjected) {
    console.log('DirectMind Gmail: Already injected, skipping');
    return;
  }
  window.__directMindGmailInjected = true;
  console.log('DirectMind Gmail: Initializing...');

  // Gmail category selectors (these may need updates if Gmail changes)
  const GMAIL_SELECTORS = {
    inboxLink: 'a[href*="#inbox"]',
    categoryTabs: '.aKz',
    primaryTab: 'div[data-tooltip="Primary"]',
    socialTab: 'div[data-tooltip="Social"]',
    promotionsTab: 'div[data-tooltip="Promotions"]',
    updatesTab: 'div[data-tooltip="Updates"]',
    forumsTab: 'div[data-tooltip="Forums"]',
    emailRow: 'tr.zA',
    emailCheckbox: 'div[role="checkbox"]',
    emailSender: '.yX.xY .yW span[email], .yX.xY .zF',
    emailSubject: '.bog span, .bqe',
    emailBody: '.a3s.aiL',
    emailLink: '.a3s.aiL a',
    attachmentChip: '.aZo',
    attachmentName: '.aV3',
    composeButton: '.T-I.T-I-KE.L3',
    toolbar: '.G-tF',
    moreButton: '.J-M.jQjAxd',
    deleteButton: 'div[act="10"]',
    selectAllCheckbox: 'div[gh="mtb"] div[role="checkbox"]'
  };

  // Important email keywords (legitimate urgency, not phishing)
  const IMPORTANT_KEYWORDS = {
    high: [
      'meeting invite', 'calendar invite', 'interview', 'offer letter', 'job offer',
      'deadline', 'due today', 'due tomorrow', 'payment due', 'invoice attached',
      'contract', 'agreement', 'signature required', 'sign by', 'urgent meeting',
      'flight confirmation', 'booking confirmation', 'reservation', 'itinerary',
      'password reset', 'two-factor', '2fa', 'verification code', 'login alert',
      'shipped', 'delivered', 'out for delivery', 'tracking number'
    ],
    medium: [
      'reminder', 'follow up', 'following up', 'response needed', 'reply needed',
      'action required', 'please review', 'feedback requested', 'approval needed',
      'mentioned you', 'tagged you', 'assigned to you', 'shared with you',
      'commented on', 'replied to your'
    ]
  };

  // Unsubscribe link patterns
  const UNSUBSCRIBE_PATTERNS = [
    /unsubscribe/i,
    /opt.?out/i,
    /remove.?from.?(list|mailing)/i,
    /manage.?preferences/i,
    /email.?preferences/i,
    /subscription.?preferences/i,
    /stop.?receiving/i,
    /no.?longer.?wish/i
  ];

  // Phishing indicators
  const PHISHING_PATTERNS = {
    urgentKeywords: [
      'urgent', 'immediate action', 'account suspended', 'verify your account',
      'confirm your identity', 'unusual activity', 'security alert',
      'password expire', 'update payment', 'account will be closed',
      'act now', 'limited time', 'verify immediately', 'suspended account',
      'unauthorized access', 'click here immediately', 'within 24 hours',
      'your account has been', 'failure to verify', 'risk of suspension'
    ],
    suspiciousSenders: [
      'noreply@', 'security@', 'support@', 'admin@', 'service@',
      'notification@', 'alert@', 'verify@', 'confirm@', 'update@'
    ],
    brandImpersonation: [
      'paypal', 'amazon', 'apple', 'microsoft', 'google', 'facebook',
      'netflix', 'bank', 'chase', 'wellsfargo', 'citibank', 'amex',
      'visa', 'mastercard', 'usps', 'fedex', 'ups', 'dhl', 'irs',
      'coinbase', 'binance', 'dropbox', 'linkedin', 'instagram', 'twitter'
    ]
  };

  // Risky attachment extensions
  const RISKY_EXTENSIONS = {
    dangerous: ['.exe', '.msi', '.bat', '.cmd', '.ps1', '.vbs', '.hta', '.scr', '.pif', '.com'],
    suspicious: ['.js', '.jse', '.jar', '.docm', '.xlsm', '.pptm', '.zip', '.rar', '.7z', '.iso']
  };

  // State
  let emailCounts = {
    primary: 0,
    social: 0,
    promotions: 0,
    updates: 0,
    forums: 0
  };
  let panelVisible = false;
  let scanResults = {
    phishingEmails: [],
    riskyLinks: [],
    riskyAttachments: []
  };

  // Smart email management state
  let engagementData = {}; // { senderEmail: { opened: 0, ignored: 0, deleted: 0, lastSeen: timestamp } }
  let unsubscribeSenders = []; // Senders with unsubscribe links detected
  let importantEmails = []; // Emails flagged as potentially important
  let autoDeleteRules = []; // Senders to auto-delete
  let currentlyViewedEmail = null; // Track which email is being viewed
  let shownNotifications = new Set(); // Track which emails have been shown in notifications
  let dismissedNotifications = new Set(); // Track which emails have been dismissed

  // Gmail settings (loaded from storage)
  let gmailSettings = {
    enableImportantDetection: true,
    enableUnsubscribeSuggestions: true,
    enableAutoDelete: true,
    enableImportantNotifications: true,
    engagementThreshold: 40
  };

  /**
   * Send message to background script
   */
  function sendToBackground(message) {
    return new Promise((resolve) => {
      try {
        chrome.runtime.sendMessage(message, resolve);
      } catch (e) {
        resolve({ error: e.message });
      }
    });
  }

  /**
   * Report Gmail-specific finding
   */
  function reportGmailFinding(type, severity, details) {
    sendToBackground({
      type: 'GMAIL_FINDING',
      finding: {
        type,
        severity,
        details,
        timestamp: Date.now(),
        url: window.location.href
      }
    });
  }

  /**
   * Load engagement data from storage
   */
  async function loadEngagementData() {
    return new Promise((resolve) => {
      chrome.storage.local.get(['engagementData', 'autoDeleteRules', 'gmailSettings'], (result) => {
        engagementData = result.engagementData || {};
        autoDeleteRules = result.autoDeleteRules || [];
        if (result.gmailSettings) {
          gmailSettings = { ...gmailSettings, ...result.gmailSettings };
        }
        console.log('DirectMind Gmail: Loaded engagement data for', Object.keys(engagementData).length, 'senders');
        console.log('DirectMind Gmail: Settings loaded', gmailSettings);
        resolve();
      });
    });
  }

  /**
   * Monitor when emails are opened/read
   */
  function monitorEmailOpening() {
    // Watch for when an email is opened in the reading pane
    const checkOpenedEmail = () => {
      const openEmailElement = document.querySelector('.ii.gt'); // Gmail's email body container
      if (openEmailElement) {
        // Get the sender email from the opened email
        const senderElement = document.querySelector('.gD[email]');
        const subjectElement = document.querySelector('.hP');
        
        if (senderElement && subjectElement) {
          const sender = senderElement.getAttribute('email');
          const subject = subjectElement.textContent;
          const emailId = `${sender}-${subject}`;
          
          // Mark this email as read/dismissed so we don't show it again
          if (!dismissedNotifications.has(emailId)) {
            dismissedNotifications.add(emailId);
            console.log('DirectMind: Email opened, marked as read:', emailId);
            
            // Show next important email
            setTimeout(() => showNextImportantEmail(), 2000);
          }
        }
      }
    };

    // Check when emails are clicked
    document.addEventListener('click', (e) => {
      const emailRow = e.target.closest('tr.zA');
      if (emailRow) {
        setTimeout(checkOpenedEmail, 500);
      }
    }, true);
    
    // Clear dismissed notifications when navigating to different Gmail views
    // This allows notifications to show again if user goes to a different inbox view
    const urlChangeHandler = () => {
      const currentHash = window.location.hash;
      if (window.__dmLastHash !== currentHash) {
        // Only clear if switching between major sections (inbox, sent, etc.)
        if (window.__dmLastHash && currentHash.includes('#inbox') !== window.__dmLastHash.includes('#inbox')) {
          console.log('DirectMind: Gmail view changed, resetting notification tracking for new view');
          shownNotifications.clear();
          dismissedNotifications.clear();
        }
        window.__dmLastHash = currentHash;
      }
    };
    
    // Watch for URL changes in Gmail
    setInterval(urlChangeHandler, 1000);
  }
  /**
   * Save engagement data to storage
   */
  function saveEngagementData() {
    chrome.storage.local.set({
      engagementData,
      autoDeleteRules
    });
  }

  /**
   * Track email engagement (opened, ignored, deleted)
   */
  function trackEngagement(senderEmail, action) {
    if (!senderEmail) return;

    const normalizedEmail = senderEmail.toLowerCase().trim();

    if (!engagementData[normalizedEmail]) {
      engagementData[normalizedEmail] = {
        opened: 0,
        ignored: 0,
        deleted: 0,
        received: 0,
        lastSeen: Date.now(),
        firstSeen: Date.now()
      };
    }

    const data = engagementData[normalizedEmail];
    data.lastSeen = Date.now();

    switch (action) {
      case 'opened':
        data.opened++;
        break;
      case 'ignored':
        data.ignored++;
        break;
      case 'deleted':
        data.deleted++;
        break;
      case 'received':
        data.received++;
        break;
    }

    saveEngagementData();
  }

  /**
   * Calculate engagement score for a sender (0-100)
   * Higher score = more engaged, Lower score = likely unwanted
   */
  function calculateEngagementScore(senderEmail) {
    const normalizedEmail = senderEmail.toLowerCase().trim();
    const data = engagementData[normalizedEmail];

    if (!data || data.received === 0) return 50; // Unknown sender

    const totalReceived = data.received || 1;
    const openRate = data.opened / totalReceived;
    const deleteRate = data.deleted / totalReceived;
    const ignoreRate = data.ignored / totalReceived;

    // Score calculation
    let score = 50; // Base score
    score += openRate * 40; // Up to +40 for high open rate
    score -= deleteRate * 30; // Up to -30 for high delete rate
    score -= ignoreRate * 20; // Up to -20 for high ignore rate

    // Bonus for recent interaction
    const daysSinceOpened = data.opened > 0 ?
      (Date.now() - data.lastSeen) / (1000 * 60 * 60 * 24) : 30;
    if (daysSinceOpened < 7 && data.opened > 0) {
      score += 10;
    }

    return Math.max(0, Math.min(100, Math.round(score)));
  }

  /**
   * Get low engagement senders (candidates for unsubscribe)
   */
  function getLowEngagementSenders(threshold = 30) {
    const lowEngagement = [];

    for (const [email, data] of Object.entries(engagementData)) {
      if (data.received >= 3) { // At least 3 emails received
        const score = calculateEngagementScore(email);
        if (score < threshold) {
          lowEngagement.push({
            email,
            score,
            received: data.received,
            opened: data.opened,
            deleted: data.deleted,
            lastSeen: data.lastSeen
          });
        }
      }
    }

    // Sort by score (lowest first)
    return lowEngagement.sort((a, b) => a.score - b.score);
  }

  /**
   * Detect if an email is potentially important
   */
  function detectImportantEmail(sender, subject, body = '') {
    const combinedText = `${subject} ${body}`.toLowerCase();
    const reasons = [];
    let importance = 'low';

    // Check high priority keywords
    for (const keyword of IMPORTANT_KEYWORDS.high) {
      if (combinedText.includes(keyword.toLowerCase())) {
        reasons.push(keyword);
        importance = 'high';
      }
    }

    // Check medium priority keywords (only if not already high)
    if (importance !== 'high') {
      for (const keyword of IMPORTANT_KEYWORDS.medium) {
        if (combinedText.includes(keyword.toLowerCase())) {
          reasons.push(keyword);
          importance = 'medium';
        }
      }
    }

    // Check if from a known engaged sender
    const score = calculateEngagementScore(sender);
    if (score > 70) {
      reasons.push('Frequently opened sender');
      if (importance === 'low') importance = 'medium';
    }

    // Check if it's a reply to user's email
    if (subject.toLowerCase().startsWith('re:') && score > 50) {
      reasons.push('Reply to your email');
      importance = importance === 'low' ? 'medium' : importance;
    }

    return {
      isImportant: importance !== 'low',
      importance,
      reasons
    };
  }

  /**
   * Find unsubscribe link in email content
   */
  function findUnsubscribeLink(emailElement) {
    if (!emailElement) return null;

    const links = emailElement.querySelectorAll('a[href]');

    for (const link of links) {
      const href = link.href || '';
      const text = link.textContent || '';

      // Check if link text or URL matches unsubscribe patterns
      for (const pattern of UNSUBSCRIBE_PATTERNS) {
        if (pattern.test(text) || pattern.test(href)) {
          return {
            url: href,
            text: text.trim().substring(0, 50)
          };
        }
      }
    }

    // Also check for List-Unsubscribe in email headers (if visible)
    const headerArea = document.querySelector('.ha, .ajy');
    if (headerArea) {
      const headerText = headerArea.textContent || '';
      if (headerText.toLowerCase().includes('unsubscribe')) {
        const unsubLink = headerArea.querySelector('a[href*="unsubscribe"]');
        if (unsubLink) {
          return {
            url: unsubLink.href,
            text: 'List-Unsubscribe header'
          };
        }
      }
    }

    return null;
  }

  /**
   * Scan current view for unsubscribe opportunities
   */
  function scanForUnsubscribeSenders() {
    unsubscribeSenders = [];

    // Check if feature is enabled
    if (!gmailSettings.enableUnsubscribeSuggestions) {
      return unsubscribeSenders;
    }

    // Get visible email rows
    const emailRows = document.querySelectorAll('tr.zA');
    const seenSenders = new Set();
    const threshold = gmailSettings.engagementThreshold || 40;

    emailRows.forEach(row => {
      const senderEl = row.querySelector('.yX.xY .yW span[email], .yX.xY .zF, .yW span[email]');
      const senderEmail = senderEl?.getAttribute('email') || '';

      if (senderEmail && !seenSenders.has(senderEmail.toLowerCase())) {
        seenSenders.add(senderEmail.toLowerCase());

        const score = calculateEngagementScore(senderEmail);
        const data = engagementData[senderEmail.toLowerCase()];

        // Track as received
        trackEngagement(senderEmail, 'received');

        // If low engagement (below threshold), mark for potential unsubscribe
        if (score < threshold && data && data.received >= 2) {
          unsubscribeSenders.push({
            email: senderEmail,
            score,
            received: data?.received || 0,
            opened: data?.opened || 0
          });
        }
      }
    });

    // Sort by score (lowest engagement first)
    unsubscribeSenders.sort((a, b) => a.score - b.score);

    return unsubscribeSenders;
  }

  /**
   * Scan for important emails in current view
   */
  function scanForImportantEmails() {
    importantEmails = [];

    // Check if feature is enabled
    if (!gmailSettings.enableImportantDetection) {
      return importantEmails;
    }

    const emailRows = document.querySelectorAll('tr.zA');

    emailRows.forEach(row => {
      const senderEl = row.querySelector('.yX.xY .yW span[email], .yX.xY .zF, .yW span[email]');
      const subjectEl = row.querySelector('.bog span, .bqe, .y2');
      const isUnread = row.classList.contains('zE');

      const sender = senderEl?.getAttribute('email') || senderEl?.textContent || '';
      const subject = subjectEl?.textContent || '';

      if (isUnread) {
        const importance = detectImportantEmail(sender, subject);

        if (importance.isImportant) {
          importantEmails.push({
            sender,
            subject: subject.substring(0, 60),
            importance: importance.importance,
            reasons: importance.reasons,
            row
          });

          // Highlight important emails
          if (importance.importance === 'high') {
            row.style.borderLeft = '4px solid #34a853';
            row.style.backgroundColor = 'rgba(52, 168, 83, 0.05)';
          } else {
            row.style.borderLeft = '4px solid #4285f4';
          }
        }
      }
    });

    return importantEmails;
  }

  /**
   * Show desktop notification for important email
   */
  function notifyImportantEmail(email) {
    if (Notification.permission === 'granted') {
      const notification = new Notification('DirectMind: Important Email', {
        body: `From: ${email.sender}\n${email.subject}`,
        icon: chrome.runtime.getURL('icons/icon48.png'),
        tag: 'directmind-important',
        requireInteraction: true
      });

      // When notification is clicked, open the email
      notification.onclick = () => {
        window.focus();
        if (email.row) {
          email.row.click();
          email.row.scrollIntoView({ behavior: 'smooth', block: 'center' });
        }
        notification.close();
      };
    } else if (Notification.permission !== 'denied') {
      Notification.requestPermission();
    }
  }

  /**
   * Add sender to auto-delete list
   */
  function addAutoDeleteRule(senderEmail) {
    const normalizedEmail = senderEmail.toLowerCase().trim();
    if (!autoDeleteRules.includes(normalizedEmail)) {
      autoDeleteRules.push(normalizedEmail);
      saveEngagementData();
      return true;
    }
    return false;
  }

  /**
   * Remove sender from auto-delete list
   */
  function removeAutoDeleteRule(senderEmail) {
    const normalizedEmail = senderEmail.toLowerCase().trim();
    const index = autoDeleteRules.indexOf(normalizedEmail);
    if (index > -1) {
      autoDeleteRules.splice(index, 1);
      saveEngagementData();
      return true;
    }
    return false;
  }

  /**
   * Check and auto-delete emails from blocked senders
   */
  function processAutoDelete() {
    // Check if feature is enabled
    if (!gmailSettings.enableAutoDelete) return;
    if (autoDeleteRules.length === 0) return;

    const emailRows = document.querySelectorAll('tr.zA');
    let deletedCount = 0;

    emailRows.forEach(row => {
      const senderEl = row.querySelector('.yX.xY .yW span[email], .yX.xY .zF, .yW span[email]');
      const senderEmail = (senderEl?.getAttribute('email') || '').toLowerCase();

      if (autoDeleteRules.includes(senderEmail)) {
        // Check the email for deletion
        const checkbox = row.querySelector('div[role="checkbox"]');
        if (checkbox && checkbox.getAttribute('aria-checked') !== 'true') {
          checkbox.click();
          deletedCount++;
        }
      }
    });

    if (deletedCount > 0) {
      // Click delete button after a short delay
      setTimeout(() => {
        const deleteBtn = document.querySelector('div[act="10"]') ||
                          document.querySelector('[aria-label="Delete"]');
        if (deleteBtn) {
          deleteBtn.click();
          showAlert('success', `Auto-deleted ${deletedCount} email(s) from blocked senders`);
        }
      }, 500);
    }
  }

  /**
   * Track when user opens an email
   */
  function setupEmailOpenTracking() {
    // Watch for email being opened (URL hash changes to include message ID)
    let lastHash = window.location.hash;

    const checkEmailOpen = () => {
      const currentHash = window.location.hash;

      // Detect when viewing a specific email (hash contains message ID pattern)
      if (currentHash !== lastHash) {
        lastHash = currentHash;

        // If we're viewing an email (not inbox list)
        if (currentHash.includes('/') && !currentHash.includes('inbox') &&
            !currentHash.includes('category')) {
          // Get sender from open email view
          setTimeout(() => {
            const senderEl = document.querySelector('.gD[email], .go[email]');
            if (senderEl) {
              const senderEmail = senderEl.getAttribute('email');
              if (senderEmail && senderEmail !== currentlyViewedEmail) {
                currentlyViewedEmail = senderEmail;
                trackEngagement(senderEmail, 'opened');
                console.log('DirectMind Gmail: Tracked email open from', senderEmail);
              }
            }
          }, 500);
        } else {
          currentlyViewedEmail = null;
        }
      }
    };

    // Check periodically and on hash change
    window.addEventListener('hashchange', checkEmailOpen);
    setInterval(checkEmailOpen, 1000);
  }

  /**
   * Create the DirectMind Gmail panel
   */
  function createGmailPanel() {
    // Remove existing panel if any
    const existing = document.getElementById('directmind-gmail-panel');
    if (existing) existing.remove();

    const panel = document.createElement('div');
    panel.id = 'directmind-gmail-panel';
    panel.innerHTML = `
      <style>
        #directmind-gmail-panel {
          position: fixed;
          top: 70px;
          right: 20px;
          width: 320px;
          background: #fff;
          border-radius: 12px;
          box-shadow: 0 4px 20px rgba(0,0,0,0.15);
          font-family: 'Google Sans', Roboto, sans-serif;
          z-index: 9999;
          overflow: hidden;
          transition: width 0.3s ease, height 0.3s ease, border-radius 0.3s ease;
          user-select: none;
        }
        #directmind-gmail-panel.minimized {
          width: 56px;
          height: 56px;
          border-radius: 50%;
          cursor: pointer;
          box-shadow: 0 4px 12px rgba(0,0,0,0.25);
        }
        #directmind-gmail-panel.minimized:hover {
          transform: scale(1.1);
          box-shadow: 0 6px 16px rgba(0,0,0,0.3);
        }
        #directmind-gmail-panel.minimized .dm-content {
          display: none;
        }
        #directmind-gmail-panel.minimized .dm-header {
          padding: 0;
          height: 56px;
          justify-content: center;
          align-items: center;
          cursor: pointer;
        }
        #directmind-gmail-panel.minimized .dm-header-title {
          display: none;
        }
        #directmind-gmail-panel.minimized .dm-minimize {
          display: none;
        }
        #directmind-gmail-panel.minimized .dm-minimized-icon {
          display: flex;
          font-size: 28px;
          animation: dm-pulse 2s infinite;
        }
        .dm-minimized-icon {
          display: none;
        }
        .dm-notification-dot {
          position: absolute;
          top: 8px;
          right: 8px;
          width: 14px;
          height: 14px;
          background: #ea4335;
          border-radius: 50%;
          border: 2px solid #fff;
          font-size: 9px;
          color: white;
          display: none;
          align-items: center;
          justify-content: center;
          font-weight: bold;
        }
        #directmind-gmail-panel.minimized .dm-notification-dot.has-notifications {
          display: flex;
        }
        @keyframes dm-pulse {
          0%, 100% { transform: scale(1); }
          50% { transform: scale(1.1); }
        }
        #directmind-gmail-panel.dragging {
          opacity: 0.9;
          cursor: grabbing !important;
        }
        .dm-drag-handle {
          cursor: grab;
        }
        .dm-drag-handle:active {
          cursor: grabbing;
        }
        .dm-header {
          background: linear-gradient(135deg, #4285f4 0%, #34a853 100%);
          color: white;
          padding: 12px 16px;
          display: flex;
          align-items: center;
          justify-content: space-between;
        }
        .dm-header-title {
          font-weight: 500;
          font-size: 14px;
          display: flex;
          align-items: center;
          gap: 8px;
        }
        .dm-header-icon {
          width: 24px;
          height: 24px;
          background: rgba(255,255,255,0.2);
          border-radius: 50%;
          display: flex;
          align-items: center;
          justify-content: center;
          font-size: 14px;
        }
        .dm-minimize {
          background: none;
          border: none;
          color: white;
          cursor: pointer;
          font-size: 18px;
          padding: 4px;
          opacity: 0.8;
        }
        .dm-minimize:hover {
          opacity: 1;
        }
        .dm-content {
          padding: 16px;
        }
        .dm-section {
          margin-bottom: 16px;
        }
        .dm-section:last-child {
          margin-bottom: 0;
        }
        .dm-section-title {
          font-size: 12px;
          font-weight: 500;
          color: #5f6368;
          text-transform: uppercase;
          margin-bottom: 8px;
          display: flex;
          align-items: center;
          gap: 6px;
        }
        .dm-category-grid {
          display: grid;
          grid-template-columns: 1fr 1fr;
          gap: 8px;
        }
        .dm-category-card {
          background: #f8f9fa;
          border-radius: 8px;
          padding: 12px;
          display: flex;
          flex-direction: column;
          align-items: center;
          gap: 4px;
          transition: all 0.2s;
          cursor: pointer;
          border: 2px solid transparent;
        }
        .dm-category-card:hover {
          background: #e8f0fe;
          border-color: #4285f4;
        }
        .dm-category-card.selected {
          background: #e8f0fe;
          border-color: #4285f4;
        }
        .dm-category-icon {
          font-size: 20px;
        }
        .dm-category-count {
          font-size: 20px;
          font-weight: 600;
          color: #202124;
        }
        .dm-category-label {
          font-size: 11px;
          color: #5f6368;
        }
        .dm-action-btn {
          width: 100%;
          padding: 10px 16px;
          border: none;
          border-radius: 8px;
          font-size: 13px;
          font-weight: 500;
          cursor: pointer;
          display: flex;
          align-items: center;
          justify-content: center;
          gap: 8px;
          transition: all 0.2s;
          margin-top: 8px;
        }
        .dm-action-btn.primary {
          background: #4285f4;
          color: white;
        }
        .dm-action-btn.primary:hover {
          background: #3367d6;
        }
        .dm-action-btn.danger {
          background: #ea4335;
          color: white;
        }
        .dm-action-btn.danger:hover {
          background: #d33426;
        }
        .dm-action-btn.secondary {
          background: #f1f3f4;
          color: #202124;
        }
        .dm-action-btn.secondary:hover {
          background: #e8eaed;
        }
        .dm-action-btn:disabled {
          opacity: 0.5;
          cursor: not-allowed;
        }
        .dm-alert {
          background: #fce8e6;
          border-left: 4px solid #ea4335;
          padding: 10px 12px;
          border-radius: 4px;
          font-size: 12px;
          color: #c5221f;
          display: flex;
          align-items: flex-start;
          gap: 8px;
        }
        .dm-alert.warning {
          background: #fef7e0;
          border-color: #f9ab00;
          color: #b06000;
        }
        .dm-alert.success {
          background: #e6f4ea;
          border-color: #34a853;
          color: #137333;
        }
        .dm-alert.info {
          background: #e8f0fe;
          border-color: #4285f4;
          color: #1967d2;
        }
        .dm-alert-icon {
          font-size: 14px;
          flex-shrink: 0;
        }
        .dm-stats {
          display: flex;
          justify-content: space-around;
          padding: 12px;
          background: #f8f9fa;
          border-radius: 8px;
        }
        .dm-stat {
          text-align: center;
        }
        .dm-stat-value {
          font-size: 18px;
          font-weight: 600;
          color: #202124;
        }
        .dm-stat-value.danger {
          color: #ea4335;
        }
        .dm-stat-value.warning {
          color: #f9ab00;
        }
        .dm-stat-label {
          font-size: 10px;
          color: #5f6368;
          text-transform: uppercase;
        }
        .dm-scan-progress {
          display: flex;
          align-items: center;
          gap: 8px;
          padding: 8px 12px;
          background: #e8f0fe;
          border-radius: 8px;
          font-size: 12px;
          color: #1967d2;
        }
        .dm-spinner {
          width: 16px;
          height: 16px;
          border: 2px solid #4285f4;
          border-top-color: transparent;
          border-radius: 50%;
          animation: dm-spin 1s linear infinite;
        }
        @keyframes dm-spin {
          to { transform: rotate(360deg); }
        }
        .dm-link-list {
          max-height: 120px;
          overflow-y: auto;
          font-size: 11px;
        }
        .dm-link-item {
          padding: 6px 8px;
          background: #fce8e6;
          border-radius: 4px;
          margin-bottom: 4px;
          display: flex;
          justify-content: space-between;
          align-items: center;
        }
        .dm-link-item.warning {
          background: #fef7e0;
        }
        .dm-link-url {
          overflow: hidden;
          text-overflow: ellipsis;
          white-space: nowrap;
          max-width: 200px;
        }
        .dm-refresh-btn {
          background: none;
          border: none;
          cursor: pointer;
          font-size: 14px;
          padding: 4px;
          border-radius: 50%;
          transition: all 0.2s;
        }
        .dm-refresh-btn:hover {
          background: rgba(0,0,0,0.1);
        }
        .dm-tabs {
          display: flex;
          border-bottom: 1px solid #e8eaed;
          margin-bottom: 12px;
        }
        .dm-tab {
          flex: 1;
          padding: 8px;
          text-align: center;
          font-size: 12px;
          cursor: pointer;
          border-bottom: 2px solid transparent;
          color: #5f6368;
          transition: all 0.2s;
        }
        .dm-tab:hover {
          background: #f8f9fa;
        }
        .dm-tab.active {
          color: #4285f4;
          border-bottom-color: #4285f4;
        }
        .dm-tab-content {
          display: none;
        }
        .dm-tab-content.active {
          display: block;
        }
        .dm-smart-list {
          max-height: 150px;
          overflow-y: auto;
          margin-bottom: 8px;
        }
        .dm-smart-item {
          display: flex;
          align-items: center;
          justify-content: space-between;
          padding: 8px;
          background: #f8f9fa;
          border-radius: 6px;
          margin-bottom: 6px;
          font-size: 12px;
        }
        .dm-smart-item:hover {
          background: #e8eaed;
        }
        .dm-smart-item.important-high {
          background: #e6f4ea;
          border-left: 3px solid #34a853;
        }
        .dm-smart-item.important-medium {
          background: #e8f0fe;
          border-left: 3px solid #4285f4;
        }
        .dm-smart-item.low-engagement {
          background: #fef7e0;
          border-left: 3px solid #f9ab00;
        }
        .dm-smart-item-info {
          flex: 1;
          min-width: 0;
          margin-right: 8px;
        }
        .dm-smart-item-email {
          font-weight: 500;
          color: #202124;
          white-space: nowrap;
          overflow: hidden;
          text-overflow: ellipsis;
        }
        .dm-smart-item-meta {
          font-size: 10px;
          color: #5f6368;
          margin-top: 2px;
        }
        .dm-smart-item-actions {
          display: flex;
          gap: 4px;
          flex-shrink: 0;
        }
        .dm-mini-btn {
          padding: 4px 8px;
          border: none;
          border-radius: 4px;
          font-size: 10px;
          cursor: pointer;
          transition: all 0.2s;
        }
        .dm-mini-btn.primary {
          background: #4285f4;
          color: white;
        }
        .dm-mini-btn.primary:hover {
          background: #3367d6;
        }
        .dm-mini-btn.danger {
          background: #ea4335;
          color: white;
        }
        .dm-mini-btn.danger:hover {
          background: #d33426;
        }
        .dm-mini-btn.success {
          background: #34a853;
          color: white;
        }
        .dm-mini-btn.success:hover {
          background: #2d8e47;
        }
        .dm-badge {
          background: #4285f4;
          color: white;
          font-size: 10px;
          padding: 2px 6px;
          border-radius: 10px;
          margin-left: 6px;
        }
        .dm-hint {
          font-size: 11px;
          color: #5f6368;
          margin-bottom: 8px;
          font-style: italic;
        }
        .dm-empty-state {
          text-align: center;
          padding: 16px;
          color: #5f6368;
          font-size: 12px;
        }
        .dm-score {
          display: inline-block;
          padding: 2px 6px;
          border-radius: 4px;
          font-size: 10px;
          font-weight: 500;
        }
        .dm-score.low {
          background: #fce8e6;
          color: #c5221f;
        }
        .dm-score.medium {
          background: #fef7e0;
          color: #b06000;
        }
        .dm-score.high {
          background: #e6f4ea;
          color: #137333;
        }
        .dm-notification-banner {
          position: fixed;
          top: 10px;
          left: 50%;
          transform: translateX(-50%);
          background: linear-gradient(135deg, #34a853 0%, #2d8e47 100%);
          color: white;
          padding: 16px 20px;
          border-radius: 12px;
          box-shadow: 0 4px 20px rgba(0,0,0,0.3), 0 0 0 1px rgba(255,255,255,0.1);
          z-index: 10000;
          display: flex;
          align-items: center;
          gap: 16px;
          font-family: 'Google Sans', Roboto, sans-serif;
          max-width: 500px;
          animation: dm-slide-down 0.3s ease;
        }
        @keyframes dm-slide-down {
          from {
            opacity: 0;
            transform: translateX(-50%) translateY(-20px);
          }
          to {
            opacity: 1;
            transform: translateX(-50%) translateY(0);
          }
        }
        .dm-banner-icon {
          font-size: 24px;
          flex-shrink: 0;
        }
        .dm-banner-content {
          flex: 1;
          min-width: 0;
        }
        .dm-banner-title {
          font-size: 14px;
          font-weight: 600;
          margin-bottom: 4px;
        }
        .dm-banner-text {
          font-size: 13px;
          opacity: 0.95;
          white-space: nowrap;
          overflow: hidden;
          text-overflow: ellipsis;
        }
        .dm-banner-actions {
          display: flex;
          gap: 8px;
          flex-shrink: 0;
        }
        .dm-notification-banner button {
          background: rgba(255,255,255,0.25);
          border: 1px solid rgba(255,255,255,0.3);
          color: white;
          padding: 8px 16px;
          border-radius: 6px;
          cursor: pointer;
          font-size: 13px;
          font-weight: 500;
          transition: all 0.2s ease;
          white-space: nowrap;
        }
        .dm-notification-banner button:hover {
          background: rgba(255,255,255,0.35);
          border-color: rgba(255,255,255,0.5);
          transform: translateY(-1px);
        }
        .dm-banner-read {
          background: rgba(255,255,255,0.9) !important;
          color: #34a853 !important;
          border-color: transparent !important;
        }
        .dm-banner-read:hover {
          background: white !important;
          box-shadow: 0 2px 8px rgba(0,0,0,0.15);
        }
      </style>
      <div class="dm-header dm-drag-handle">
        <span class="dm-minimized-icon">🛡️</span>
        <span class="dm-notification-dot" id="dm-notif-dot"></span>
        <div class="dm-header-title">
          <span class="dm-header-icon">🛡️</span>
          DirectMind Gmail
        </div>
        <button class="dm-minimize" title="Minimize">−</button>
      </div>
      <div class="dm-content">
        <div class="dm-tabs">
          <div class="dm-tab active" data-tab="inbox">📥 Inbox</div>
          <div class="dm-tab" data-tab="smart">🧠 Smart</div>
          <div class="dm-tab" data-tab="security">🔒 Security</div>
        </div>

        <div class="dm-tab-content active" data-content="inbox">
          <div class="dm-section">
            <div class="dm-section-title">
              📊 Email Categories
              <button class="dm-refresh-btn" id="dm-refresh-counts" title="Refresh">🔄</button>
            </div>
            <div class="dm-category-grid">
              <div class="dm-category-card" data-category="primary">
                <span class="dm-category-icon">📌</span>
                <span class="dm-category-count" id="dm-count-primary">-</span>
                <span class="dm-category-label">Primary</span>
              </div>
              <div class="dm-category-card" data-category="social">
                <span class="dm-category-icon">👥</span>
                <span class="dm-category-count" id="dm-count-social">-</span>
                <span class="dm-category-label">Social</span>
              </div>
              <div class="dm-category-card" data-category="promotions">
                <span class="dm-category-icon">🏷️</span>
                <span class="dm-category-count" id="dm-count-promotions">-</span>
                <span class="dm-category-label">Promotions</span>
              </div>
              <div class="dm-category-card" data-category="updates">
                <span class="dm-category-icon">📋</span>
                <span class="dm-category-count" id="dm-count-updates">-</span>
                <span class="dm-category-label">Updates</span>
              </div>
            </div>
          </div>

          <div class="dm-section">
            <button class="dm-action-btn danger" id="dm-delete-category" disabled>
              🗑️ Delete Selected Category
            </button>
            <button class="dm-action-btn secondary" id="dm-select-all">
              ☑️ Select All in View
            </button>
          </div>
        </div>

        <div class="dm-tab-content" data-content="smart">
          <div class="dm-section">
            <div class="dm-section-title">
              ⭐ Important Emails
              <button class="dm-refresh-btn" id="dm-refresh-important" title="Refresh">🔄</button>
            </div>
            <div id="dm-important-list" class="dm-smart-list">
              <div class="dm-scan-progress">
                <div class="dm-spinner"></div>
                <span>Scanning...</span>
              </div>
            </div>
          </div>

          <div class="dm-section">
            <div class="dm-section-title">
              📧 Unsubscribe Suggestions
              <span class="dm-badge" id="dm-unsub-count">0</span>
            </div>
            <div class="dm-hint">Senders you rarely open emails from:</div>
            <div id="dm-unsub-list" class="dm-smart-list">
              <div class="dm-empty-state">No suggestions yet. Keep using Gmail!</div>
            </div>
          </div>

          <div class="dm-section">
            <div class="dm-section-title">
              🗑️ Auto-Delete Rules
              <span class="dm-badge" id="dm-autodelete-count">0</span>
            </div>
            <div id="dm-autodelete-list" class="dm-smart-list">
              <div class="dm-empty-state">No auto-delete rules set</div>
            </div>
            <button class="dm-action-btn secondary" id="dm-run-autodelete">
              ▶️ Run Auto-Delete Now
            </button>
          </div>
        </div>

        <div class="dm-tab-content" data-content="security">
          <div class="dm-section">
            <div class="dm-stats">
              <div class="dm-stat">
                <div class="dm-stat-value danger" id="dm-phishing-count">0</div>
                <div class="dm-stat-label">Phishing</div>
              </div>
              <div class="dm-stat">
                <div class="dm-stat-value warning" id="dm-risky-links-count">0</div>
                <div class="dm-stat-label">Risky Links</div>
              </div>
              <div class="dm-stat">
                <div class="dm-stat-value warning" id="dm-risky-attach-count">0</div>
                <div class="dm-stat-label">Risky Files</div>
              </div>
            </div>
          </div>

          <div class="dm-section" id="dm-scan-status">
            <div class="dm-scan-progress">
              <div class="dm-spinner"></div>
              <span>Scanning emails...</span>
            </div>
          </div>

          <div class="dm-section" id="dm-alerts-container">
            <!-- Alerts will be inserted here -->
          </div>

          <div class="dm-section">
            <button class="dm-action-btn primary" id="dm-scan-now">
              🔍 Scan Current View
            </button>
          </div>
        </div>
      </div>
    `;

    document.body.appendChild(panel);
    setupPanelListeners(panel);
    panelVisible = true;

    return panel;
  }

  /**
   * Setup panel event listeners
   */
  function setupPanelListeners(panel) {
    // Minimize button
    panel.querySelector('.dm-minimize').addEventListener('click', (e) => {
      e.stopPropagation();
      panel.classList.add('minimized');
      savePanelPosition(panel);
    });

    // Click to expand when minimized
    panel.addEventListener('click', (e) => {
      if (panel.classList.contains('minimized')) {
        e.stopPropagation();
        panel.classList.remove('minimized');
      }
    });

    // Setup drag functionality
    setupDragAndDrop(panel);

    // Tab switching
    panel.querySelectorAll('.dm-tab').forEach(tab => {
      tab.addEventListener('click', () => {
        panel.querySelectorAll('.dm-tab').forEach(t => t.classList.remove('active'));
        panel.querySelectorAll('.dm-tab-content').forEach(c => c.classList.remove('active'));
        tab.classList.add('active');
        panel.querySelector(`[data-content="${tab.dataset.tab}"]`).classList.add('active');
      });
    });

    // Category selection
    let selectedCategory = null;
    panel.querySelectorAll('.dm-category-card').forEach(card => {
      card.addEventListener('click', () => {
        panel.querySelectorAll('.dm-category-card').forEach(c => c.classList.remove('selected'));
        card.classList.add('selected');
        selectedCategory = card.dataset.category;
        panel.querySelector('#dm-delete-category').disabled = false;

        // Navigate to category
        navigateToCategory(selectedCategory);
      });
    });

    // Refresh counts
    panel.querySelector('#dm-refresh-counts').addEventListener('click', () => {
      updateEmailCounts();
    });

    // Delete category
    panel.querySelector('#dm-delete-category').addEventListener('click', async () => {
      if (!selectedCategory) return;

      const confirmed = confirm(`Are you sure you want to delete all emails in ${selectedCategory}? This cannot be undone.`);
      if (confirmed) {
        await deleteAllInCategory(selectedCategory);
      }
    });

    // Select all
    panel.querySelector('#dm-select-all').addEventListener('click', () => {
      selectAllEmails();
    });

    // Scan now
    panel.querySelector('#dm-scan-now').addEventListener('click', () => {
      scanCurrentView();
    });

    // Smart tab listeners
    panel.querySelector('#dm-refresh-important').addEventListener('click', () => {
      updateSmartTab();
    });

    panel.querySelector('#dm-run-autodelete').addEventListener('click', () => {
      if (autoDeleteRules.length === 0) {
        showAlert('warning', 'No auto-delete rules set. Add senders first.');
        return;
      }
      const confirmed = confirm(`Run auto-delete for ${autoDeleteRules.length} sender(s)?`);
      if (confirmed) {
        processAutoDelete();
      }
    });
  }

  /**
   * Setup drag and drop for the panel
   */
  function setupDragAndDrop(panel) {
    const header = panel.querySelector('.dm-header');
    let isDragging = false;
    let startX, startY, startLeft, startTop;

    header.addEventListener('mousedown', (e) => {
      // Don't drag if clicking minimize button
      if (e.target.closest('.dm-minimize')) return;

      // Don't start drag if panel is minimized and this is a click to expand
      if (panel.classList.contains('minimized')) return;

      isDragging = true;
      panel.classList.add('dragging');

      // Get current position
      const rect = panel.getBoundingClientRect();
      startX = e.clientX;
      startY = e.clientY;
      startLeft = rect.left;
      startTop = rect.top;

      // Switch from right positioning to left positioning for dragging
      panel.style.right = 'auto';
      panel.style.left = startLeft + 'px';
      panel.style.top = startTop + 'px';

      e.preventDefault();
    });

    document.addEventListener('mousemove', (e) => {
      if (!isDragging) return;

      const deltaX = e.clientX - startX;
      const deltaY = e.clientY - startY;

      let newLeft = startLeft + deltaX;
      let newTop = startTop + deltaY;

      // Constrain to viewport
      const panelRect = panel.getBoundingClientRect();
      const maxLeft = window.innerWidth - panelRect.width;
      const maxTop = window.innerHeight - panelRect.height;

      newLeft = Math.max(0, Math.min(newLeft, maxLeft));
      newTop = Math.max(0, Math.min(newTop, maxTop));

      panel.style.left = newLeft + 'px';
      panel.style.top = newTop + 'px';
    });

    document.addEventListener('mouseup', () => {
      if (isDragging) {
        isDragging = false;
        panel.classList.remove('dragging');
        savePanelPosition(panel);
      }
    });

    // Touch support for mobile
    header.addEventListener('touchstart', (e) => {
      if (e.target.closest('.dm-minimize')) return;
      if (panel.classList.contains('minimized')) return;

      isDragging = true;
      panel.classList.add('dragging');

      const touch = e.touches[0];
      const rect = panel.getBoundingClientRect();
      startX = touch.clientX;
      startY = touch.clientY;
      startLeft = rect.left;
      startTop = rect.top;

      panel.style.right = 'auto';
      panel.style.left = startLeft + 'px';
      panel.style.top = startTop + 'px';
    }, { passive: true });

    document.addEventListener('touchmove', (e) => {
      if (!isDragging) return;

      const touch = e.touches[0];
      const deltaX = touch.clientX - startX;
      const deltaY = touch.clientY - startY;

      let newLeft = startLeft + deltaX;
      let newTop = startTop + deltaY;

      const panelRect = panel.getBoundingClientRect();
      const maxLeft = window.innerWidth - panelRect.width;
      const maxTop = window.innerHeight - panelRect.height;

      newLeft = Math.max(0, Math.min(newLeft, maxLeft));
      newTop = Math.max(0, Math.min(newTop, maxTop));

      panel.style.left = newLeft + 'px';
      panel.style.top = newTop + 'px';
    }, { passive: true });

    document.addEventListener('touchend', () => {
      if (isDragging) {
        isDragging = false;
        panel.classList.remove('dragging');
        savePanelPosition(panel);
      }
    });

    // Load saved position
    loadPanelPosition(panel);
  }

  /**
   * Save panel position to storage
   */
  function savePanelPosition(panel) {
    const rect = panel.getBoundingClientRect();
    const position = {
      left: rect.left,
      top: rect.top,
      minimized: panel.classList.contains('minimized')
    };
    chrome.storage.local.set({ dmPanelPosition: position });
  }

  /**
   * Load panel position from storage
   */
  function loadPanelPosition(panel) {
    chrome.storage.local.get(['dmPanelPosition'], (result) => {
      if (result.dmPanelPosition) {
        const pos = result.dmPanelPosition;

        // Validate position is still within viewport
        const maxLeft = window.innerWidth - 56; // Minimum visible width
        const maxTop = window.innerHeight - 56;

        const left = Math.max(0, Math.min(pos.left, maxLeft));
        const top = Math.max(0, Math.min(pos.top, maxTop));

        panel.style.right = 'auto';
        panel.style.left = left + 'px';
        panel.style.top = top + 'px';

        if (pos.minimized) {
          panel.classList.add('minimized');
        }
      }
    });
  }

  /**
   * Update the Smart tab with current data
   */
  function updateSmartTab() {
    const panel = document.getElementById('directmind-gmail-panel');
    if (!panel) return;

    // Update important emails
    const importantList = panel.querySelector('#dm-important-list');
    scanForImportantEmails();

    if (importantEmails.length > 0) {
      importantList.innerHTML = importantEmails.slice(0, 5).map((email, index) => `
        <div class="dm-smart-item important-${email.importance}" data-email-index="${index}">
          <div class="dm-smart-item-info">
            <div class="dm-smart-item-email" title="${email.sender}">${email.sender.split('@')[0]}</div>
            <div class="dm-smart-item-meta">${email.subject}</div>
            <div class="dm-smart-item-meta">📌 ${email.reasons.slice(0, 2).join(', ')}</div>
          </div>
          <div class="dm-smart-item-actions">
            <button class="dm-mini-btn primary dm-read-email" title="Read email">📧</button>
          </div>
        </div>
      `).join('');

      // Add click handlers for important emails
      importantList.querySelectorAll('.dm-read-email').forEach(btn => {
        btn.addEventListener('click', (e) => {
          const index = parseInt(e.target.closest('.dm-smart-item').dataset.emailIndex);
          const email = importantEmails[index];
          if (email && email.row) {
            email.row.click();
            email.row.scrollIntoView({ behavior: 'smooth', block: 'center' });
          }
        });
      });

      // Make entire item clickable
      importantList.querySelectorAll('.dm-smart-item').forEach(item => {
        item.style.cursor = 'pointer';
        item.addEventListener('click', (e) => {
          // Don't trigger if clicking the button
          if (e.target.closest('.dm-mini-btn')) return;
          
          const index = parseInt(item.dataset.emailIndex);
          const email = importantEmails[index];
          if (email && email.row) {
            email.row.click();
            email.row.scrollIntoView({ behavior: 'smooth', block: 'center' });
          }
        });
      });

      // Notify for high importance emails
      const highImportance = importantEmails.filter(e => e.importance === 'high');
      if (highImportance.length > 0) {
        showImportantEmailBanner(highImportance[0]);
      }
    } else {
      importantList.innerHTML = '<div class="dm-empty-state">No important emails detected</div>';
    }

    // Update unsubscribe suggestions
    const unsubList = panel.querySelector('#dm-unsub-list');
    scanForUnsubscribeSenders();
    panel.querySelector('#dm-unsub-count').textContent = unsubscribeSenders.length;

    if (unsubscribeSenders.length > 0) {
      unsubList.innerHTML = unsubscribeSenders.slice(0, 5).map(sender => `
        <div class="dm-smart-item low-engagement" data-email="${sender.email}">
          <div class="dm-smart-item-info">
            <div class="dm-smart-item-email" title="${sender.email}">${sender.email}</div>
            <div class="dm-smart-item-meta">
              <span class="dm-score low">${sender.score}% engaged</span>
              · ${sender.received} received · ${sender.opened} opened
            </div>
          </div>
          <div class="dm-smart-item-actions">
            <button class="dm-mini-btn primary dm-find-unsub" title="Find unsubscribe link">🔗</button>
            <button class="dm-mini-btn danger dm-add-autodelete" title="Auto-delete future emails">🗑️</button>
          </div>
        </div>
      `).join('');

      // Add click handlers
      unsubList.querySelectorAll('.dm-find-unsub').forEach(btn => {
        btn.addEventListener('click', (e) => {
          const email = e.target.closest('.dm-smart-item').dataset.email;
          findAndOpenUnsubscribe(email);
        });
      });

      unsubList.querySelectorAll('.dm-add-autodelete').forEach(btn => {
        btn.addEventListener('click', (e) => {
          const email = e.target.closest('.dm-smart-item').dataset.email;
          if (addAutoDeleteRule(email)) {
            showAlert('success', `Added ${email} to auto-delete list`);
            updateSmartTab();
          }
        });
      });
    } else {
      unsubList.innerHTML = '<div class="dm-empty-state">No low-engagement senders found yet</div>';
    }

    // Update auto-delete rules
    const autodeleteList = panel.querySelector('#dm-autodelete-list');
    panel.querySelector('#dm-autodelete-count').textContent = autoDeleteRules.length;

    if (autoDeleteRules.length > 0) {
      autodeleteList.innerHTML = autoDeleteRules.map(email => `
        <div class="dm-smart-item" data-email="${email}">
          <div class="dm-smart-item-info">
            <div class="dm-smart-item-email" title="${email}">${email}</div>
            <div class="dm-smart-item-meta">Auto-deleting emails from this sender</div>
          </div>
          <div class="dm-smart-item-actions">
            <button class="dm-mini-btn danger dm-remove-autodelete" title="Remove rule">✕</button>
          </div>
        </div>
      `).join('');

      // Add remove handlers
      autodeleteList.querySelectorAll('.dm-remove-autodelete').forEach(btn => {
        btn.addEventListener('click', (e) => {
          const email = e.target.closest('.dm-smart-item').dataset.email;
          if (removeAutoDeleteRule(email)) {
            showAlert('success', `Removed ${email} from auto-delete list`);
            updateSmartTab();
          }
        });
      });
    } else {
      autodeleteList.innerHTML = '<div class="dm-empty-state">No auto-delete rules set</div>';
    }

    // Update notification dot
    updateNotificationDot();
  }

  /**
   * Update the notification dot on minimized panel
   */
  function updateNotificationDot() {
    const dot = document.getElementById('dm-notif-dot');
    if (!dot) return;

    const totalNotifications = importantEmails.length + unsubscribeSenders.length;

    if (totalNotifications > 0) {
      dot.classList.add('has-notifications');
      dot.textContent = totalNotifications > 9 ? '9+' : totalNotifications;
      dot.title = `${importantEmails.length} important, ${unsubscribeSenders.length} unsubscribe suggestions`;
    } else {
      dot.classList.remove('has-notifications');
      dot.textContent = '';
    }
  }

  /**
   * Show banner notification for important email
   */
  function showImportantEmailBanner(email) {
    // Check if notifications are enabled
    if (!gmailSettings.enableImportantNotifications) return;

    // Create unique ID for this email
    const emailId = `${email.sender}-${email.subject}`;

    // Don't show if already dismissed or shown
    if (dismissedNotifications.has(emailId) || shownNotifications.has(emailId)) {
      return;
    }

    // Mark as shown
    shownNotifications.add(emailId);

    const existingBanner = document.querySelector('.dm-notification-banner');
    if (existingBanner) existingBanner.remove();

    const banner = document.createElement('div');
    banner.className = 'dm-notification-banner';
    banner.innerHTML = `
      <span class="dm-banner-icon">⭐</span>
      <div class="dm-banner-content">
        <div class="dm-banner-title"><strong>Important Email</strong></div>
        <div class="dm-banner-text">${email.sender.split('@')[0]} - ${email.subject.substring(0, 50)}...</div>
      </div>
      <div class="dm-banner-actions">
        <button class="dm-banner-read">Read</button>
        <button class="dm-banner-dismiss">Dismiss</button>
      </div>
    `;

    document.body.appendChild(banner);

    // Read button - click the email row to open it
    banner.querySelector('.dm-banner-read').addEventListener('click', () => {
      if (email.row) {
        // Mark as read/dismissed so we don't show it again
        dismissedNotifications.add(emailId);
        
        // Click the email row to open it
        email.row.click();
        
        // Scroll to the email
        email.row.scrollIntoView({ behavior: 'smooth', block: 'center' });
        
        // Remove banner
        banner.remove();
        
        // Show next important email if available
        setTimeout(() => showNextImportantEmail(), 2000);
      }
    });

    // Dismiss button
    banner.querySelector('.dm-banner-dismiss').addEventListener('click', () => {
      // Mark as dismissed so we don't show it again
      dismissedNotifications.add(emailId);
      banner.remove();
      
      // Show next important email if available
      setTimeout(() => showNextImportantEmail(), 1000);
    });

    // Auto-dismiss after 15 seconds (increased from 10)
    setTimeout(() => {
      if (banner.parentNode) {
        // Don't mark as dismissed if auto-dismissed, just remove banner
        banner.remove();
      }
    }, 15000);
  }

  /**
   * Show next important email that hasn't been shown or dismissed
   */
  function showNextImportantEmail() {
    if (!gmailSettings.enableImportantNotifications) return;

    // Filter out already shown/dismissed emails
    const unseenEmails = importantEmails.filter(email => {
      const emailId = `${email.sender}-${email.subject}`;
      return !dismissedNotifications.has(emailId) && !shownNotifications.has(emailId);
    });

    // Show the next high importance email
    const highImportance = unseenEmails.filter(e => e.importance === 'high');
    if (highImportance.length > 0) {
      showImportantEmailBanner(highImportance[0]);
    } else if (unseenEmails.length > 0) {
      // If no high importance, show any medium importance
      showImportantEmailBanner(unseenEmails[0]);
    }
  }

  /**
   * Find and open unsubscribe link for a sender
   */
  async function findAndOpenUnsubscribe(senderEmail) {
    // First, try to find an email from this sender that's open or visible
    const openEmail = document.querySelector('.a3s.aiL');

    if (openEmail) {
      const currentSender = document.querySelector('.gD[email]')?.getAttribute('email');
      if (currentSender?.toLowerCase() === senderEmail.toLowerCase()) {
        const unsubLink = findUnsubscribeLink(openEmail);
        if (unsubLink) {
          const proceed = confirm(`Found unsubscribe link:\n${unsubLink.text}\n\nOpen it now?`);
          if (proceed) {
            window.open(unsubLink.url, '_blank');
            return;
          }
        }
      }
    }

    // If not viewing the email, search in email rows
    const emailRows = document.querySelectorAll('tr.zA');
    for (const row of emailRows) {
      const rowSender = row.querySelector('.yX.xY .yW span[email]')?.getAttribute('email');
      if (rowSender?.toLowerCase() === senderEmail.toLowerCase()) {
        // Click to open the email
        row.click();
        showAlert('info', `Opening email from ${senderEmail} - look for unsubscribe link at the bottom`);

        // Wait and try to find unsubscribe link
        setTimeout(() => {
          const openedEmail = document.querySelector('.a3s.aiL');
          if (openedEmail) {
            const unsubLink = findUnsubscribeLink(openedEmail);
            if (unsubLink) {
              const proceed = confirm(`Found unsubscribe link:\n${unsubLink.text}\n\nOpen it now?`);
              if (proceed) {
                window.open(unsubLink.url, '_blank');
              }
            } else {
              showAlert('warning', 'No unsubscribe link found. Try scrolling to the bottom of the email.');
            }
          }
        }, 2000);
        return;
      }
    }

    showAlert('warning', `No emails from ${senderEmail} visible. Open an email from this sender first.`);
  }

  /**
   * Navigate to a Gmail category
   */
  function navigateToCategory(category) {
    const categoryMap = {
      'primary': 'inbox',
      'social': 'category/social',
      'promotions': 'category/promotions',
      'updates': 'category/updates',
      'forums': 'category/forums'
    };

    const path = categoryMap[category] || 'inbox';
    window.location.hash = `#${path}`;
  }

  /**
   * Update email counts for all categories
   */
  async function updateEmailCounts() {
    const panel = document.getElementById('directmind-gmail-panel');
    if (!panel) return;

    console.log('DirectMind Gmail: Updating email counts...');

    // Method 1: Look for category tabs with "X new" badges
    // Gmail shows tabs like "Social 35 new" or "Promotions 4 new"
    const tabContainer = document.querySelector('.aKz, .akc, [role="tablist"]');

    if (tabContainer) {
      // Find all tab elements
      const tabs = tabContainer.querySelectorAll('.aAy, [role="tab"]');

      tabs.forEach(tab => {
        const text = tab.textContent || '';
        const tabName = tab.getAttribute('data-tooltip') || '';

        // Extract count from "X new" pattern
        const match = text.match(/(\d+)\s*new/i);
        const count = match ? parseInt(match[1]) : 0;

        // Determine which category this tab is for
        const lowerText = (text + tabName).toLowerCase();

        if (lowerText.includes('primary')) {
          emailCounts.primary = count;
        } else if (lowerText.includes('social')) {
          emailCounts.social = count;
        } else if (lowerText.includes('promotion')) {
          emailCounts.promotions = count;
        } else if (lowerText.includes('update')) {
          emailCounts.updates = count;
        }
      });
    }

    // Method 2: Alternative - search for badge elements directly
    // Gmail often uses spans with specific classes for badges
    const badgeSelectors = [
      '.bsU',           // Older Gmail badge class
      '.aKS',           // Alternative badge class
      '[class*="badge"]',
      'span[style*="background"]' // Badges often have background colors
    ];

    // Look for category headers/tabs anywhere in the page
    const categoryKeywords = {
      'primary': 'primary',
      'social': 'social',
      'promotions': 'promotion',
      'updates': 'update'
    };

    // Search the entire tab bar area for count badges
    document.querySelectorAll('.aKz *, .TO *').forEach(el => {
      const text = el.textContent || '';
      const match = text.match(/^(\d+)\s*new$/i);

      if (match) {
        const count = parseInt(match[1]);
        // Find parent tab to determine category
        const parentTab = el.closest('[role="tab"], .aAy, [data-tooltip]');
        if (parentTab) {
          const tabText = (parentTab.textContent + (parentTab.getAttribute('data-tooltip') || '')).toLowerCase();

          if (tabText.includes('social')) {
            emailCounts.social = count;
          } else if (tabText.includes('promotion')) {
            emailCounts.promotions = count;
          } else if (tabText.includes('update')) {
            emailCounts.updates = count;
          }
        }
      }
    });

    // Method 3: Count unread emails in current view for Primary
    const unreadEmails = document.querySelectorAll('tr.zE, tr.zA.zE');
    const allVisibleEmails = document.querySelectorAll('tr.zA');

    // If we're viewing primary/inbox
    const currentHash = window.location.hash;
    if (currentHash.includes('inbox') || currentHash === '#' || !currentHash) {
      // Use unread count or visible count for primary
      if (emailCounts.primary === 0) {
        emailCounts.primary = unreadEmails.length || allVisibleEmails.length;
      }
    }

    // Update panel display
    for (const category of ['primary', 'social', 'promotions', 'updates']) {
      const countEl = panel.querySelector(`#dm-count-${category}`);
      if (countEl) {
        countEl.textContent = emailCounts[category];
      }
    }

    console.log('DirectMind Gmail: Email counts:', emailCounts);
  }

  /**
   * Select all emails in current view
   */
  function selectAllEmails() {
    // Try clicking Gmail's "Select all" checkbox
    const selectAll = document.querySelector('div[gh="mtb"] div[role="checkbox"]');
    if (selectAll) {
      selectAll.click();
      return;
    }

    // Fallback: click individual checkboxes
    const checkboxes = document.querySelectorAll('tr.zA div[role="checkbox"]');
    checkboxes.forEach(cb => {
      if (cb.getAttribute('aria-checked') !== 'true') {
        cb.click();
      }
    });
  }

  /**
   * Delete all emails in a category
   */
  async function deleteAllInCategory(category) {
    // Navigate to category first
    navigateToCategory(category);

    // Wait for page to load
    await new Promise(resolve => setTimeout(resolve, 1500));

    // Select all conversations
    const selectAllLink = document.querySelector('.T-Jo-auh');
    if (selectAllLink) {
      selectAllLink.click();
      await new Promise(resolve => setTimeout(resolve, 500));
    } else {
      selectAllEmails();
    }

    // Wait a moment
    await new Promise(resolve => setTimeout(resolve, 500));

    // Click delete button
    const deleteBtn = document.querySelector('div[act="10"]') ||
                      document.querySelector('[aria-label="Delete"]') ||
                      document.querySelector('div[data-tooltip="Delete"]');

    if (deleteBtn) {
      deleteBtn.click();

      // Update counts after deletion
      setTimeout(updateEmailCounts, 2000);

      showAlert('success', `Deleted emails from ${category}`);
    } else {
      showAlert('warning', 'Could not find delete button. Please select emails and delete manually.');
    }
  }

  /**
   * Scan current view for threats
   */
  async function scanCurrentView() {
    const panel = document.getElementById('directmind-gmail-panel');
    if (!panel) return;

    const statusEl = panel.querySelector('#dm-scan-status');
    statusEl.innerHTML = `
      <div class="dm-scan-progress">
        <div class="dm-spinner"></div>
        <span>Scanning emails...</span>
      </div>
    `;

    // Reset scan results
    scanResults = {
      phishingEmails: [],
      riskyLinks: [],
      riskyAttachments: []
    };

    // Scan visible email rows
    const emailRows = document.querySelectorAll('tr.zA');
    for (const row of emailRows) {
      await scanEmailRow(row);
    }

    // Scan open email if any
    const openEmail = document.querySelector('.a3s.aiL');
    if (openEmail) {
      await scanOpenEmail(openEmail);
    }

    // Update UI
    updateSecurityStats(panel);
    updateAlerts(panel);

    statusEl.innerHTML = `
      <div class="dm-alert success">
        <span class="dm-alert-icon">✅</span>
        <span>Scan complete. Found ${scanResults.phishingEmails.length} phishing,
              ${scanResults.riskyLinks.length} risky links,
              ${scanResults.riskyAttachments.length} risky attachments.</span>
      </div>
    `;
  }

  /**
   * Scan an email row for phishing indicators
   */
  async function scanEmailRow(row) {
    const senderEl = row.querySelector('.yX.xY .yW span[email], .yX.xY .zF, .yW span[email]');
    const subjectEl = row.querySelector('.bog span, .bqe, .y2');

    const sender = senderEl?.getAttribute('email') || senderEl?.textContent || '';
    const subject = subjectEl?.textContent || '';

    // Check for phishing indicators
    const phishingScore = calculatePhishingScore(sender, subject, '');

    if (phishingScore.score > 50) {
      scanResults.phishingEmails.push({
        sender,
        subject: subject.substring(0, 50),
        score: phishingScore.score,
        reasons: phishingScore.reasons
      });

      // Highlight the row
      row.style.borderLeft = '4px solid #ea4335';
      row.title = `DirectMind: Potential phishing (${phishingScore.reasons.join(', ')})`;
    }
  }

  /**
   * Scan an open email for links and attachments
   */
  async function scanOpenEmail(emailBody) {
    // Scan links
    const links = emailBody.querySelectorAll('a[href]');
    for (const link of links) {
      const href = link.href;
      if (!href || href.startsWith('mailto:')) continue;

      // Check link against threat detector
      const result = await sendToBackground({
        type: 'ANALYZE_URL',
        url: href
      });

      if (result && !result.safe) {
        scanResults.riskyLinks.push({
          url: href.substring(0, 60),
          threats: result.threats || []
        });

        // Highlight risky link
        link.style.backgroundColor = '#fce8e6';
        link.style.padding = '2px 4px';
        link.style.borderRadius = '4px';
        link.title = 'DirectMind: Potentially risky link';
      }

      // Also check for suspicious patterns
      if (isSuspiciousLink(href)) {
        scanResults.riskyLinks.push({
          url: href.substring(0, 60),
          reason: 'Suspicious URL pattern'
        });
      }
    }

    // Scan attachments
    const attachments = document.querySelectorAll('.aZo, .aQy');
    for (const attachment of attachments) {
      const nameEl = attachment.querySelector('.aV3, .aQA span');
      const name = nameEl?.textContent || '';

      const ext = name.substring(name.lastIndexOf('.')).toLowerCase();

      if (RISKY_EXTENSIONS.dangerous.includes(ext)) {
        scanResults.riskyAttachments.push({
          name,
          risk: 'dangerous',
          message: 'Executable file - high risk'
        });
        attachment.style.border = '2px solid #ea4335';
        attachment.style.borderRadius = '4px';
      } else if (RISKY_EXTENSIONS.suspicious.includes(ext)) {
        scanResults.riskyAttachments.push({
          name,
          risk: 'suspicious',
          message: 'Potentially risky file type'
        });
        attachment.style.border = '2px solid #f9ab00';
        attachment.style.borderRadius = '4px';
      }
    }

    // Check email content for phishing
    const sender = document.querySelector('.gD')?.getAttribute('email') || '';
    const subject = document.querySelector('.hP')?.textContent || '';
    const body = emailBody.textContent || '';

    const phishingScore = calculatePhishingScore(sender, subject, body);
    if (phishingScore.score > 50) {
      scanResults.phishingEmails.push({
        sender,
        subject: subject.substring(0, 50),
        score: phishingScore.score,
        reasons: phishingScore.reasons
      });
    }
  }

  /**
   * Calculate phishing score based on indicators
   */
  function calculatePhishingScore(sender, subject, body) {
    let score = 0;
    const reasons = [];
    const combinedText = `${sender} ${subject} ${body}`.toLowerCase();

    // Check urgent keywords
    const urgentMatches = PHISHING_PATTERNS.urgentKeywords.filter(kw =>
      combinedText.includes(kw.toLowerCase())
    );
    if (urgentMatches.length > 0) {
      score += Math.min(urgentMatches.length * 15, 45);
      reasons.push(`Urgent language: ${urgentMatches.slice(0, 2).join(', ')}`);
    }

    // Check suspicious sender patterns
    const senderLower = sender.toLowerCase();
    for (const pattern of PHISHING_PATTERNS.suspiciousSenders) {
      if (senderLower.includes(pattern)) {
        score += 10;
        reasons.push('Generic sender address');
        break;
      }
    }

    // Check for brand impersonation
    for (const brand of PHISHING_PATTERNS.brandImpersonation) {
      if (combinedText.includes(brand)) {
        // Check if sender domain matches brand
        const senderDomain = sender.split('@')[1]?.toLowerCase() || '';
        if (!senderDomain.includes(brand)) {
          score += 25;
          reasons.push(`Possible ${brand} impersonation`);
          break;
        }
      }
    }

    // Check for mismatched sender (display name vs email)
    const displayName = sender.split('<')[0]?.trim().toLowerCase() || '';
    const emailPart = sender.match(/<(.+)>/)?.[1]?.toLowerCase() || sender.toLowerCase();

    for (const brand of PHISHING_PATTERNS.brandImpersonation) {
      if (displayName.includes(brand) && !emailPart.includes(brand)) {
        score += 30;
        reasons.push('Sender name/email mismatch');
        break;
      }
    }

    // Check for suspicious subject patterns
    if (/^(re:|fw:|fwd:)\s*\[?\s*(urgent|action required|verify)/i.test(subject)) {
      score += 15;
      reasons.push('Suspicious reply/forward pattern');
    }

    return { score: Math.min(score, 100), reasons };
  }

  /**
   * Check if a link is suspicious
   */
  function isSuspiciousLink(url) {
    try {
      const parsed = new URL(url);

      // IP address instead of domain
      if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(parsed.hostname)) {
        return true;
      }

      // Suspicious TLDs
      const suspiciousTlds = ['.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top', '.work', '.click'];
      if (suspiciousTlds.some(tld => parsed.hostname.endsWith(tld))) {
        return true;
      }

      // URL shorteners
      const shorteners = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly'];
      if (shorteners.some(s => parsed.hostname.includes(s))) {
        return true;
      }

      // Excessive subdomains (possible subdomain takeover)
      if (parsed.hostname.split('.').length > 4) {
        return true;
      }

      return false;
    } catch {
      return true; // Invalid URL is suspicious
    }
  }

  /**
   * Update security statistics in panel
   */
  function updateSecurityStats(panel) {
    panel.querySelector('#dm-phishing-count').textContent = scanResults.phishingEmails.length;
    panel.querySelector('#dm-risky-links-count').textContent = scanResults.riskyLinks.length;
    panel.querySelector('#dm-risky-attach-count').textContent = scanResults.riskyAttachments.length;
  }

  /**
   * Update alerts section in panel
   */
  function updateAlerts(panel) {
    const container = panel.querySelector('#dm-alerts-container');
    container.innerHTML = '';

    // Phishing alerts
    if (scanResults.phishingEmails.length > 0) {
      const alert = document.createElement('div');
      alert.className = 'dm-alert';
      alert.innerHTML = `
        <span class="dm-alert-icon">🎣</span>
        <div>
          <strong>${scanResults.phishingEmails.length} potential phishing email(s)</strong><br>
          <small>${scanResults.phishingEmails.map(e => e.sender.substring(0, 30)).join(', ')}</small>
        </div>
      `;
      container.appendChild(alert);

      // Report to background
      reportGmailFinding('PHISHING_DETECTED', 'high', {
        message: `Detected ${scanResults.phishingEmails.length} potential phishing emails`,
        emails: scanResults.phishingEmails
      });
    }

    // Risky links alerts
    if (scanResults.riskyLinks.length > 0) {
      const alert = document.createElement('div');
      alert.className = 'dm-alert warning';
      alert.innerHTML = `
        <span class="dm-alert-icon">🔗</span>
        <div>
          <strong>${scanResults.riskyLinks.length} risky link(s) found</strong><br>
          <div class="dm-link-list">
            ${scanResults.riskyLinks.map(l => `
              <div class="dm-link-item">
                <span class="dm-link-url" title="${l.url}">${l.url}</span>
              </div>
            `).join('')}
          </div>
        </div>
      `;
      container.appendChild(alert);
    }

    // Risky attachments alerts
    if (scanResults.riskyAttachments.length > 0) {
      const alert = document.createElement('div');
      alert.className = 'dm-alert';
      alert.innerHTML = `
        <span class="dm-alert-icon">📎</span>
        <div>
          <strong>${scanResults.riskyAttachments.length} risky attachment(s)</strong><br>
          <small>${scanResults.riskyAttachments.map(a => `${a.name} (${a.risk})`).join(', ')}</small>
        </div>
      `;
      container.appendChild(alert);

      // Report to background
      reportGmailFinding('RISKY_ATTACHMENTS', 'medium', {
        message: `Found ${scanResults.riskyAttachments.length} risky attachments`,
        attachments: scanResults.riskyAttachments
      });
    }
  }

  /**
   * Show temporary alert
   */
  function showAlert(type, message) {
    const panel = document.getElementById('directmind-gmail-panel');
    if (!panel) return;

    const container = panel.querySelector('#dm-alerts-container');
    const alert = document.createElement('div');
    alert.className = `dm-alert ${type}`;

    const icons = {
      success: '✅',
      warning: '⚠️',
      error: '❌',
      info: 'ℹ️'
    };

    alert.innerHTML = `
      <span class="dm-alert-icon">${icons[type] || 'ℹ️'}</span>
      <span>${message}</span>
    `;
    container.insertBefore(alert, container.firstChild);

    setTimeout(() => alert.remove(), 5000);
  }

  /**
   * Add click interceptor for email links
   */
  function setupLinkInterceptor() {
    document.addEventListener('click', async (e) => {
      const link = e.target.closest('a[href]');
      if (!link) return;

      const href = link.href;
      if (!href || href.startsWith('mailto:') || href.startsWith('#')) return;

      // Only intercept links within email body
      if (!link.closest('.a3s.aiL, .ii.gt')) return;

      // Check if link is suspicious
      if (isSuspiciousLink(href)) {
        e.preventDefault();
        e.stopPropagation();

        const proceed = confirm(
          `DirectMind Warning!\n\n` +
          `This link appears suspicious:\n${href.substring(0, 80)}...\n\n` +
          `Do you want to proceed anyway?`
        );

        if (proceed) {
          window.open(href, '_blank');
        }
        return;
      }

      // For other links, check with background
      const result = await sendToBackground({
        type: 'ANALYZE_URL',
        url: href
      });

      if (result && !result.safe) {
        e.preventDefault();
        e.stopPropagation();

        const threats = result.threats?.map(t => t.type).join(', ') || 'Unknown threat';
        const proceed = confirm(
          `DirectMind Security Alert!\n\n` +
          `This link has been flagged as potentially dangerous:\n` +
          `${href.substring(0, 80)}...\n\n` +
          `Threat: ${threats}\n\n` +
          `Do you want to proceed anyway?`
        );

        if (proceed) {
          window.open(href, '_blank');
        }
      }
    }, true);
  }

  /**
   * Initialize Gmail integration
   */
  async function init() {
    console.log('DirectMind Gmail: Starting initialization...');

    // Load saved engagement data
    await loadEngagementData();

    // Wait for Gmail to load
    const checkReady = setInterval(() => {
      // Check for Gmail-specific elements - multiple fallback selectors
      const isGmailReady = document.querySelector('.nH') ||
                          document.querySelector('[role="main"]') ||
                          document.querySelector('.aeF') ||
                          document.querySelector('.aKz') ||  // category tabs
                          document.querySelector('div[gh="tl"]') || // thread list
                          document.querySelector('.AO'); // main content area

      console.log('DirectMind Gmail: Checking if ready...', !!isGmailReady);

      if (isGmailReady) {
        clearInterval(checkReady);

        console.log('DirectMind: Gmail detected, initializing...');

        // Create panel
        createGmailPanel();

        // Setup link interceptor
        setupLinkInterceptor();

        // Setup email open tracking
        setupEmailOpenTracking();

        // Monitor email opening for notification tracking
        monitorEmailOpening();

        // Initial count update
        setTimeout(updateEmailCounts, 2000);

        // Initial scan
        setTimeout(scanCurrentView, 3000);

        // Initial smart tab update
        setTimeout(updateSmartTab, 3500);

        // Run auto-delete on load (if enabled)
        setTimeout(() => {
          if (autoDeleteRules.length > 0) {
            console.log('DirectMind Gmail: Running auto-delete for', autoDeleteRules.length, 'rules');
            processAutoDelete();
          }
        }, 4000);

        // Request notification permission
        if (Notification.permission === 'default') {
          Notification.requestPermission();
        }

        // Observe for changes (new emails, navigation)
        const observer = new MutationObserver(() => {
          // Debounce updates
          clearTimeout(window.__dmUpdateTimeout);
          window.__dmUpdateTimeout = setTimeout(() => {
            updateEmailCounts();
            // Update smart tab less frequently
            if (!window.__dmSmartUpdateTimeout) {
              window.__dmSmartUpdateTimeout = setTimeout(() => {
                updateSmartTab();
                window.__dmSmartUpdateTimeout = null;
              }, 5000);
            }
          }, 1000);
        });

        observer.observe(document.body, {
          childList: true,
          subtree: true
        });

        console.log('DirectMind: Gmail integration ready with Smart features');
      }
    }, 500);

    // Timeout after 30 seconds
    setTimeout(() => {
      clearInterval(checkReady);
      console.log('DirectMind Gmail: Timeout waiting for Gmail to load');
    }, 30000);
  }

  // Start initialization
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }

  // Fallback: Also try after window load
  window.addEventListener('load', () => {
    setTimeout(() => {
      if (!document.getElementById('directmind-gmail-panel')) {
        console.log('DirectMind Gmail: Fallback initialization after window load');
        createGmailPanel();
        setupLinkInterceptor();
        setTimeout(updateEmailCounts, 1000);
        setTimeout(scanCurrentView, 2000);
      }
    }, 2000);
  });

})();
