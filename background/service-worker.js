/**
 * DirectMind Background Service Worker
 * Monitors navigation and coordinates threat detection
 */

import { threatDetector } from '../lib/threat-detector.js';
import { fileScanner } from '../lib/file-scanner.js';

// State
let pendingNavigations = new Map();
let tabStates = new Map();

/**
 * Initialize extension
 */
async function initialize() {
  console.log('DirectMind: Initializing...');
  await threatDetector.init();
  await threatDetector.loadThreatHistory();
  console.log('DirectMind: Ready');
}

// Initialize on install/startup
chrome.runtime.onInstalled.addListener(async (details) => {
  console.log('DirectMind installed:', details.reason);
  await initialize();

  // Set default settings on fresh install
  if (details.reason === 'install') {
    await chrome.storage.sync.set({
      settings: {
        blockingMode: 'fullPage',
        enableUrlCheck: true,
        enableBehaviorAnalysis: true,
        enableFileScanning: true,
        enableApiChecks: true
      }
    });
  }
});

chrome.runtime.onStartup.addListener(initialize);

// Also initialize when service worker wakes up
initialize();

/**
 * Monitor navigation - check URLs before loading
 */
chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  // Only check main frame navigations
  if (details.frameId !== 0) return;

  const { tabId, url } = details;

  // Skip extension pages and chrome:// URLs
  if (url.startsWith('chrome://') ||
      url.startsWith('chrome-extension://') ||
      url.startsWith('about:') ||
      url.startsWith('edge://')) {
    return;
  }

  try {
    // Analyze URL
    const report = await threatDetector.analyzeUrl(url);

    if (!report.safe && !report.whitelisted) {
      // Store pending navigation for this tab
      pendingNavigations.set(tabId, {
        url,
        report,
        timestamp: Date.now()
      });

      // Get blocking action
      const action = threatDetector.getBlockingAction(report);

      if (action.shouldBlock && action.mode === 'fullPage') {
        // Redirect to blocked page
        const blockedUrl = chrome.runtime.getURL('blocked/blocked.html') +
          `?url=${encodeURIComponent(url)}` +
          `&threats=${encodeURIComponent(JSON.stringify(report.threats))}` +
          `&warnings=${encodeURIComponent(JSON.stringify(report.warnings))}`;

        chrome.tabs.update(tabId, { url: blockedUrl });
      }

      // Update tab state
      tabStates.set(tabId, {
        status: 'blocked',
        url,
        report
      });

      // Update badge
      updateBadge(tabId, 'blocked');
    } else {
      tabStates.set(tabId, {
        status: 'safe',
        url,
        report
      });
      updateBadge(tabId, 'safe');
    }

  } catch (error) {
    console.error('DirectMind: Error analyzing URL:', error);
  }
});

/**
 * Monitor completed navigations
 */
chrome.webNavigation.onCompleted.addListener((details) => {
  if (details.frameId !== 0) return;

  const state = tabStates.get(details.tabId);
  if (!state || state.status === 'safe') {
    // Page loaded successfully, clear any pending state
    pendingNavigations.delete(details.tabId);
  }
});

/**
 * Handle messages from content scripts and popup
 */
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  handleMessage(message, sender, sendResponse);
  return true; // Keep channel open for async response
});

async function handleMessage(message, sender, sendResponse) {
  switch (message.type) {
    case 'BEHAVIOR_FINDING':
      // Handle behavior finding from content script
      const threat = threatDetector.handleBehaviorFinding(message.finding);

      // If critical/high severity, show warning based on mode
      if (threat && ['critical', 'high'].includes(threat.severity)) {
        const settings = threatDetector.getSettings();

        if (settings.blockingMode === 'banner' && sender.tab) {
          // Send message to content script to show banner
          chrome.tabs.sendMessage(sender.tab.id, {
            type: 'SHOW_BANNER',
            threat
          });
        } else if (settings.blockingMode === 'popup' && sender.tab) {
          // Show popup notification
          showNotification(threat);
        }

        updateBadge(sender.tab?.id, 'warning');
      }

      sendResponse({ received: true });
      break;

    case 'GET_TAB_STATE':
      const tabState = tabStates.get(message.tabId);
      sendResponse(tabState || { status: 'unknown' });
      break;

    case 'GET_STATS':
      const stats = threatDetector.getStats();
      sendResponse(stats);
      break;

    case 'GET_RECENT_THREATS':
      const threats = threatDetector.getRecentThreats(message.limit || 10);
      sendResponse(threats);
      break;

    case 'GET_SETTINGS':
      sendResponse(threatDetector.getSettings());
      break;

    case 'UPDATE_SETTINGS':
      await threatDetector.updateSettings(message.settings);
      sendResponse({ success: true });
      break;

    case 'ADD_TO_WHITELIST':
      await threatDetector.addToWhitelist(message.entry);
      sendResponse({ success: true });
      break;

    case 'REMOVE_FROM_WHITELIST':
      await threatDetector.removeFromWhitelist(message.entry);
      sendResponse({ success: true });
      break;

    case 'GET_WHITELIST':
      sendResponse(threatDetector.getWhitelist());
      break;

    case 'PROCEED_TO_URL':
      // User chose to proceed to blocked URL
      if (message.url) {
        await threatDetector.addToWhitelist(new URL(message.url).hostname);
        if (message.tabId) {
          chrome.tabs.update(message.tabId, { url: message.url });
        }
      }
      sendResponse({ success: true });
      break;

    case 'CLEAR_HISTORY':
      await threatDetector.clearHistory();
      sendResponse({ success: true });
      break;

    case 'ANALYZE_URL':
      const report = await threatDetector.analyzeUrl(message.url);
      sendResponse(report);
      break;

    case 'GMAIL_FINDING':
      // Handle Gmail-specific security findings
      const gmailThreat = threatDetector.handleBehaviorFinding({
        ...message.finding,
        source: 'gmail'
      });

      if (gmailThreat && ['critical', 'high'].includes(gmailThreat.severity)) {
        // Show notification for Gmail threats
        chrome.notifications.create({
          type: 'basic',
          iconUrl: chrome.runtime.getURL('icons/icon128.png'),
          title: 'DirectMind - Gmail Security Alert',
          message: gmailThreat.details?.message || 'Security issue detected in Gmail',
          priority: 2
        });

        if (sender.tab) {
          updateBadge(sender.tab.id, 'warning');
        }
      }

      sendResponse({ received: true });
      break;

    case 'GET_ENGAGEMENT_DATA':
      // Get email engagement data for smart features
      chrome.storage.local.get(['engagementData', 'autoDeleteRules'], (result) => {
        sendResponse({
          engagementData: result.engagementData || {},
          autoDeleteRules: result.autoDeleteRules || []
        });
      });
      break;

    case 'NOTIFY_IMPORTANT_EMAIL':
      // Show notification for important email
      chrome.notifications.create({
        type: 'basic',
        iconUrl: chrome.runtime.getURL('icons/icon128.png'),
        title: 'DirectMind - Important Email',
        message: message.details?.message || 'You have an important email',
        priority: 1
      });
      sendResponse({ received: true });
      break;

    case 'GMAIL_SMART_ACTION':
      // Log smart email actions for analytics
      console.log('DirectMind: Gmail smart action:', message.action, message.details);
      sendResponse({ received: true });
      break;

    default:
      sendResponse({ error: 'Unknown message type' });
  }
}

/**
 * Monitor downloads
 */
chrome.downloads.onCreated.addListener(async (downloadItem) => {
  const settings = threatDetector.getSettings();
  if (!settings.enableFileScanning) return;

  try {
    const analysis = await threatDetector.analyzeDownload(downloadItem);

    if (!analysis.safe) {
      // Show notification for risky download
      showDownloadWarning(downloadItem, analysis);
    }
  } catch (error) {
    console.error('DirectMind: Download analysis error:', error);
  }
});

/**
 * Show download warning notification
 */
function showDownloadWarning(downloadItem, analysis) {
  chrome.notifications.create({
    type: 'basic',
    iconUrl: chrome.runtime.getURL('icons/icon128.png'),
    title: 'DirectMind - Download Warning',
    message: `Potentially risky download detected: ${downloadItem.filename}`,
    buttons: [
      { title: 'View Details' },
      { title: 'Dismiss' }
    ],
    priority: 2
  });
}

/**
 * Show notification for behavior threat
 */
function showNotification(threat) {
  chrome.notifications.create({
    type: 'basic',
    iconUrl: chrome.runtime.getURL('icons/icon128.png'),
    title: 'DirectMind - Security Alert',
    message: `${threat.details?.message || 'Suspicious behavior detected'}`,
    priority: 2
  });
}

/**
 * Update extension badge for a tab
 */
function updateBadge(tabId, status) {
  if (!tabId) return;

  switch (status) {
    case 'blocked':
      chrome.action.setBadgeText({ text: '!', tabId });
      chrome.action.setBadgeBackgroundColor({ color: '#F44336', tabId });
      break;
    case 'warning':
      chrome.action.setBadgeText({ text: '!', tabId });
      chrome.action.setBadgeBackgroundColor({ color: '#FF9800', tabId });
      break;
    case 'safe':
      chrome.action.setBadgeText({ text: '', tabId });
      break;
    default:
      chrome.action.setBadgeText({ text: '', tabId });
  }
}

/**
 * Clean up when tab is closed
 */
chrome.tabs.onRemoved.addListener((tabId) => {
  pendingNavigations.delete(tabId);
  tabStates.delete(tabId);
});

/**
 * Clean up when tab navigates away
 */
chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (changeInfo.url) {
    // Reset state for new URL
    const pending = pendingNavigations.get(tabId);
    if (pending && pending.url !== changeInfo.url) {
      pendingNavigations.delete(tabId);
    }
  }
});

// Export for testing
export { initialize, handleMessage };
