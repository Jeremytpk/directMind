/**
 * DirectMind Popup JavaScript
 */

(function() {
  'use strict';

  // DOM Elements
  const statusIndicator = document.getElementById('status-indicator');
  const statusMessage = document.getElementById('status-message');
  const currentUrlEl = document.getElementById('current-url');
  const statToday = document.getElementById('stat-today');
  const statWeek = document.getElementById('stat-week');
  const statTotal = document.getElementById('stat-total');
  const threatsList = document.getElementById('threats-list');
  const settingsBtn = document.getElementById('settings-btn');
  const scanPageBtn = document.getElementById('scan-page');
  const whitelistBtn = document.getElementById('whitelist-page');
  const viewHistoryLink = document.getElementById('view-history');

  let currentTabId = null;
  let currentUrl = null;

  /**
   * Initialize popup
   */
  async function init() {
    // Get current tab
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    const tab = tabs[0];

    if (tab) {
      currentTabId = tab.id;
      currentUrl = tab.url;
      currentUrlEl.textContent = truncateUrl(currentUrl);

      // Get tab state
      await updateTabStatus();
    }

    // Load stats
    await loadStats();

    // Load recent threats
    await loadRecentThreats();

    // Set up event listeners
    setupEventListeners();
  }

  /**
   * Update tab status display
   */
  async function updateTabStatus() {
    try {
      const state = await sendMessage({ type: 'GET_TAB_STATE', tabId: currentTabId });

      if (state.status === 'blocked') {
        setStatus('danger', 'Threat Blocked');
      } else if (state.status === 'warning') {
        setStatus('warning', 'Suspicious Activity');
      } else {
        setStatus('safe', 'Protected');
      }
    } catch (e) {
      setStatus('safe', 'Protected');
    }
  }

  /**
   * Set status indicator
   */
  function setStatus(type, message) {
    statusIndicator.className = `status-indicator status-${type}`;
    statusMessage.textContent = message;

    // Update icon
    const iconPath = type === 'safe'
      ? 'M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm-2 15l-5-5 1.41-1.41L10 14.17l7.59-7.59L19 8l-9 9z'
      : type === 'warning'
      ? 'M1 21h22L12 2 1 21zm12-3h-2v-2h2v2zm0-4h-2v-4h2v4z'
      : 'M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm1 15h-2v-2h2v2zm0-4h-2V7h2v6z';

    statusIndicator.querySelector('.status-icon').innerHTML = `<path d="${iconPath}"/>`;
  }

  /**
   * Load statistics
   */
  async function loadStats() {
    try {
      const stats = await sendMessage({ type: 'GET_STATS' });
      statToday.textContent = stats.last24h || 0;
      statWeek.textContent = stats.lastWeek || 0;
      statTotal.textContent = stats.total || 0;
    } catch (e) {
      console.error('Failed to load stats:', e);
    }
  }

  /**
   * Load recent threats
   */
  async function loadRecentThreats() {
    try {
      const threats = await sendMessage({ type: 'GET_RECENT_THREATS', limit: 5 });

      if (threats && threats.length > 0) {
        threatsList.innerHTML = '';
        threats.forEach(threat => {
          const item = createThreatItem(threat);
          threatsList.appendChild(item);
        });
      } else {
        threatsList.innerHTML = '<div class="empty-state">No threats detected yet</div>';
      }
    } catch (e) {
      console.error('Failed to load threats:', e);
    }
  }

  /**
   * Create threat list item
   */
  function createThreatItem(threat) {
    const item = document.createElement('div');
    item.className = 'threat-item';

    const threatType = threat.threats?.[0]?.type || 'Unknown';
    const timeAgo = getTimeAgo(threat.timestamp);

    item.innerHTML = `
      <div class="threat-type">${formatThreatType(threatType)}</div>
      <div class="threat-url">${truncateUrl(threat.url)}</div>
      <div class="threat-time">${timeAgo}</div>
    `;

    return item;
  }

  /**
   * Set up event listeners
   */
  function setupEventListeners() {
    // Settings button
    settingsBtn.addEventListener('click', () => {
      chrome.runtime.openOptionsPage();
    });

    // Scan page button
    scanPageBtn.addEventListener('click', async () => {
      if (!currentUrl) return;

      scanPageBtn.disabled = true;
      scanPageBtn.textContent = 'Scanning...';

      try {
        const result = await sendMessage({ type: 'ANALYZE_URL', url: currentUrl });

        if (result.safe) {
          setStatus('safe', 'Page is Safe');
        } else {
          setStatus('danger', `${result.threats.length} Threat(s) Found`);
        }

        await loadStats();
        await loadRecentThreats();
      } catch (e) {
        console.error('Scan failed:', e);
      } finally {
        scanPageBtn.disabled = false;
        scanPageBtn.innerHTML = `
          <svg viewBox="0 0 24 24" width="18" height="18" fill="currentColor">
            <path d="M15.5 14h-.79l-.28-.27C15.41 12.59 16 11.11 16 9.5 16 5.91 13.09 3 9.5 3S3 5.91 3 9.5 5.91 16 9.5 16c1.61 0 3.09-.59 4.23-1.57l.27.28v.79l5 4.99L20.49 19l-4.99-5zm-6 0C7.01 14 5 11.99 5 9.5S7.01 5 9.5 5 14 7.01 14 9.5 11.99 14 9.5 14z"/>
          </svg>
          Scan Current Page
        `;
      }
    });

    // Whitelist button
    whitelistBtn.addEventListener('click', async () => {
      if (!currentUrl) return;

      try {
        const domain = new URL(currentUrl).hostname;
        const confirm = window.confirm(`Add "${domain}" to whitelist?\n\nThis site will no longer be checked for threats.`);

        if (confirm) {
          await sendMessage({ type: 'ADD_TO_WHITELIST', entry: domain });
          setStatus('safe', 'Site Whitelisted');
        }
      } catch (e) {
        console.error('Whitelist failed:', e);
      }
    });

    // View history link
    viewHistoryLink.addEventListener('click', (e) => {
      e.preventDefault();
      chrome.tabs.create({ url: chrome.runtime.getURL('settings/settings.html#history') });
    });

    // Listen for threat updates
    chrome.runtime.onMessage.addListener((message) => {
      if (message.type === 'THREAT_DETECTED') {
        loadStats();
        loadRecentThreats();
        if (message.threat.url === currentUrl) {
          updateTabStatus();
        }
      }
    });
  }

  /**
   * Send message to background script
   */
  function sendMessage(message) {
    return new Promise((resolve, reject) => {
      chrome.runtime.sendMessage(message, (response) => {
        if (chrome.runtime.lastError) {
          reject(chrome.runtime.lastError);
        } else {
          resolve(response);
        }
      });
    });
  }

  /**
   * Truncate URL for display
   */
  function truncateUrl(url, maxLength = 50) {
    if (!url) return '';
    if (url.length <= maxLength) return url;
    return url.substring(0, maxLength - 3) + '...';
  }

  /**
   * Format threat type for display
   */
  function formatThreatType(type) {
    const typeMap = {
      'MALWARE': 'Malware',
      'SOCIAL_ENGINEERING': 'Phishing',
      'UNWANTED_SOFTWARE': 'Unwanted Software',
      'BLACKLISTED_DOMAIN': 'Blacklisted',
      'MALICIOUS_URL': 'Malicious URL',
      'CRYPTO_MINER': 'Crypto Miner',
      'KEYLOGGER_SUSPECTED': 'Keylogger',
      'CLIPBOARD_HIJACK': 'Clipboard Hijack'
    };
    return typeMap[type] || type;
  }

  /**
   * Get relative time string
   */
  function getTimeAgo(timestamp) {
    const seconds = Math.floor((Date.now() - timestamp) / 1000);

    if (seconds < 60) return 'Just now';
    if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
    if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
    return `${Math.floor(seconds / 86400)}d ago`;
  }

  // Initialize
  document.addEventListener('DOMContentLoaded', init);
})();
