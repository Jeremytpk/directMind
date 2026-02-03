/**
 * DirectMind Settings JavaScript
 */

(function() {
  'use strict';

  // Current settings
  let settings = {
    blockingMode: 'fullPage',
    enableUrlCheck: true,
    enableBehaviorAnalysis: true,
    enableFileScanning: true,
    enableApiChecks: true
  };

  // Gmail settings
  let gmailSettings = {
    enableImportantDetection: true,
    enableUnsubscribeSuggestions: true,
    enableAutoDelete: true,
    enableImportantNotifications: true,
    engagementThreshold: 40
  };

  // Gmail data
  let engagementData = {};
  let autoDeleteRules = [];

  // Admin access state
  let adminUnlocked = false;
  let clickCount = 0;
  let clickTimer = null;
  const TRIPLE_CLICK_DELAY = 400;

  /**
   * Initialize settings page
   */
  async function init() {
    // Set up navigation
    setupNavigation();

    // Load settings
    await loadSettings();

    // Load Gmail settings
    await loadGmailSettings();

    // Load whitelist
    await loadWhitelist();

    // Load history
    await loadHistory();

    // Set up event listeners
    setupEventListeners();

    // Set up Gmail event listeners
    setupGmailEventListeners();

    // Set up admin access
    setupAdminAccess();

    // Check if admin was previously unlocked in this session
    checkAdminSession();

    // Handle URL hash for direct navigation
    handleHashChange();
  }

  /**
   * Set up sidebar navigation
   */
  function setupNavigation() {
    const navItems = document.querySelectorAll('.nav-item');

    navItems.forEach(item => {
      item.addEventListener('click', (e) => {
        e.preventDefault();
        const section = item.dataset.section;

        // Update active nav
        navItems.forEach(n => n.classList.remove('active'));
        item.classList.add('active');

        // Show section
        document.querySelectorAll('.settings-section').forEach(s => s.classList.remove('active'));
        document.getElementById(section).classList.add('active');

        // Update URL hash
        window.location.hash = section;
      });
    });

    // Handle hash changes
    window.addEventListener('hashchange', handleHashChange);
  }

  /**
   * Handle URL hash change
   */
  function handleHashChange() {
    let hash = window.location.hash.replace('#', '') || 'general';

    // Prevent direct navigation to API if not unlocked
    if (hash === 'api' && !adminUnlocked) {
      hash = 'general';
      window.location.hash = 'general';
    }

    const navItem = document.querySelector(`.nav-item[data-section="${hash}"]`);
    if (navItem) {
      navItem.click();
    }
  }

  /**
   * Load settings from storage
   */
  async function loadSettings() {
    return new Promise((resolve) => {
      chrome.storage.sync.get(['settings', 'safeBrowsingApiKey', 'virusTotalApiKey'], (result) => {
        if (result.settings) {
          settings = { ...settings, ...result.settings };
        }

        // Update UI
        updateSettingsUI();

        // Load API keys
        if (result.safeBrowsingApiKey) {
          document.getElementById('safeBrowsingApiKey').value = result.safeBrowsingApiKey;
        }
        if (result.virusTotalApiKey) {
          document.getElementById('virusTotalApiKey').value = result.virusTotalApiKey;
        }

        resolve();
      });
    });
  }

  /**
   * Update settings UI from state
   */
  function updateSettingsUI() {
    // Blocking mode
    const blockingModeRadio = document.querySelector(`input[name="blockingMode"][value="${settings.blockingMode}"]`);
    if (blockingModeRadio) {
      blockingModeRadio.checked = true;
    }

    // Detection toggles
    document.getElementById('enableUrlCheck').checked = settings.enableUrlCheck;
    document.getElementById('enableBehaviorAnalysis').checked = settings.enableBehaviorAnalysis;
    document.getElementById('enableFileScanning').checked = settings.enableFileScanning;
    document.getElementById('enableApiChecks').checked = settings.enableApiChecks;
  }

  /**
   * Save settings to storage
   */
  async function saveSettings() {
    return new Promise((resolve) => {
      chrome.storage.sync.set({ settings }, () => {
        // Notify background script
        chrome.runtime.sendMessage({ type: 'UPDATE_SETTINGS', settings });
        resolve();
      });
    });
  }

  /**
   * Load whitelist
   */
  async function loadWhitelist() {
    return new Promise((resolve) => {
      chrome.runtime.sendMessage({ type: 'GET_WHITELIST' }, (whitelist) => {
        renderWhitelist(whitelist || []);
        resolve();
      });
    });
  }

  /**
   * Render whitelist items
   */
  function renderWhitelist(whitelist) {
    const container = document.getElementById('whitelist-items');

    if (whitelist.length === 0) {
      container.innerHTML = '<div class="empty-state">No sites whitelisted</div>';
      return;
    }

    container.innerHTML = whitelist.map(domain => `
      <div class="whitelist-item">
        <span class="domain">${escapeHtml(domain)}</span>
        <button class="remove-btn" data-domain="${escapeHtml(domain)}">
          <svg viewBox="0 0 24 24" width="18" height="18" fill="currentColor">
            <path d="M19 6.41L17.59 5 12 10.59 6.41 5 5 6.41 10.59 12 5 17.59 6.41 19 12 13.41 17.59 19 19 17.59 13.41 12z"/>
          </svg>
        </button>
      </div>
    `).join('');

    // Add remove handlers
    container.querySelectorAll('.remove-btn').forEach(btn => {
      btn.addEventListener('click', async () => {
        const domain = btn.dataset.domain;
        await chrome.runtime.sendMessage({ type: 'REMOVE_FROM_WHITELIST', entry: domain });
        loadWhitelist();
      });
    });
  }

  /**
   * Load threat history
   */
  async function loadHistory() {
    return new Promise((resolve) => {
      chrome.runtime.sendMessage({ type: 'GET_RECENT_THREATS', limit: 50 }, (threats) => {
        renderHistory(threats || []);
        resolve();
      });
    });
  }

  /**
   * Render history items
   */
  function renderHistory(threats) {
    const container = document.getElementById('history-list');

    if (threats.length === 0) {
      container.innerHTML = '<div class="empty-state">No threats recorded</div>';
      return;
    }

    container.innerHTML = threats.map(threat => {
      const threatType = threat.threats?.[0]?.type || 'Unknown Threat';
      const time = new Date(threat.timestamp).toLocaleString();

      return `
        <div class="history-item">
          <div class="threat-type">${formatThreatType(threatType)}</div>
          <div class="threat-url">${escapeHtml(threat.url)}</div>
          <div class="threat-time">${time}</div>
        </div>
      `;
    }).join('');
  }

  /**
   * Load Gmail settings from storage
   */
  async function loadGmailSettings() {
    return new Promise((resolve) => {
      chrome.storage.local.get(['gmailSettings', 'engagementData', 'autoDeleteRules'], (result) => {
        if (result.gmailSettings) {
          gmailSettings = { ...gmailSettings, ...result.gmailSettings };
        }
        engagementData = result.engagementData || {};
        autoDeleteRules = result.autoDeleteRules || [];

        // Update UI
        updateGmailSettingsUI();
        updateEngagementStats();
        renderAutoDeleteRules();

        resolve();
      });
    });
  }

  /**
   * Update Gmail settings UI from state
   */
  function updateGmailSettingsUI() {
    document.getElementById('enableImportantDetection').checked = gmailSettings.enableImportantDetection;
    document.getElementById('enableUnsubscribeSuggestions').checked = gmailSettings.enableUnsubscribeSuggestions;
    document.getElementById('enableAutoDelete').checked = gmailSettings.enableAutoDelete;
    document.getElementById('enableImportantNotifications').checked = gmailSettings.enableImportantNotifications;

    const thresholdSlider = document.getElementById('engagementThreshold');
    const thresholdValue = document.getElementById('engagementThresholdValue');
    thresholdSlider.value = gmailSettings.engagementThreshold;
    thresholdValue.textContent = gmailSettings.engagementThreshold + '%';
  }

  /**
   * Save Gmail settings to storage
   */
  async function saveGmailSettings() {
    return new Promise((resolve) => {
      chrome.storage.local.set({ gmailSettings }, resolve);
    });
  }

  /**
   * Update engagement statistics display
   */
  function updateEngagementStats() {
    const totalSenders = Object.keys(engagementData).length;
    const lowEngagement = Object.entries(engagementData).filter(([_, data]) => {
      if (data.received < 2) return false;
      const openRate = data.opened / (data.received || 1);
      return openRate < 0.4;
    }).length;

    document.getElementById('total-senders').textContent = totalSenders;
    document.getElementById('low-engagement-count').textContent = lowEngagement;
    document.getElementById('autodelete-count').textContent = autoDeleteRules.length;
  }

  /**
   * Render auto-delete rules list
   */
  function renderAutoDeleteRules() {
    const container = document.getElementById('autodelete-rules');

    if (autoDeleteRules.length === 0) {
      container.innerHTML = '<div class="empty-state">No auto-delete rules set</div>';
      return;
    }

    container.innerHTML = autoDeleteRules.map(email => `
      <div class="autodelete-item">
        <span class="email">${escapeHtml(email)}</span>
        <button class="remove-btn" data-email="${escapeHtml(email)}">
          <svg viewBox="0 0 24 24" width="18" height="18" fill="currentColor">
            <path d="M19 6.41L17.59 5 12 10.59 6.41 5 5 6.41 10.59 12 5 17.59 6.41 19 12 13.41 17.59 19 19 17.59 13.41 12z"/>
          </svg>
        </button>
      </div>
    `).join('');

    // Add remove handlers
    container.querySelectorAll('.remove-btn').forEach(btn => {
      btn.addEventListener('click', async () => {
        const email = btn.dataset.email;
        autoDeleteRules = autoDeleteRules.filter(e => e !== email);
        await chrome.storage.local.set({ autoDeleteRules });
        renderAutoDeleteRules();
        updateEngagementStats();
      });
    });
  }

  /**
   * Set up Gmail-specific event listeners
   */
  function setupGmailEventListeners() {
    // Gmail toggles
    ['enableImportantDetection', 'enableUnsubscribeSuggestions', 'enableAutoDelete', 'enableImportantNotifications'].forEach(id => {
      document.getElementById(id).addEventListener('change', async (e) => {
        gmailSettings[id] = e.target.checked;
        await saveGmailSettings();
      });
    });

    // Engagement threshold slider
    const thresholdSlider = document.getElementById('engagementThreshold');
    const thresholdValue = document.getElementById('engagementThresholdValue');

    thresholdSlider.addEventListener('input', (e) => {
      thresholdValue.textContent = e.target.value + '%';
    });

    thresholdSlider.addEventListener('change', async (e) => {
      gmailSettings.engagementThreshold = parseInt(e.target.value);
      await saveGmailSettings();
    });

    // Add auto-delete rule
    document.getElementById('add-autodelete').addEventListener('click', async () => {
      const input = document.getElementById('autodelete-input');
      const email = input.value.trim().toLowerCase();

      if (!email) return;

      // Validate email format
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        alert('Please enter a valid email address');
        return;
      }

      if (autoDeleteRules.includes(email)) {
        alert('This email is already in the auto-delete list');
        return;
      }

      autoDeleteRules.push(email);
      await chrome.storage.local.set({ autoDeleteRules });
      input.value = '';
      renderAutoDeleteRules();
      updateEngagementStats();
    });

    // Clear engagement data
    document.getElementById('clear-engagement').addEventListener('click', async () => {
      if (confirm('Are you sure you want to reset all engagement data? This cannot be undone.')) {
        engagementData = {};
        await chrome.storage.local.set({ engagementData });
        updateEngagementStats();
        alert('Engagement data has been reset');
      }
    });
  }

  /**
   * Set up event listeners
   */
  function setupEventListeners() {
    // Blocking mode
    document.querySelectorAll('input[name="blockingMode"]').forEach(radio => {
      radio.addEventListener('change', async (e) => {
        settings.blockingMode = e.target.value;
        await saveSettings();
      });
    });

    // Detection toggles
    ['enableUrlCheck', 'enableBehaviorAnalysis', 'enableFileScanning', 'enableApiChecks'].forEach(id => {
      document.getElementById(id).addEventListener('change', async (e) => {
        settings[id] = e.target.checked;
        await saveSettings();
      });
    });

    // API key visibility toggles
    document.querySelectorAll('.btn-toggle-visibility').forEach(btn => {
      btn.addEventListener('click', () => {
        const targetId = btn.dataset.target;
        const input = document.getElementById(targetId);
        if (input.type === 'password') {
          input.type = 'text';
          btn.textContent = 'Hide';
        } else {
          input.type = 'password';
          btn.textContent = 'Show';
        }
      });
    });

    // Save API keys
    document.getElementById('save-api-keys').addEventListener('click', async () => {
      const safeBrowsingApiKey = document.getElementById('safeBrowsingApiKey').value.trim();
      const virusTotalApiKey = document.getElementById('virusTotalApiKey').value.trim();

      await chrome.storage.sync.set({ safeBrowsingApiKey, virusTotalApiKey });

      alert('API keys saved successfully!');
    });

    // Add to whitelist
    document.getElementById('add-whitelist').addEventListener('click', async () => {
      const input = document.getElementById('whitelist-input');
      const domain = input.value.trim().toLowerCase();

      if (!domain) return;

      // Validate domain format
      if (!/^[a-z0-9]+([\-\.]{1}[a-z0-9]+)*\.[a-z]{2,}$/i.test(domain)) {
        alert('Please enter a valid domain (e.g., example.com)');
        return;
      }

      await chrome.runtime.sendMessage({ type: 'ADD_TO_WHITELIST', entry: domain });
      input.value = '';
      loadWhitelist();
    });

    // Clear history
    document.getElementById('clear-history').addEventListener('click', async () => {
      if (confirm('Are you sure you want to clear all threat history?')) {
        await chrome.runtime.sendMessage({ type: 'CLEAR_HISTORY' });
        loadHistory();
      }
    });
  }

  /**
   * Format threat type for display
   */
  function formatThreatType(type) {
    const typeMap = {
      'MALWARE': 'Malware',
      'SOCIAL_ENGINEERING': 'Phishing',
      'UNWANTED_SOFTWARE': 'Unwanted Software',
      'BLACKLISTED_DOMAIN': 'Blacklisted Domain',
      'MALICIOUS_URL': 'Malicious URL',
      'CRYPTO_MINER': 'Crypto Miner',
      'KEYLOGGER_SUSPECTED': 'Keylogger',
      'CLIPBOARD_HIJACK': 'Clipboard Hijack'
    };
    return typeMap[type] || type;
  }

  /**
   * Escape HTML
   */
  function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
  }

  /**
   * Check if admin was previously unlocked in session
   */
  function checkAdminSession() {
    const unlocked = sessionStorage.getItem('adminUnlocked');
    if (unlocked === 'true') {
      adminUnlocked = true;
      revealApiTab();
    }
  }

  /**
   * Set up admin access (triple-click on General tab)
   */
  function setupAdminAccess() {
    const generalNavItem = document.querySelector('.nav-item[data-section="general"]');
    const apiNavItem = document.querySelector('.nav-item[data-section="api"]');
    const modal = document.getElementById('admin-auth-modal');
    const cancelBtn = document.getElementById('auth-cancel');
    const submitBtn = document.getElementById('auth-submit');
    const countryInput = document.getElementById('auth-country');
    const passcodeInput = document.getElementById('auth-passcode');
    const errorMsg = document.getElementById('auth-error');

    let apiClickCount = 0;
    let apiClickTimer = null;

    // Triple-click detection on General tab to show API
    generalNavItem.addEventListener('click', () => {
      if (adminUnlocked) return;

      clickCount++;

      if (clickTimer) {
        clearTimeout(clickTimer);
      }

      if (clickCount >= 3) {
        clickCount = 0;
        showAuthModal();
      } else {
        clickTimer = setTimeout(() => {
          clickCount = 0;
        }, TRIPLE_CLICK_DELAY);
      }
    });

    // Triple-click detection on API tab to hide it
    apiNavItem.addEventListener('click', () => {
      if (!adminUnlocked) return;

      apiClickCount++;

      if (apiClickTimer) {
        clearTimeout(apiClickTimer);
      }

      if (apiClickCount >= 3) {
        apiClickCount = 0;
        hideApiTab();
      } else {
        apiClickTimer = setTimeout(() => {
          apiClickCount = 0;
        }, TRIPLE_CLICK_DELAY);
      }
    });

    // Cancel button
    cancelBtn.addEventListener('click', () => {
      hideAuthModal();
    });

    // Submit button
    submitBtn.addEventListener('click', () => {
      verifyCredentials();
    });

    // Enter key to submit
    passcodeInput.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        verifyCredentials();
      }
    });

    // Close modal on backdrop click
    modal.addEventListener('click', (e) => {
      if (e.target === modal) {
        hideAuthModal();
      }
    });

    function showAuthModal() {
      modal.classList.add('active');
      countryInput.value = '';
      passcodeInput.value = '';
      errorMsg.classList.remove('visible');
      countryInput.focus();
    }

    function hideAuthModal() {
      modal.classList.remove('active');
    }

    function verifyCredentials() {
      const country = countryInput.value.trim();
      const passcode = passcodeInput.value.trim();
      const secret = 'jeremytopaka@gmail.com';

      if (country === secret && passcode === secret) {
        adminUnlocked = true;
        sessionStorage.setItem('adminUnlocked', 'true');
        hideAuthModal();
        revealApiTab();
      } else {
        errorMsg.textContent = 'Invalid credentials';
        errorMsg.classList.add('visible');
        passcodeInput.value = '';
        passcodeInput.focus();
      }
    }
  }

  /**
   * Reveal the API tab in navigation
   */
  function revealApiTab() {
    const apiNavItem = document.querySelector('.nav-item[data-section="api"]');
    if (apiNavItem) {
      apiNavItem.classList.add('revealed');
    }
  }

  /**
   * Hide the API tab and switch to General
   */
  function hideApiTab() {
    adminUnlocked = false;
    sessionStorage.removeItem('adminUnlocked');

    const apiNavItem = document.querySelector('.nav-item[data-section="api"]');
    if (apiNavItem) {
      apiNavItem.classList.remove('revealed');
    }

    // Switch to General tab
    const generalNavItem = document.querySelector('.nav-item[data-section="general"]');
    if (generalNavItem) {
      generalNavItem.click();
    }
  }

  // Initialize
  document.addEventListener('DOMContentLoaded', init);
})();
