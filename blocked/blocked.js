/**
 * Blocked Page JavaScript
 */

(function() {
  'use strict';

  // Parse URL parameters
  const params = new URLSearchParams(window.location.search);
  const blockedUrl = params.get('url') || 'Unknown URL';
  let threats = [];
  let warnings = [];

  try {
    threats = JSON.parse(params.get('threats') || '[]');
  } catch (e) {
    console.error('Failed to parse threats:', e);
  }

  try {
    warnings = JSON.parse(params.get('warnings') || '[]');
  } catch (e) {
    console.error('Failed to parse warnings:', e);
  }

  // Display blocked URL
  document.getElementById('blocked-url').textContent = blockedUrl;

  // Display threats
  const threatsList = document.getElementById('threats-list');
  if (threats.length > 0) {
    threats.forEach(threat => {
      const item = document.createElement('div');
      item.className = 'threat-item';
      item.innerHTML = `
        <span class="type">${formatThreatType(threat.type || threat.source)}</span>
        <span class="message">${escapeHtml(threat.message || 'Malicious content detected')}</span>
      `;
      threatsList.appendChild(item);
    });
  } else {
    const item = document.createElement('div');
    item.className = 'threat-item';
    item.innerHTML = `
      <span class="type">Security Threat</span>
      <span class="message">This page has been flagged as potentially dangerous</span>
    `;
    threatsList.appendChild(item);
  }

  // Display warnings
  const warningsSection = document.getElementById('warnings-section');
  const warningsList = document.getElementById('warnings-list');
  if (warnings.length > 0) {
    warningsSection.style.display = 'block';
    warnings.forEach(warning => {
      const item = document.createElement('div');
      item.className = 'warning-item';
      item.innerHTML = `
        <span class="type">${formatThreatType(warning.type)}</span>
        <span class="message">${escapeHtml(warning.message)}</span>
      `;
      warningsList.appendChild(item);
    });
  }

  // Go back button
  document.getElementById('go-back').addEventListener('click', () => {
    if (window.history.length > 1) {
      window.history.back();
    } else {
      window.close();
    }
  });

  // Proceed anyway button
  document.getElementById('proceed-anyway').addEventListener('click', async () => {
    const confirmProceed = confirm(
      'Are you sure you want to proceed?\n\n' +
      'This site has been flagged as potentially dangerous. ' +
      'Proceeding may expose you to malware, phishing, or other security threats.\n\n' +
      'This site will be added to your whitelist.'
    );

    if (confirmProceed) {
      try {
        // Get current tab ID
        const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
        const tabId = tabs[0]?.id;

        // Send message to proceed
        await chrome.runtime.sendMessage({
          type: 'PROCEED_TO_URL',
          url: blockedUrl,
          tabId
        });
      } catch (e) {
        console.error('Failed to proceed:', e);
        // Fallback: just navigate
        window.location.href = blockedUrl;
      }
    }
  });

  // Open settings
  document.getElementById('open-settings').addEventListener('click', (e) => {
    e.preventDefault();
    chrome.runtime.openOptionsPage();
  });

  /**
   * Format threat type for display
   */
  function formatThreatType(type) {
    if (!type) return 'Unknown Threat';

    const typeMap = {
      'MALWARE': 'Malware',
      'SOCIAL_ENGINEERING': 'Phishing/Social Engineering',
      'UNWANTED_SOFTWARE': 'Unwanted Software',
      'POTENTIALLY_HARMFUL_APPLICATION': 'Potentially Harmful App',
      'BLACKLISTED_DOMAIN': 'Blacklisted Domain',
      'MALICIOUS_URL': 'Malicious URL',
      'safe_browsing': 'Google Safe Browsing',
      'virustotal': 'VirusTotal',
      'local_blacklist': 'Local Blacklist',
      'characteristics': 'URL Analysis',
      'DATA_URL': 'Data URL',
      'JAVASCRIPT_URL': 'JavaScript URL',
      'PATTERN_MATCH': 'Pattern Match',
      'SUSPICIOUS_TLD': 'Suspicious Domain',
      'IP_ADDRESS': 'IP Address URL',
      'ENCODED_DOMAIN': 'Encoded Domain'
    };

    return typeMap[type] || type.replace(/_/g, ' ').replace(/\b\w/g, l => l.toUpperCase());
  }

  /**
   * Escape HTML to prevent XSS
   */
  function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
  }

})();
