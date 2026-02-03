/**
 * DirectMind Content Script
 * Monitors page behavior for suspicious activity
 */

(function() {
  'use strict';

  // Prevent multiple injections
  if (window.__directMindInjected) return;
  window.__directMindInjected = true;

  const findings = [];
  let monitoringActive = true;

  /**
   * Report finding to background script
   */
  function reportFinding(type, severity, details) {
    const finding = {
      type,
      severity,
      details,
      timestamp: Date.now(),
      url: window.location.href
    };

    findings.push(finding);

    try {
      chrome.runtime.sendMessage({
        type: 'BEHAVIOR_FINDING',
        finding
      });
    } catch (e) {
      // Extension context may be invalidated
    }
  }

  /**
   * Detect crypto mining scripts
   */
  function detectCryptoMining() {
    const miningKeywords = [
      'coinhive', 'cryptoloot', 'coin-hive', 'jsecoin', 'cryptonight',
      'minero', 'webminer', 'browsermine', 'monerominer', 'deepminer'
    ];

    // Check script sources
    document.querySelectorAll('script[src]').forEach(script => {
      const src = script.src.toLowerCase();
      if (miningKeywords.some(kw => src.includes(kw))) {
        reportFinding('CRYPTO_MINER', 'critical', {
          message: 'Crypto mining script detected',
          source: script.src
        });
      }
    });

    // Check inline scripts
    document.querySelectorAll('script:not([src])').forEach(script => {
      const content = script.textContent.toLowerCase();
      if (miningKeywords.some(kw => content.includes(kw))) {
        reportFinding('CRYPTO_MINER', 'critical', {
          message: 'Inline crypto mining code detected'
        });
      }
      // Check for common mining patterns
      if (content.includes('cryptonight') ||
          content.includes('miner.start') ||
          (content.includes('webassembly') && content.includes('memory'))) {
        reportFinding('CRYPTO_MINER_SUSPECTED', 'high', {
          message: 'Possible crypto mining code pattern detected'
        });
      }
    });
  }

  /**
   * Detect keyloggers
   */
  function detectKeyloggers() {
    let globalKeyListeners = 0;

    // Override addEventListener to monitor
    const originalAddEventListener = EventTarget.prototype.addEventListener;
    EventTarget.prototype.addEventListener = function(type, listener, options) {
      // Check for global keyboard listeners
      if ((this === document || this === window || this === document.body) &&
          ['keydown', 'keyup', 'keypress', 'input'].includes(type)) {
        globalKeyListeners++;

        if (globalKeyListeners > 3) {
          reportFinding('KEYLOGGER_SUSPECTED', 'high', {
            message: 'Multiple global keyboard event listeners detected',
            count: globalKeyListeners
          });
        }
      }

      return originalAddEventListener.call(this, type, listener, options);
    };
  }

  /**
   * Detect clipboard hijacking
   */
  function detectClipboardHijacking() {
    // Monitor for copy event manipulation
    document.addEventListener('copy', (e) => {
      // Check if default was prevented (copy hijacking)
      setTimeout(() => {
        if (e.defaultPrevented) {
          reportFinding('CLIPBOARD_HIJACK', 'high', {
            message: 'Copy event was intercepted'
          });
        }
      }, 0);
    }, true);

    // Monitor clipboard API writes
    if (navigator.clipboard && navigator.clipboard.writeText) {
      const originalWriteText = navigator.clipboard.writeText.bind(navigator.clipboard);
      navigator.clipboard.writeText = function(text) {
        reportFinding('CLIPBOARD_WRITE', 'warning', {
          message: 'Page wrote to clipboard',
          length: text?.length || 0
        });
        return originalWriteText(text);
      };
    }
  }

  /**
   * Detect suspicious redirects
   */
  function detectSuspiciousRedirects() {
    // Check for meta refresh
    const metaRefresh = document.querySelector('meta[http-equiv="refresh"]');
    if (metaRefresh) {
      const content = metaRefresh.getAttribute('content') || '';
      if (content.toLowerCase().includes('url=')) {
        reportFinding('META_REDIRECT', 'low', {
          message: 'Meta refresh redirect found',
          content
        });
      }
    }

    // Monitor location changes
    let redirectCount = 0;
    const originalAssign = window.location.assign;
    window.location.assign = function(url) {
      redirectCount++;
      if (redirectCount > 2) {
        reportFinding('REDIRECT_CHAIN', 'warning', {
          message: 'Multiple redirects detected',
          count: redirectCount
        });
      }
      return originalAssign.call(this, url);
    };
  }

  /**
   * Detect hidden iframes
   */
  function detectHiddenIframes() {
    document.querySelectorAll('iframe').forEach(iframe => {
      const style = window.getComputedStyle(iframe);
      const rect = iframe.getBoundingClientRect();

      // Check for hidden iframes
      if (style.display === 'none' ||
          style.visibility === 'hidden' ||
          style.opacity === '0' ||
          rect.width <= 1 ||
          rect.height <= 1) {

        // Check if it loads external content
        const src = iframe.src || '';
        if (src && !src.startsWith(window.location.origin)) {
          reportFinding('HIDDEN_IFRAME', 'medium', {
            message: 'Hidden iframe with external source detected',
            src: src.substring(0, 100)
          });
        }
      }
    });
  }

  /**
   * Detect form hijacking
   */
  function detectFormHijacking() {
    document.querySelectorAll('form').forEach(form => {
      const action = form.action || window.location.href;

      try {
        const actionUrl = new URL(action, window.location.href);
        const currentHost = window.location.hostname;

        // Check for external form submission
        if (actionUrl.hostname !== currentHost) {
          reportFinding('FORM_EXTERNAL', 'warning', {
            message: 'Form submits to external domain',
            target: actionUrl.hostname
          });
        }

        // Check for password fields over HTTP
        const hasPassword = form.querySelector('input[type="password"]');
        if (hasPassword && actionUrl.protocol === 'http:') {
          reportFinding('INSECURE_PASSWORD', 'critical', {
            message: 'Password form submits over HTTP',
            action
          });
        }
      } catch (e) {
        // Invalid URL
      }
    });
  }

  /**
   * Detect suspicious scripts
   */
  function detectSuspiciousScripts() {
    document.querySelectorAll('script').forEach(script => {
      const src = script.src || '';
      const content = script.textContent || '';

      // Check for eval with encoded strings
      if (content.includes('eval(') && (
          content.includes('atob(') ||
          content.includes('fromCharCode') ||
          content.includes('unescape('))) {
        reportFinding('OBFUSCATED_CODE', 'high', {
          message: 'Potentially obfuscated code detected'
        });
      }

      // Check for document.write with encoded content
      if (content.includes('document.write') && (
          content.includes('unescape(') ||
          content.includes('String.fromCharCode'))) {
        reportFinding('DOCUMENT_WRITE_ENCODED', 'high', {
          message: 'Encoded content written to document'
        });
      }
    });
  }

  /**
   * Show warning banner
   */
  function showBanner(threat) {
    // Remove existing banner
    const existing = document.getElementById('directmind-banner');
    if (existing) existing.remove();

    const banner = document.createElement('div');
    banner.id = 'directmind-banner';
    banner.innerHTML = `
      <style>
        #directmind-banner {
          position: fixed;
          top: 0;
          left: 0;
          right: 0;
          background: linear-gradient(135deg, #f44336 0%, #d32f2f 100%);
          color: white;
          padding: 12px 20px;
          font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
          font-size: 14px;
          z-index: 2147483647;
          display: flex;
          align-items: center;
          justify-content: space-between;
          box-shadow: 0 2px 10px rgba(0,0,0,0.3);
        }
        #directmind-banner .content {
          display: flex;
          align-items: center;
          gap: 12px;
        }
        #directmind-banner .icon {
          font-size: 20px;
        }
        #directmind-banner .message {
          font-weight: 500;
        }
        #directmind-banner .actions {
          display: flex;
          gap: 10px;
        }
        #directmind-banner button {
          background: rgba(255,255,255,0.2);
          border: 1px solid rgba(255,255,255,0.3);
          color: white;
          padding: 6px 16px;
          border-radius: 4px;
          cursor: pointer;
          font-size: 13px;
          transition: background 0.2s;
        }
        #directmind-banner button:hover {
          background: rgba(255,255,255,0.3);
        }
        #directmind-banner button.dismiss {
          background: transparent;
        }
      </style>
      <div class="content">
        <span class="icon">⚠️</span>
        <span class="message">
          DirectMind: ${threat.details?.message || 'Security threat detected on this page'}
        </span>
      </div>
      <div class="actions">
        <button class="details" onclick="window.open(chrome.runtime.getURL('popup/popup.html'), '_blank')">
          Details
        </button>
        <button class="dismiss" onclick="this.closest('#directmind-banner').remove()">
          Dismiss
        </button>
      </div>
    `;

    document.documentElement.insertBefore(banner, document.documentElement.firstChild);

    // Push page content down
    document.body.style.marginTop = (banner.offsetHeight + 10) + 'px';
  }

  /**
   * Listen for messages from background
   */
  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (message.type === 'SHOW_BANNER' && message.threat) {
      showBanner(message.threat);
      sendResponse({ shown: true });
    }
    return true;
  });

  /**
   * Run all detections
   */
  function runDetections() {
    if (!monitoringActive) return;

    detectCryptoMining();
    detectKeyloggers();
    detectClipboardHijacking();
    detectSuspiciousRedirects();
    detectHiddenIframes();
    detectFormHijacking();
    detectSuspiciousScripts();
  }

  // Run detections when DOM is ready
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', runDetections);
  } else {
    runDetections();
  }

  // Also run after a delay to catch dynamically loaded content
  setTimeout(runDetections, 2000);

  // Run again after full page load
  window.addEventListener('load', () => {
    setTimeout(runDetections, 1000);
  });

})();
