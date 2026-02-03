/**
 * Behavior Analyzer Module
 * Detects suspicious JavaScript behaviors on web pages
 * This code runs in the content script context
 */

class BehaviorAnalyzer {
  constructor() {
    this.findings = [];
    this.originalFunctions = {};
    this.monitoringActive = false;
    this.cpuSamples = [];
  }

  /**
   * Start monitoring page behavior
   */
  startMonitoring() {
    if (this.monitoringActive) return;
    this.monitoringActive = true;

    this.detectCryptoMining();
    this.detectKeyloggers();
    this.detectClipboardHijacking();
    this.detectSuspiciousRedirects();
    this.detectFormHijacking();
    this.monitorNetworkRequests();
  }

  /**
   * Stop monitoring
   */
  stopMonitoring() {
    this.monitoringActive = false;
    this.restoreOriginalFunctions();
  }

  /**
   * Add a finding
   */
  addFinding(type, severity, details) {
    const finding = {
      type,
      severity,
      details,
      timestamp: Date.now(),
      url: window.location.href
    };
    this.findings.push(finding);

    // Notify background script
    this.reportFinding(finding);
  }

  /**
   * Report finding to background script
   */
  reportFinding(finding) {
    try {
      chrome.runtime.sendMessage({
        type: 'BEHAVIOR_FINDING',
        finding
      });
    } catch (e) {
      console.warn('Could not report finding to background:', e);
    }
  }

  /**
   * Detect crypto mining scripts
   */
  detectCryptoMining() {
    // 1. Check for known mining scripts
    const miningScripts = [
      'coinhive', 'cryptoloot', 'coin-hive', 'jsecoin', 'cryptonight',
      'minero', 'webminer', 'browsermine', 'monerominer'
    ];

    // Check script sources
    const scripts = document.querySelectorAll('script[src]');
    scripts.forEach(script => {
      const src = script.src.toLowerCase();
      if (miningScripts.some(m => src.includes(m))) {
        this.addFinding('CRYPTO_MINER', 'critical', {
          message: 'Crypto mining script detected',
          source: script.src
        });
      }
    });

    // 2. Monitor for WebWorker abuse (miners often use workers)
    const originalWorker = window.Worker;
    window.Worker = function(...args) {
      const workerUrl = args[0];
      if (typeof workerUrl === 'string') {
        // Check for suspicious worker patterns
        if (workerUrl.includes('wasm') || workerUrl.includes('blob:')) {
          // Not immediately suspicious, but monitor
        }
      }
      return new originalWorker(...args);
    };
    this.originalFunctions.Worker = originalWorker;

    // 3. Monitor CPU usage (high sustained CPU = possible mining)
    this.monitorCPU();

    // 4. Check for WebAssembly usage (common in miners)
    if (typeof WebAssembly !== 'undefined') {
      const originalInstantiate = WebAssembly.instantiate;
      WebAssembly.instantiate = (...args) => {
        // Log WebAssembly usage
        console.log('DirectMind: WebAssembly instantiation detected');
        return originalInstantiate.apply(WebAssembly, args);
      };
      this.originalFunctions.wasmInstantiate = originalInstantiate;
    }
  }

  /**
   * Monitor CPU usage
   */
  monitorCPU() {
    let lastTime = performance.now();
    let frameCount = 0;
    const samples = [];

    const measureFrame = () => {
      if (!this.monitoringActive) return;

      frameCount++;
      const now = performance.now();

      if (now - lastTime >= 1000) {
        const fps = frameCount;
        samples.push(fps);

        // Keep last 10 samples
        if (samples.length > 10) samples.shift();

        // If FPS is consistently very low, could indicate mining
        if (samples.length >= 5) {
          const avgFps = samples.reduce((a, b) => a + b) / samples.length;
          if (avgFps < 10 && document.visibilityState === 'visible') {
            this.addFinding('HIGH_CPU_USAGE', 'warning', {
              message: 'Abnormally low frame rate detected - possible crypto miner',
              averageFps: avgFps.toFixed(1)
            });
          }
        }

        frameCount = 0;
        lastTime = now;
      }

      requestAnimationFrame(measureFrame);
    };

    requestAnimationFrame(measureFrame);
  }

  /**
   * Detect keylogger behavior
   */
  detectKeyloggers() {
    const sensitiveFields = new Set();
    let suspiciousListenerCount = 0;

    // Find sensitive input fields
    const findSensitiveFields = () => {
      document.querySelectorAll('input').forEach(input => {
        const type = input.type.toLowerCase();
        const name = (input.name || '').toLowerCase();
        const id = (input.id || '').toLowerCase();

        if (type === 'password' ||
            name.includes('pass') || name.includes('secret') || name.includes('pin') ||
            id.includes('pass') || id.includes('secret') || id.includes('pin')) {
          sensitiveFields.add(input);
        }
      });
    };

    findSensitiveFields();

    // Monitor for suspicious event listeners on document/window
    const originalAddEventListener = EventTarget.prototype.addEventListener;
    EventTarget.prototype.addEventListener = function(type, listener, options) {
      if (this === document || this === window || this === document.body) {
        if (['keydown', 'keyup', 'keypress', 'input'].includes(type)) {
          suspiciousListenerCount++;

          if (suspiciousListenerCount > 5) {
            // Multiple global keyboard listeners is suspicious
            BehaviorAnalyzer.instance?.addFinding('KEYLOGGER_SUSPECTED', 'high', {
              message: 'Multiple global keyboard event listeners detected',
              eventType: type,
              listenerCount: suspiciousListenerCount
            });
          }
        }
      }
      return originalAddEventListener.call(this, type, listener, options);
    };
    this.originalFunctions.addEventListener = originalAddEventListener;

    // Store instance reference for the patched function
    BehaviorAnalyzer.instance = this;
  }

  /**
   * Detect clipboard hijacking
   */
  detectClipboardHijacking() {
    // Monitor clipboard API
    if (navigator.clipboard) {
      const originalWriteText = navigator.clipboard.writeText?.bind(navigator.clipboard);
      if (originalWriteText) {
        navigator.clipboard.writeText = (text) => {
          this.addFinding('CLIPBOARD_WRITE', 'warning', {
            message: 'Page attempted to write to clipboard',
            textLength: text?.length || 0
          });
          return originalWriteText(text);
        };
        this.originalFunctions.clipboardWriteText = originalWriteText;
      }
    }

    // Monitor copy event hijacking
    document.addEventListener('copy', (e) => {
      if (e.defaultPrevented) {
        this.addFinding('CLIPBOARD_HIJACK', 'high', {
          message: 'Copy event was intercepted - possible clipboard hijacking'
        });
      }
    }, true);
  }

  /**
   * Detect suspicious redirects
   */
  detectSuspiciousRedirects() {
    let redirectCount = 0;
    const startUrl = window.location.href;

    // Monitor location changes
    const checkRedirect = () => {
      if (window.location.href !== startUrl) {
        redirectCount++;
        if (redirectCount > 2) {
          this.addFinding('REDIRECT_CHAIN', 'warning', {
            message: 'Multiple redirects detected',
            count: redirectCount,
            from: startUrl,
            to: window.location.href
          });
        }
      }
    };

    // Patch location setters
    const originalAssign = window.location.assign;
    window.location.assign = function(url) {
      checkRedirect();
      return originalAssign.call(this, url);
    };

    const originalReplace = window.location.replace;
    window.location.replace = function(url) {
      checkRedirect();
      return originalReplace.call(this, url);
    };

    this.originalFunctions.locationAssign = originalAssign;
    this.originalFunctions.locationReplace = originalReplace;

    // Detect meta refresh
    const metaRefresh = document.querySelector('meta[http-equiv="refresh"]');
    if (metaRefresh) {
      const content = metaRefresh.getAttribute('content') || '';
      if (content.includes('url=')) {
        this.addFinding('META_REDIRECT', 'low', {
          message: 'Meta refresh redirect detected',
          content
        });
      }
    }
  }

  /**
   * Detect form hijacking
   */
  detectFormHijacking() {
    // Monitor form submissions
    document.addEventListener('submit', (e) => {
      const form = e.target;
      if (form.tagName === 'FORM') {
        const action = form.action || '';
        const currentHost = window.location.hostname;

        try {
          const actionUrl = new URL(action, window.location.href);
          if (actionUrl.hostname !== currentHost) {
            this.addFinding('FORM_EXTERNAL_SUBMIT', 'warning', {
              message: 'Form submits to external domain',
              formAction: action,
              currentHost,
              targetHost: actionUrl.hostname
            });
          }
        } catch (e) {
          // Invalid URL
        }

        // Check for password fields submitting to HTTP
        const hasPasswordField = form.querySelector('input[type="password"]');
        if (hasPasswordField && action.startsWith('http:')) {
          this.addFinding('INSECURE_PASSWORD_SUBMIT', 'critical', {
            message: 'Password form submits over insecure HTTP',
            formAction: action
          });
        }
      }
    }, true);
  }

  /**
   * Monitor suspicious network requests
   */
  monitorNetworkRequests() {
    // Suspicious domains for data exfiltration
    const suspiciousDomains = [
      'pastebin.com', 'hastebin.com', 'ghostbin.co',
      'requestbin.', 'webhook.site', 'pipedream.net'
    ];

    // Patch fetch
    const originalFetch = window.fetch;
    window.fetch = async (url, options) => {
      const urlString = typeof url === 'string' ? url : url.url;

      if (suspiciousDomains.some(d => urlString.includes(d))) {
        this.addFinding('SUSPICIOUS_NETWORK', 'high', {
          message: 'Request to suspicious data collection service',
          url: urlString,
          method: options?.method || 'GET'
        });
      }

      return originalFetch.call(window, url, options);
    };
    this.originalFunctions.fetch = originalFetch;

    // Patch XMLHttpRequest
    const originalXhrOpen = XMLHttpRequest.prototype.open;
    XMLHttpRequest.prototype.open = function(method, url) {
      if (suspiciousDomains.some(d => url.includes(d))) {
        BehaviorAnalyzer.instance?.addFinding('SUSPICIOUS_NETWORK', 'high', {
          message: 'XHR to suspicious data collection service',
          url,
          method
        });
      }
      return originalXhrOpen.apply(this, arguments);
    };
    this.originalFunctions.xhrOpen = originalXhrOpen;
  }

  /**
   * Restore original functions
   */
  restoreOriginalFunctions() {
    if (this.originalFunctions.Worker) {
      window.Worker = this.originalFunctions.Worker;
    }
    if (this.originalFunctions.addEventListener) {
      EventTarget.prototype.addEventListener = this.originalFunctions.addEventListener;
    }
    if (this.originalFunctions.fetch) {
      window.fetch = this.originalFunctions.fetch;
    }
    if (this.originalFunctions.xhrOpen) {
      XMLHttpRequest.prototype.open = this.originalFunctions.xhrOpen;
    }
  }

  /**
   * Get all findings
   */
  getFindings() {
    return this.findings;
  }

  /**
   * Get findings summary
   */
  getSummary() {
    const critical = this.findings.filter(f => f.severity === 'critical').length;
    const high = this.findings.filter(f => f.severity === 'high').length;
    const warning = this.findings.filter(f => f.severity === 'warning').length;
    const low = this.findings.filter(f => f.severity === 'low').length;

    return {
      total: this.findings.length,
      critical,
      high,
      warning,
      low,
      safe: critical === 0 && high === 0
    };
  }
}

// Export for use in content script
if (typeof window !== 'undefined') {
  window.BehaviorAnalyzer = BehaviorAnalyzer;
}

export { BehaviorAnalyzer };
export default BehaviorAnalyzer;
