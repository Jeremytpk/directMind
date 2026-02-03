/**
 * Threat Detector - Central Orchestrator
 * Coordinates all detection modules and manages threat state
 */

import { urlChecker } from './url-checker.js';
import { fileScanner } from './file-scanner.js';
import { apiClient } from './api-client.js';

class ThreatDetector {
  constructor() {
    this.threatHistory = [];
    this.whitelist = new Set();
    this.settings = {
      blockingMode: 'fullPage', // 'fullPage', 'popup', 'banner'
      enableUrlCheck: true,
      enableBehaviorAnalysis: true,
      enableFileScanning: true,
      enableApiChecks: true
    };
    this.initialized = false;
  }

  /**
   * Initialize threat detector
   */
  async init() {
    if (this.initialized) return;

    // Load settings
    await this.loadSettings();

    // Load whitelist
    await this.loadWhitelist();

    // Initialize URL checker
    await urlChecker.init();

    this.initialized = true;
    console.log('ThreatDetector initialized');
  }

  /**
   * Load settings from storage
   */
  async loadSettings() {
    return new Promise((resolve) => {
      chrome.storage.sync.get(['settings'], (result) => {
        if (result.settings) {
          this.settings = { ...this.settings, ...result.settings };
        }
        resolve();
      });
    });
  }

  /**
   * Save settings to storage
   */
  async saveSettings() {
    return new Promise((resolve) => {
      chrome.storage.sync.set({ settings: this.settings }, resolve);
    });
  }

  /**
   * Load whitelist from storage
   */
  async loadWhitelist() {
    return new Promise((resolve) => {
      chrome.storage.sync.get(['whitelist'], (result) => {
        if (result.whitelist && Array.isArray(result.whitelist)) {
          this.whitelist = new Set(result.whitelist);
        }
        resolve();
      });
    });
  }

  /**
   * Add URL/domain to whitelist
   */
  async addToWhitelist(entry) {
    this.whitelist.add(entry);
    await this.saveWhitelist();
  }

  /**
   * Remove from whitelist
   */
  async removeFromWhitelist(entry) {
    this.whitelist.delete(entry);
    await this.saveWhitelist();
  }

  /**
   * Save whitelist to storage
   */
  async saveWhitelist() {
    return new Promise((resolve) => {
      chrome.storage.sync.set({ whitelist: Array.from(this.whitelist) }, resolve);
    });
  }

  /**
   * Check if URL is whitelisted
   */
  isWhitelisted(url) {
    try {
      const urlObj = new URL(url);
      const domain = urlObj.hostname;

      // Check exact URL
      if (this.whitelist.has(url)) return true;

      // Check domain
      if (this.whitelist.has(domain)) return true;

      // Check parent domains
      const parts = domain.split('.');
      for (let i = 1; i < parts.length - 1; i++) {
        const parent = parts.slice(i).join('.');
        if (this.whitelist.has(parent)) return true;
      }

      return false;
    } catch {
      return false;
    }
  }

  /**
   * Analyze URL for threats
   * @param {string} url
   * @returns {Promise<ThreatReport>}
   */
  async analyzeUrl(url) {
    await this.init();

    // Check whitelist first
    if (this.isWhitelisted(url)) {
      return {
        url,
        safe: true,
        whitelisted: true,
        threats: [],
        warnings: [],
        timestamp: Date.now()
      };
    }

    // Run URL check
    const urlResult = await urlChecker.checkURL(url, {
      useSafeBrowsing: this.settings.enableApiChecks,
      useVirusTotal: this.settings.enableApiChecks
    });

    const report = {
      url,
      safe: urlResult.safe,
      whitelisted: false,
      threats: urlResult.threats,
      warnings: urlResult.warnings,
      checks: urlResult.checks,
      timestamp: Date.now()
    };

    // Record threat if not safe
    if (!report.safe) {
      this.recordThreat(report);
    }

    return report;
  }

  /**
   * Handle behavior finding from content script
   */
  handleBehaviorFinding(finding) {
    if (!this.settings.enableBehaviorAnalysis) return null;

    const threat = {
      type: 'behavior',
      subtype: finding.type,
      severity: finding.severity,
      url: finding.url,
      details: finding.details,
      timestamp: finding.timestamp || Date.now()
    };

    // Only record high severity findings as threats
    if (['critical', 'high'].includes(finding.severity)) {
      this.recordThreat({
        url: finding.url,
        safe: false,
        threats: [threat],
        warnings: [],
        timestamp: threat.timestamp
      });
    }

    return threat;
  }

  /**
   * Analyze download
   */
  async analyzeDownload(downloadItem) {
    if (!this.settings.enableFileScanning) {
      return { safe: true, threats: [], warnings: [] };
    }

    const result = await fileScanner.analyzeDownload(downloadItem);

    if (!result.safe) {
      this.recordThreat({
        url: downloadItem.url,
        filename: downloadItem.filename,
        safe: false,
        threats: result.threats || [{
          type: 'download',
          risk: result.risk,
          warnings: result.warnings
        }],
        warnings: result.warnings,
        timestamp: Date.now()
      });
    }

    return result;
  }

  /**
   * Record a threat to history
   */
  recordThreat(report) {
    const entry = {
      id: Date.now().toString(36) + Math.random().toString(36).substr(2),
      ...report
    };

    this.threatHistory.unshift(entry);

    // Keep history limited
    if (this.threatHistory.length > 1000) {
      this.threatHistory = this.threatHistory.slice(0, 1000);
    }

    // Save to storage
    this.saveThreatHistory();

    // Notify popup if open
    this.notifyThreatDetected(entry);

    return entry;
  }

  /**
   * Save threat history to storage
   */
  async saveThreatHistory() {
    // Only save last 100 threats to sync storage (limited space)
    const toSave = this.threatHistory.slice(0, 100);
    return new Promise((resolve) => {
      chrome.storage.local.set({ threatHistory: toSave }, resolve);
    });
  }

  /**
   * Load threat history from storage
   */
  async loadThreatHistory() {
    return new Promise((resolve) => {
      chrome.storage.local.get(['threatHistory'], (result) => {
        if (result.threatHistory) {
          this.threatHistory = result.threatHistory;
        }
        resolve(this.threatHistory);
      });
    });
  }

  /**
   * Notify that a threat was detected
   */
  notifyThreatDetected(threat) {
    // Send to any listening popups/pages
    chrome.runtime.sendMessage({
      type: 'THREAT_DETECTED',
      threat
    }).catch(() => {
      // No listeners, that's fine
    });
  }

  /**
   * Get blocking action based on settings
   */
  getBlockingAction(threat) {
    return {
      mode: this.settings.blockingMode,
      shouldBlock: !threat.safe && !threat.whitelisted,
      threat
    };
  }

  /**
   * Get threat statistics
   */
  getStats() {
    const now = Date.now();
    const day = 24 * 60 * 60 * 1000;
    const week = 7 * day;

    const last24h = this.threatHistory.filter(t => now - t.timestamp < day);
    const lastWeek = this.threatHistory.filter(t => now - t.timestamp < week);

    return {
      total: this.threatHistory.length,
      last24h: last24h.length,
      lastWeek: lastWeek.length,
      byType: this.countByType(this.threatHistory),
      bySeverity: this.countBySeverity(this.threatHistory)
    };
  }

  /**
   * Count threats by type
   */
  countByType(threats) {
    const counts = {};
    threats.forEach(t => {
      t.threats?.forEach(threat => {
        const type = threat.type || 'unknown';
        counts[type] = (counts[type] || 0) + 1;
      });
    });
    return counts;
  }

  /**
   * Count threats by severity
   */
  countBySeverity(threats) {
    const counts = { critical: 0, high: 0, medium: 0, low: 0 };
    threats.forEach(t => {
      t.threats?.forEach(threat => {
        const severity = threat.severity || 'medium';
        if (counts[severity] !== undefined) {
          counts[severity]++;
        }
      });
    });
    return counts;
  }

  /**
   * Clear threat history
   */
  async clearHistory() {
    this.threatHistory = [];
    await this.saveThreatHistory();
  }

  /**
   * Get recent threats
   */
  getRecentThreats(limit = 10) {
    return this.threatHistory.slice(0, limit);
  }

  /**
   * Update settings
   */
  async updateSettings(newSettings) {
    this.settings = { ...this.settings, ...newSettings };
    await this.saveSettings();
  }

  /**
   * Get current settings
   */
  getSettings() {
    return { ...this.settings };
  }

  /**
   * Get whitelist
   */
  getWhitelist() {
    return Array.from(this.whitelist);
  }
}

// Export singleton
export const threatDetector = new ThreatDetector();
export default threatDetector;
