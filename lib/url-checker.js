/**
 * URL Checker Module
 * Checks URLs against local blacklist and external APIs
 */

import { apiClient } from './api-client.js';

class URLChecker {
  constructor() {
    this.localBlacklist = new Set();
    this.suspiciousPatterns = [];
    this.initialized = false;
  }

  /**
   * Initialize the URL checker with blacklist data
   */
  async init() {
    if (this.initialized) return;

    try {
      // Load local blacklist
      const response = await fetch(chrome.runtime.getURL('data/blacklist.json'));
      const data = await response.json();

      // Load domains
      if (data.domains) {
        data.domains.forEach(domain => this.localBlacklist.add(domain.toLowerCase()));
      }

      // Load suspicious patterns
      if (data.patterns) {
        this.suspiciousPatterns = data.patterns.map(p => new RegExp(p, 'i'));
      }

      this.initialized = true;
      console.log(`URLChecker initialized with ${this.localBlacklist.size} blacklisted domains`);

    } catch (error) {
      console.error('Failed to load blacklist:', error);
      this.initialized = true; // Continue without local blacklist
    }
  }

  /**
   * Extract domain from URL
   */
  extractDomain(url) {
    try {
      const urlObj = new URL(url);
      return urlObj.hostname.toLowerCase();
    } catch {
      return null;
    }
  }

  /**
   * Check if URL matches suspicious patterns
   */
  matchesSuspiciousPatterns(url) {
    const matches = [];
    for (const pattern of this.suspiciousPatterns) {
      if (pattern.test(url)) {
        matches.push(pattern.source);
      }
    }
    return matches;
  }

  /**
   * Check URL against local blacklist
   */
  checkLocalBlacklist(url) {
    const domain = this.extractDomain(url);
    if (!domain) return { blacklisted: false };

    // Check exact domain match
    if (this.localBlacklist.has(domain)) {
      return { blacklisted: true, domain, reason: 'Domain in local blacklist' };
    }

    // Check parent domains (e.g., sub.malicious.com -> malicious.com)
    const parts = domain.split('.');
    for (let i = 1; i < parts.length - 1; i++) {
      const parentDomain = parts.slice(i).join('.');
      if (this.localBlacklist.has(parentDomain)) {
        return { blacklisted: true, domain: parentDomain, reason: 'Parent domain in local blacklist' };
      }
    }

    return { blacklisted: false };
  }

  /**
   * Check URL for suspicious characteristics
   */
  checkSuspiciousCharacteristics(url) {
    const warnings = [];

    try {
      const urlObj = new URL(url);

      // Check for IP address instead of domain
      const ipPattern = /^(\d{1,3}\.){3}\d{1,3}$/;
      if (ipPattern.test(urlObj.hostname)) {
        warnings.push({
          type: 'ip_address',
          message: 'URL uses IP address instead of domain name',
          severity: 'medium'
        });
      }

      // Check for suspicious TLDs
      const suspiciousTlds = ['.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top', '.work', '.click'];
      if (suspiciousTlds.some(tld => urlObj.hostname.endsWith(tld))) {
        warnings.push({
          type: 'suspicious_tld',
          message: 'URL uses a frequently abused top-level domain',
          severity: 'low'
        });
      }

      // Check for excessive subdomains
      const subdomainCount = urlObj.hostname.split('.').length - 2;
      if (subdomainCount > 3) {
        warnings.push({
          type: 'excessive_subdomains',
          message: 'URL has unusually many subdomains',
          severity: 'low'
        });
      }

      // Check for encoded characters in domain
      if (urlObj.hostname.includes('%') || urlObj.hostname.includes('xn--')) {
        warnings.push({
          type: 'encoded_domain',
          message: 'URL contains encoded or punycode characters (possible homograph attack)',
          severity: 'medium'
        });
      }

      // Check for data URLs
      if (url.startsWith('data:')) {
        warnings.push({
          type: 'data_url',
          message: 'Data URL detected - could contain malicious content',
          severity: 'high'
        });
      }

      // Check for javascript URLs
      if (url.toLowerCase().startsWith('javascript:')) {
        warnings.push({
          type: 'javascript_url',
          message: 'JavaScript URL detected - potential XSS attack',
          severity: 'high'
        });
      }

      // Check pattern matches
      const patternMatches = this.matchesSuspiciousPatterns(url);
      if (patternMatches.length > 0) {
        warnings.push({
          type: 'pattern_match',
          message: 'URL matches suspicious pattern',
          patterns: patternMatches,
          severity: 'high'
        });
      }

    } catch {
      // Invalid URL
      warnings.push({
        type: 'invalid_url',
        message: 'Invalid URL format',
        severity: 'medium'
      });
    }

    return warnings;
  }

  /**
   * Comprehensive URL check
   * @param {string} url - URL to check
   * @param {Object} options - Check options
   * @returns {Promise<{safe: boolean, threats: Array, warnings: Array}>}
   */
  async checkURL(url, options = {}) {
    await this.init();

    const result = {
      url,
      safe: true,
      threats: [],
      warnings: [],
      checks: {
        localBlacklist: null,
        safeBrowsing: null,
        virusTotal: null,
        characteristics: null
      }
    };

    // 1. Check local blacklist (fast, always run)
    const blacklistResult = this.checkLocalBlacklist(url);
    result.checks.localBlacklist = blacklistResult;
    if (blacklistResult.blacklisted) {
      result.safe = false;
      result.threats.push({
        source: 'local_blacklist',
        type: 'BLACKLISTED_DOMAIN',
        message: blacklistResult.reason,
        domain: blacklistResult.domain
      });
    }

    // 2. Check suspicious characteristics
    const characteristics = this.checkSuspiciousCharacteristics(url);
    result.checks.characteristics = characteristics;
    result.warnings.push(...characteristics);

    // High severity warnings make URL unsafe
    if (characteristics.some(w => w.severity === 'high')) {
      result.safe = false;
      characteristics.filter(w => w.severity === 'high').forEach(w => {
        result.threats.push({
          source: 'characteristics',
          type: w.type.toUpperCase(),
          message: w.message
        });
      });
    }

    // 3. Check Safe Browsing API (if enabled)
    if (options.useSafeBrowsing !== false) {
      const sbResult = await apiClient.checkSafeBrowsing(url);
      result.checks.safeBrowsing = sbResult;
      if (!sbResult.safe) {
        result.safe = false;
        sbResult.threats.forEach(t => {
          result.threats.push({
            source: 'safe_browsing',
            type: t.type,
            message: `Google Safe Browsing: ${t.type}`
          });
        });
      }
    }

    // 4. Check VirusTotal API (if enabled)
    if (options.useVirusTotal !== false) {
      const vtResult = await apiClient.checkVirusTotal(url);
      result.checks.virusTotal = vtResult;
      if (!vtResult.safe && vtResult.positives > 0) {
        result.safe = false;
        result.threats.push({
          source: 'virustotal',
          type: 'MALICIOUS_URL',
          message: `VirusTotal: ${vtResult.positives}/${vtResult.total} engines detected threats`,
          positives: vtResult.positives,
          total: vtResult.total
        });
      }
    }

    return result;
  }

  /**
   * Quick check using only local blacklist (for performance)
   */
  quickCheck(url) {
    const blacklist = this.checkLocalBlacklist(url);
    const characteristics = this.checkSuspiciousCharacteristics(url);
    const hasHighSeverity = characteristics.some(w => w.severity === 'high');

    return {
      safe: !blacklist.blacklisted && !hasHighSeverity,
      blacklisted: blacklist.blacklisted,
      hasWarnings: characteristics.length > 0
    };
  }
}

// Export singleton instance
export const urlChecker = new URLChecker();
export default urlChecker;
