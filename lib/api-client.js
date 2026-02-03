/**
 * API Client for external threat intelligence services
 * Supports Google Safe Browsing and VirusTotal APIs
 */

const API_CACHE_DURATION = 5 * 60 * 1000; // 5 minutes cache

class APIClient {
  constructor() {
    this.cache = new Map();
    this.rateLimits = {
      safeBrowsing: { requests: 0, resetTime: Date.now() + 60000, limit: 10000 },
      virusTotal: { requests: 0, resetTime: Date.now() + 60000, limit: 4 }
    };
  }

  /**
   * Get API keys from storage
   */
  async getApiKeys() {
    return new Promise((resolve) => {
      chrome.storage.sync.get(['safeBrowsingApiKey', 'virusTotalApiKey'], (result) => {
        resolve({
          safeBrowsing: result.safeBrowsingApiKey || '',
          virusTotal: result.virusTotalApiKey || ''
        });
      });
    });
  }

  /**
   * Check cache for URL result
   */
  getCached(key) {
    const cached = this.cache.get(key);
    if (cached && Date.now() - cached.timestamp < API_CACHE_DURATION) {
      return cached.result;
    }
    this.cache.delete(key);
    return null;
  }

  /**
   * Set cache for URL result
   */
  setCache(key, result) {
    this.cache.set(key, { result, timestamp: Date.now() });

    // Cleanup old entries if cache gets too large
    if (this.cache.size > 1000) {
      const oldestKey = this.cache.keys().next().value;
      this.cache.delete(oldestKey);
    }
  }

  /**
   * Check rate limit before making API call
   */
  checkRateLimit(service) {
    const limit = this.rateLimits[service];
    if (!limit) return true;

    if (Date.now() > limit.resetTime) {
      limit.requests = 0;
      limit.resetTime = Date.now() + 60000;
    }

    if (limit.requests >= limit.limit) {
      return false;
    }

    limit.requests++;
    return true;
  }

  /**
   * Check URL against Google Safe Browsing API
   * @param {string} url - URL to check
   * @returns {Promise<{safe: boolean, threats: Array}>}
   */
  async checkSafeBrowsing(url) {
    const cacheKey = `sb:${url}`;
    const cached = this.getCached(cacheKey);
    if (cached !== null) return cached;

    const keys = await this.getApiKeys();
    if (!keys.safeBrowsing) {
      return { safe: true, threats: [], error: 'No API key configured' };
    }

    if (!this.checkRateLimit('safeBrowsing')) {
      return { safe: true, threats: [], error: 'Rate limit exceeded' };
    }

    try {
      const response = await fetch(
        `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${keys.safeBrowsing}`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            client: {
              clientId: 'directmind-extension',
              clientVersion: '1.0.0'
            },
            threatInfo: {
              threatTypes: [
                'MALWARE',
                'SOCIAL_ENGINEERING',
                'UNWANTED_SOFTWARE',
                'POTENTIALLY_HARMFUL_APPLICATION'
              ],
              platformTypes: ['ANY_PLATFORM'],
              threatEntryTypes: ['URL'],
              threatEntries: [{ url }]
            }
          })
        }
      );

      if (!response.ok) {
        throw new Error(`Safe Browsing API error: ${response.status}`);
      }

      const data = await response.json();
      const threats = data.matches || [];
      const result = {
        safe: threats.length === 0,
        threats: threats.map(t => ({
          type: t.threatType,
          platform: t.platformType,
          url: t.threat?.url
        }))
      };

      this.setCache(cacheKey, result);
      return result;

    } catch (error) {
      console.error('Safe Browsing API error:', error);
      return { safe: true, threats: [], error: error.message };
    }
  }

  /**
   * Check URL against VirusTotal API
   * @param {string} url - URL to check
   * @returns {Promise<{safe: boolean, positives: number, total: number, scans: Object}>}
   */
  async checkVirusTotal(url) {
    const cacheKey = `vt:${url}`;
    const cached = this.getCached(cacheKey);
    if (cached !== null) return cached;

    const keys = await this.getApiKeys();
    if (!keys.virusTotal) {
      return { safe: true, positives: 0, total: 0, error: 'No API key configured' };
    }

    if (!this.checkRateLimit('virusTotal')) {
      return { safe: true, positives: 0, total: 0, error: 'Rate limit exceeded' };
    }

    try {
      // First, submit URL for scanning
      const urlId = btoa(url).replace(/=/g, '');

      const response = await fetch(
        `https://www.virustotal.com/api/v3/urls/${urlId}`,
        {
          headers: {
            'x-apikey': keys.virusTotal
          }
        }
      );

      if (response.status === 404) {
        // URL not in database, submit for scanning
        const submitResponse = await fetch(
          'https://www.virustotal.com/api/v3/urls',
          {
            method: 'POST',
            headers: {
              'x-apikey': keys.virusTotal,
              'Content-Type': 'application/x-www-form-urlencoded'
            },
            body: `url=${encodeURIComponent(url)}`
          }
        );

        if (!submitResponse.ok) {
          throw new Error(`VirusTotal submit error: ${submitResponse.status}`);
        }

        // Return pending status
        return { safe: true, positives: 0, total: 0, pending: true };
      }

      if (!response.ok) {
        throw new Error(`VirusTotal API error: ${response.status}`);
      }

      const data = await response.json();
      const stats = data.data?.attributes?.last_analysis_stats || {};
      const positives = (stats.malicious || 0) + (stats.suspicious || 0);
      const total = Object.values(stats).reduce((a, b) => a + b, 0);

      const result = {
        safe: positives === 0,
        positives,
        total,
        categories: data.data?.attributes?.categories || {},
        reputation: data.data?.attributes?.reputation || 0
      };

      this.setCache(cacheKey, result);
      return result;

    } catch (error) {
      console.error('VirusTotal API error:', error);
      return { safe: true, positives: 0, total: 0, error: error.message };
    }
  }

  /**
   * Check file hash against VirusTotal
   * @param {string} hash - SHA256 hash of the file
   * @returns {Promise<{safe: boolean, positives: number, total: number}>}
   */
  async checkFileHash(hash) {
    const cacheKey = `vt-file:${hash}`;
    const cached = this.getCached(cacheKey);
    if (cached !== null) return cached;

    const keys = await this.getApiKeys();
    if (!keys.virusTotal) {
      return { safe: true, positives: 0, total: 0, error: 'No API key configured' };
    }

    if (!this.checkRateLimit('virusTotal')) {
      return { safe: true, positives: 0, total: 0, error: 'Rate limit exceeded' };
    }

    try {
      const response = await fetch(
        `https://www.virustotal.com/api/v3/files/${hash}`,
        {
          headers: {
            'x-apikey': keys.virusTotal
          }
        }
      );

      if (response.status === 404) {
        return { safe: true, positives: 0, total: 0, notFound: true };
      }

      if (!response.ok) {
        throw new Error(`VirusTotal API error: ${response.status}`);
      }

      const data = await response.json();
      const stats = data.data?.attributes?.last_analysis_stats || {};
      const positives = (stats.malicious || 0) + (stats.suspicious || 0);
      const total = Object.values(stats).reduce((a, b) => a + b, 0);

      const result = {
        safe: positives === 0,
        positives,
        total,
        name: data.data?.attributes?.meaningful_name || 'Unknown',
        type: data.data?.attributes?.type_description || 'Unknown'
      };

      this.setCache(cacheKey, result);
      return result;

    } catch (error) {
      console.error('VirusTotal file API error:', error);
      return { safe: true, positives: 0, total: 0, error: error.message };
    }
  }

  /**
   * Clear all cached results
   */
  clearCache() {
    this.cache.clear();
  }
}

// Export singleton instance
export const apiClient = new APIClient();
export default apiClient;
