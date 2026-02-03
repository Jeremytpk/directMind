/**
 * File Scanner Module
 * Monitors and scans downloaded files for threats
 */

import { apiClient } from './api-client.js';

class FileScanner {
  constructor() {
    this.pendingScans = new Map();
    this.scanHistory = [];
    this.suspiciousExtensions = new Set([
      // Executables
      '.exe', '.msi', '.dll', '.scr', '.bat', '.cmd', '.com', '.pif',
      // Scripts
      '.js', '.vbs', '.vbe', '.jse', '.ws', '.wsf', '.wsc', '.wsh', '.ps1', '.psm1',
      // Documents with macros
      '.docm', '.xlsm', '.pptm', '.dotm', '.xltm', '.potm',
      // Archives (can contain malware)
      '.zip', '.rar', '.7z', '.tar', '.gz',
      // Other risky
      '.jar', '.iso', '.img', '.hta', '.lnk', '.reg'
    ]);

    this.dangerousExtensions = new Set([
      '.exe', '.msi', '.scr', '.bat', '.cmd', '.ps1', '.vbs', '.hta', '.pif', '.com'
    ]);
  }

  /**
   * Analyze a download item
   * @param {chrome.downloads.DownloadItem} downloadItem
   * @returns {Promise<{safe: boolean, risk: string, threats: Array}>}
   */
  async analyzeDownload(downloadItem) {
    const result = {
      id: downloadItem.id,
      filename: downloadItem.filename,
      url: downloadItem.url,
      safe: true,
      risk: 'low',
      threats: [],
      warnings: []
    };

    // 1. Check file extension
    const extension = this.getExtension(downloadItem.filename);
    const extensionRisk = this.checkExtension(extension);
    if (extensionRisk.risky) {
      result.warnings.push({
        type: 'RISKY_EXTENSION',
        message: extensionRisk.message,
        extension
      });
      if (extensionRisk.dangerous) {
        result.risk = 'high';
      } else {
        result.risk = 'medium';
      }
    }

    // 2. Check download URL
    const urlAnalysis = this.analyzeDownloadUrl(downloadItem.url);
    result.warnings.push(...urlAnalysis.warnings);
    if (urlAnalysis.dangerous) {
      result.risk = 'high';
    }

    // 3. Check file size (very small executables are suspicious)
    if (downloadItem.fileSize && this.dangerousExtensions.has(extension)) {
      if (downloadItem.fileSize < 10000) { // Less than 10KB
        result.warnings.push({
          type: 'SUSPICIOUS_SIZE',
          message: 'Executable file is unusually small',
          size: downloadItem.fileSize
        });
      }
    }

    // 4. Check MIME type mismatch
    if (downloadItem.mime) {
      const mimeMismatch = this.checkMimeMismatch(downloadItem.mime, extension);
      if (mimeMismatch) {
        result.warnings.push({
          type: 'MIME_MISMATCH',
          message: 'File extension does not match content type',
          mime: downloadItem.mime,
          extension
        });
        result.risk = 'high';
      }
    }

    // Determine if safe based on risk level
    result.safe = result.risk === 'low';

    return result;
  }

  /**
   * Scan file hash against VirusTotal
   * @param {string} hash - SHA256 hash
   * @param {number} downloadId - Download ID
   * @returns {Promise<{safe: boolean, result: Object}>}
   */
  async scanFileHash(hash, downloadId) {
    this.pendingScans.set(downloadId, { hash, status: 'scanning', startTime: Date.now() });

    try {
      const result = await apiClient.checkFileHash(hash);

      const scanResult = {
        downloadId,
        hash,
        safe: result.safe,
        positives: result.positives || 0,
        total: result.total || 0,
        name: result.name,
        type: result.type,
        scannedAt: Date.now()
      };

      this.pendingScans.delete(downloadId);
      this.scanHistory.unshift(scanResult);

      // Keep history limited
      if (this.scanHistory.length > 100) {
        this.scanHistory.pop();
      }

      return scanResult;

    } catch (error) {
      console.error('File scan error:', error);
      this.pendingScans.delete(downloadId);
      return {
        downloadId,
        hash,
        safe: true,
        error: error.message
      };
    }
  }

  /**
   * Get file extension
   */
  getExtension(filename) {
    if (!filename) return '';
    const match = filename.match(/\.[^.]+$/);
    return match ? match[0].toLowerCase() : '';
  }

  /**
   * Check if extension is risky
   */
  checkExtension(extension) {
    if (!extension) return { risky: false };

    if (this.dangerousExtensions.has(extension)) {
      return {
        risky: true,
        dangerous: true,
        message: `Dangerous file type: ${extension} files can execute code on your computer`
      };
    }

    if (this.suspiciousExtensions.has(extension)) {
      return {
        risky: true,
        dangerous: false,
        message: `Potentially risky file type: ${extension}`
      };
    }

    return { risky: false };
  }

  /**
   * Analyze download URL for threats
   */
  analyzeDownloadUrl(url) {
    const result = {
      warnings: [],
      dangerous: false
    };

    if (!url) return result;

    try {
      const urlObj = new URL(url);

      // Check for HTTP (not HTTPS)
      if (urlObj.protocol === 'http:') {
        result.warnings.push({
          type: 'INSECURE_DOWNLOAD',
          message: 'File downloaded over insecure HTTP connection'
        });
      }

      // Check for IP address
      const ipPattern = /^(\d{1,3}\.){3}\d{1,3}$/;
      if (ipPattern.test(urlObj.hostname)) {
        result.warnings.push({
          type: 'IP_ADDRESS_DOWNLOAD',
          message: 'File downloaded from IP address instead of domain'
        });
        result.dangerous = true;
      }

      // Check for suspicious TLDs
      const suspiciousTlds = ['.tk', '.ml', '.ga', '.cf', '.gq'];
      if (suspiciousTlds.some(tld => urlObj.hostname.endsWith(tld))) {
        result.warnings.push({
          type: 'SUSPICIOUS_DOMAIN',
          message: 'File downloaded from suspicious domain'
        });
        result.dangerous = true;
      }

      // Check for data URLs
      if (url.startsWith('data:')) {
        result.warnings.push({
          type: 'DATA_URL_DOWNLOAD',
          message: 'File generated from data URL'
        });
      }

      // Check for blob URLs
      if (url.startsWith('blob:')) {
        result.warnings.push({
          type: 'BLOB_URL_DOWNLOAD',
          message: 'File generated dynamically in browser'
        });
      }

    } catch (e) {
      // Invalid URL
    }

    return result;
  }

  /**
   * Check for MIME type and extension mismatch
   */
  checkMimeMismatch(mime, extension) {
    const mimeToExtensions = {
      'application/x-msdownload': ['.exe', '.dll'],
      'application/x-msdos-program': ['.exe', '.com', '.bat'],
      'application/javascript': ['.js'],
      'text/javascript': ['.js'],
      'application/pdf': ['.pdf'],
      'application/zip': ['.zip'],
      'application/x-rar-compressed': ['.rar'],
      'image/jpeg': ['.jpg', '.jpeg'],
      'image/png': ['.png'],
      'image/gif': ['.gif']
    };

    const expectedExtensions = mimeToExtensions[mime];
    if (expectedExtensions && !expectedExtensions.includes(extension)) {
      // Check if it's a dangerous mismatch (executable hiding as something else)
      const executableMimes = [
        'application/x-msdownload',
        'application/x-msdos-program'
      ];
      if (executableMimes.includes(mime)) {
        return true; // Dangerous mismatch
      }
    }

    return false;
  }

  /**
   * Get pending scans
   */
  getPendingScans() {
    return Array.from(this.pendingScans.entries()).map(([id, data]) => ({
      downloadId: id,
      ...data
    }));
  }

  /**
   * Get scan history
   */
  getScanHistory() {
    return this.scanHistory;
  }

  /**
   * Calculate file hash (requires reading the file)
   * Note: This is limited in Chrome extensions due to security restrictions
   */
  async calculateHash(file) {
    try {
      const buffer = await file.arrayBuffer();
      const hashBuffer = await crypto.subtle.digest('SHA-256', buffer);
      const hashArray = Array.from(new Uint8Array(hashBuffer));
      return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
    } catch (error) {
      console.error('Hash calculation error:', error);
      return null;
    }
  }
}

// Export singleton
export const fileScanner = new FileScanner();
export default fileScanner;
