/**
 * Example: How to use Multi-CDN Media Service
 * Shows both budget-conscious and performance modes
 */

import { MultiCDNMediaService } from '../services/multi-cdn-media-service';

// ============================================
// CONFIGURATION EXAMPLES
// ============================================

/**
 * Budget Mode Configuration (Your current setup)
 * - Stores to both CDNs for redundancy
 * - Uses Cloudflare by default (free egress)
 * - No racing to save bandwidth costs
 */
const BUDGET_CONFIG = {
  cloudflare: {
    enabled: true,
    bucket: env.R2_BUCKET,
    publicUrl: 'https://pub-xxxxx.r2.dev',
    customDomain: 'https://cdn.yourdomain.com' // Optional custom domain
  },
  bunny: {
    enabled: true,
    apiKey: env.BUNNY_API_KEY,
    storageZone: 'your-storage-zone',
    pullZone: 'your-pull-zone',
    storageUrl: 'https://storage.bunnycdn.com',
    cdnUrl: 'https://yourzone.b-cdn.net'
  },
  raceMode: false, // DISABLED to save bandwidth costs
  fallbackMode: 'cloudflare' as const // Use Cloudflare by default (free egress)
};

/**
 * Performance Mode Configuration (When you have budget)
 * - Races both CDNs for fastest response
 * - Caches performance results
 * - Costs more due to duplicate requests
 */
const PERFORMANCE_CONFIG = {
  ...BUDGET_CONFIG,
  raceMode: true, // ENABLED for best performance
  fallbackMode: 'bunny' as const // Bunny is often faster globally
};

/**
 * Cloudflare-Only Mode (Ultra budget)
 * - Only uses Cloudflare R2
 * - Zero egress costs
 */
const CLOUDFLARE_ONLY_CONFIG = {
  cloudflare: BUDGET_CONFIG.cloudflare,
  bunny: {
    ...BUDGET_CONFIG.bunny,
    enabled: false // Disabled to save costs
  },
  raceMode: false,
  fallbackMode: 'cloudflare' as const
};

// ============================================
// USAGE EXAMPLES
// ============================================

export class MediaHandler {
  private cdnService: MultiCDNMediaService;

  constructor() {
    // Start with budget mode
    this.cdnService = new MultiCDNMediaService(BUDGET_CONFIG);
  }

  /**
   * Upload media to both CDNs
   */
  async uploadImage(file: File): Promise<any> {
    const key = `images/${Date.now()}_${file.name}`;
    
    const result = await this.cdnService.uploadMedia(file, key, {
      contentType: file.type,
      metadata: {
        uploadedBy: 'user123',
        originalName: file.name
      }
    });

    // Store both URLs in your database
    const dbRecord = {
      id: result.id,
      cloudflareUrl: result.cloudflareUrl, // Primary (free egress)
      bunnyUrl: result.bunnyUrl,           // Backup/performance
      primaryUrl: result.primaryUrl,        // The one to use by default
      size: result.size,
      contentType: result.contentType,
      cdnStatus: result.cdnStatus,
      uploadedAt: result.uploadedAt
    };

    // Save to your database (D1 + ScyllaDB)
    await this.saveToDatabase(dbRecord);

    return dbRecord;
  }

  /**
   * Get media URL - intelligently picks CDN based on config
   */
  async getMediaUrl(mediaId: string): Promise<string> {
    // Get URLs from your database
    const dbRecord = await this.getFromDatabase(mediaId);
    
    const result = await this.cdnService.getMediaUrl(mediaId, {
      cloudflareUrl: dbRecord.cloudflareUrl,
      bunnyUrl: dbRecord.bunnyUrl
    });

    console.log(`📍 Serving from ${result.cdn}: ${result.url}`);
    
    return result.url;
  }

  /**
   * Dynamic mode switching based on traffic/budget
   */
  async adjustPerformanceMode(highTraffic: boolean): Promise<void> {
    if (highTraffic && this.hasBudget()) {
      // Enable race mode during peak hours
      console.log('🚀 Switching to performance mode');
      this.cdnService.updateConfig({
        raceMode: true,
        fallbackMode: 'bunny' // Bunny often faster globally
      });
    } else {
      // Use budget mode during low traffic
      console.log('💰 Switching to budget mode');
      this.cdnService.updateConfig({
        raceMode: false,
        fallbackMode: 'cloudflare' // Free egress
      });
    }
  }

  /**
   * Example: Serve media with automatic CDN selection
   */
  async serveMedia(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const mediaId = url.pathname.split('/').pop();

    if (!mediaId) {
      return new Response('Media not found', { status: 404 });
    }

    try {
      // Get the optimal URL
      const mediaUrl = await this.getMediaUrl(mediaId);
      
      // Option 1: Redirect to CDN
      return Response.redirect(mediaUrl, 302);
      
      // Option 2: Proxy the content (costs more)
      // const mediaResponse = await fetch(mediaUrl);
      // return new Response(mediaResponse.body, {
      //   headers: mediaResponse.headers
      // });
    } catch (error) {
      console.error('Failed to serve media:', error);
      return new Response('Media unavailable', { status: 503 });
    }
  }

  /**
   * Delete media from all CDNs
   */
  async deleteMedia(mediaId: string): Promise<void> {
    await this.cdnService.deleteMedia(mediaId);
    await this.deleteFromDatabase(mediaId);
    console.log(`🗑️ Deleted ${mediaId} from all CDNs`);
  }

  /**
   * Get CDN performance metrics
   */
  getMetrics(): any {
    return this.cdnService.getMetrics();
  }

  // Database helpers (implement with your actual DB)
  private async saveToDatabase(record: any): Promise<void> {
    // Save to D1 and ScyllaDB
    console.log('💾 Saving to database:', record);
  }

  private async getFromDatabase(mediaId: string): Promise<any> {
    // Get from your database
    return {
      id: mediaId,
      cloudflareUrl: `https://cdn.yourdomain.com/${mediaId}`,
      bunnyUrl: `https://yourzone.b-cdn.net/${mediaId}`
    };
  }

  private async deleteFromDatabase(mediaId: string): Promise<void> {
    // Delete from your database
    console.log(`🗑️ Deleting ${mediaId} from database`);
  }

  private hasBudget(): boolean {
    // Check if you have budget for performance mode
    // Could check monthly bandwidth usage, costs, etc.
    return false; // Default to budget mode
  }
}

// ============================================
// CLOUDFLARE WORKER EXAMPLE
// ============================================

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    
    // Initialize CDN service with environment config
    const cdnService = new MultiCDNMediaService({
      cloudflare: {
        enabled: env.CLOUDFLARE_ENABLED !== 'false',
        bucket: env.R2_BUCKET,
        publicUrl: env.R2_PUBLIC_URL,
        customDomain: env.CDN_DOMAIN
      },
      bunny: {
        enabled: env.BUNNY_ENABLED === 'true',
        apiKey: env.BUNNY_API_KEY,
        storageZone: env.BUNNY_STORAGE_ZONE,
        pullZone: env.BUNNY_PULL_ZONE,
        storageUrl: 'https://storage.bunnycdn.com',
        cdnUrl: env.BUNNY_CDN_URL
      },
      raceMode: env.CDN_RACE_MODE === 'true', // Default: false (budget mode)
      fallbackMode: (env.CDN_FALLBACK || 'cloudflare') as any
    });

    const handler = new MediaHandler();

    // Handle different endpoints
    switch (url.pathname) {
      case '/upload':
        // Handle file upload
        const formData = await request.formData();
        const file = formData.get('file') as File;
        const result = await handler.uploadImage(file);
        return Response.json(result);

      case '/media':
        // Serve media with intelligent CDN selection
        return handler.serveMedia(request);

      case '/metrics':
        // Get CDN performance metrics
        return Response.json(handler.getMetrics());

      case '/toggle-performance':
        // Toggle between budget and performance modes
        const { mode } = await request.json();
        await handler.adjustPerformanceMode(mode === 'performance');
        return Response.json({ success: true, mode });

      default:
        return new Response('Not Found', { status: 404 });
    }
  }
};

// ============================================
// COST ANALYSIS
// ============================================

/**
 * BUDGET MODE (raceMode: false):
 * - Cloudflare R2: $0.015/GB stored, $0 egress
 * - BunnyCDN: $0.005-0.01/GB stored, $0.01-0.03/GB egress
 * - Total: ~$0.02/GB/month storage only
 * 
 * PERFORMANCE MODE (raceMode: true):
 * - Same storage costs
 * - Additional BunnyCDN egress when racing
 * - ~2x bandwidth costs for HEAD/Range requests
 * - Total: ~$0.02/GB storage + bandwidth costs
 * 
 * RECOMMENDATIONS:
 * 1. Start with BUDGET_CONFIG
 * 2. Store to both CDNs for redundancy
 * 3. Serve from Cloudflare by default (free egress)
 * 4. Enable race mode only for:
 *    - Premium users
 *    - Critical content
 *    - High-traffic periods
 *    - When you have budget
 * 
 * FUTURE OPTIMIZATIONS:
 * - Use Cloudflare Analytics to track actual performance
 * - Implement geographic routing (Bunny for Asia, CF for US)
 * - Add more CDNs (Fastly, CloudFront, etc.)
 * - Implement smart caching strategies
 */