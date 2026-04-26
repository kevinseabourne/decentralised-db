/**
 * Audio Storage Manager
 * Handles storage, retrieval, and playback of audio files in the local database
 * Supports all major audio formats with metadata extraction
 */

import { compressionEngine } from '../compression/compression-engine';
import { encryptionEngine } from '../encryption/encryption-engine';

export interface AudioMetadata {
  // File info
  id: string;
  fileName: string;
  fileSize: number;
  mimeType: string;
  format: 'mp3' | 'wav' | 'flac' | 'ogg' | 'opus' | 'm4a' | 'aac' | 'webm' | 'unknown';
  
  // Audio properties
  duration?: number; // in seconds
  bitrate?: number; // in kbps
  sampleRate?: number; // in Hz
  channels?: number; // 1 = mono, 2 = stereo
  codec?: string;
  
  // Metadata tags
  title?: string;
  artist?: string;
  album?: string;
  year?: number;
  genre?: string;
  trackNumber?: number;
  albumArt?: Uint8Array; // Embedded album art
  
  // Storage info
  storedAt: number; // timestamp
  storageSize: number; // Size after compression/encryption
  compressed: boolean;
  encrypted: boolean;
  compressionRatio?: number;
  
  // Playback info
  lastPlayed?: number;
  playCount: number;
  bookmarks?: number[]; // Timestamps for bookmarks
  
  // Additional info
  waveform?: number[]; // Pre-calculated waveform data for visualization
  tags?: string[]; // User-defined tags
}

interface StoredAudioFile {
  metadata: AudioMetadata;
  data: Uint8Array; // The actual audio data (possibly compressed/encrypted)
  chunks?: Map<number, Uint8Array>; // For chunked storage of large files
}

/**
 * Audio format detector
 */
class AudioFormatDetector {
  static detect(data: Uint8Array): AudioMetadata['format'] {
    if (data.length < 12) return 'unknown';
    
    // MP3 - ID3 tag or MPEG sync
    if ((data[0] === 0x49 && data[1] === 0x44 && data[2] === 0x33) ||
        (data[0] === 0xFF && (data[1] & 0xE0) === 0xE0)) {
      return 'mp3';
    }
    
    // WAV - RIFF header
    if (data[0] === 0x52 && data[1] === 0x49 && data[2] === 0x46 && data[3] === 0x46 &&
        data[8] === 0x57 && data[9] === 0x41 && data[10] === 0x56 && data[11] === 0x45) {
      return 'wav';
    }
    
    // FLAC
    if (data[0] === 0x66 && data[1] === 0x4C && data[2] === 0x61 && data[3] === 0x43) {
      return 'flac';
    }
    
    // OGG
    if (data[0] === 0x4F && data[1] === 0x67 && data[2] === 0x67 && data[3] === 0x53) {
      // Check for Opus
      if (data.length > 36 && 
          data[28] === 0x4F && data[29] === 0x70 && data[30] === 0x75 && data[31] === 0x73) {
        return 'opus';
      }
      return 'ogg';
    }
    
    // M4A/AAC
    if (data.length > 11 &&
        data[4] === 0x66 && data[5] === 0x74 && data[6] === 0x79 && data[7] === 0x70) {
      return 'm4a';
    }
    
    // WebM
    if (data[0] === 0x1A && data[1] === 0x45 && data[2] === 0xDF && data[3] === 0xA3) {
      return 'webm';
    }
    
    return 'unknown';
  }
  
  static getMimeType(format: AudioMetadata['format']): string {
    const mimeTypes: Record<AudioMetadata['format'], string> = {
      'mp3': 'audio/mpeg',
      'wav': 'audio/wav',
      'flac': 'audio/flac',
      'ogg': 'audio/ogg',
      'opus': 'audio/opus',
      'm4a': 'audio/mp4',
      'aac': 'audio/aac',
      'webm': 'audio/webm',
      'unknown': 'application/octet-stream'
    };
    return mimeTypes[format];
  }
}

/**
 * WAV file parser for metadata extraction
 */
class WAVParser {
  static parse(data: Uint8Array): Partial<AudioMetadata> {
    if (data.length < 44) return {};
    
    const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
    
    try {
      // Parse WAV header
      const channels = view.getUint16(22, true);
      const sampleRate = view.getUint32(24, true);
      const byteRate = view.getUint32(28, true);
      const bitsPerSample = view.getUint16(34, true);
      
      // Find data chunk to calculate duration
      let dataSize = 0;
      let offset = 36;
      
      while (offset < data.length - 8) {
        const chunkId = String.fromCharCode(data[offset], data[offset+1], data[offset+2], data[offset+3]);
        const chunkSize = view.getUint32(offset + 4, true);
        
        if (chunkId === 'data') {
          dataSize = chunkSize;
          break;
        }
        
        offset += 8 + chunkSize;
      }
      
      const duration = dataSize / byteRate;
      const bitrate = Math.floor(byteRate * 8 / 1000);
      
      return {
        channels,
        sampleRate,
        bitrate,
        duration,
        codec: 'PCM'
      };
    } catch {
      return {};
    }
  }
}

/**
 * Audio waveform generator for visualization
 */
class WaveformGenerator {
  static async generate(audioData: Uint8Array, samples: number = 100): Promise<number[]> {
    // For a real implementation, you would decode the audio and generate actual waveform
    // For now, generate a simple representation
    const waveform: number[] = [];
    const chunkSize = Math.floor(audioData.length / samples);
    
    for (let i = 0; i < samples; i++) {
      const start = i * chunkSize;
      const end = Math.min(start + chunkSize, audioData.length);
      
      // Calculate average amplitude in this chunk
      let sum = 0;
      for (let j = start; j < end && j < audioData.length; j++) {
        sum += Math.abs(audioData[j] - 128);
      }
      
      const avg = sum / (end - start);
      waveform.push(avg / 128); // Normalize to 0-1
    }
    
    return waveform;
  }
}

/**
 * Main Audio Storage Manager
 */
export class AudioStorageManager {
  private storage = new Map<string, StoredAudioFile>();
  private storageAdapter: any; // Will be OPFS or SQLite adapter
  private maxChunkSize = 1024 * 1024; // 1MB chunks for large files
  
  constructor(storageAdapter?: any) {
    this.storageAdapter = storageAdapter;
  }
  
  /**
   * Store an audio file in the local database
   */
  async storeAudio(
    file: File | Uint8Array,
    customMetadata?: Partial<AudioMetadata>
  ): Promise<AudioMetadata> {
    console.log('🎵 Storing audio file...');
    
    // Convert File to Uint8Array if needed
    let audioData: Uint8Array;
    let fileName: string;
    
    if (file instanceof File) {
      fileName = file.name;
      const buffer = await file.arrayBuffer();
      audioData = new Uint8Array(buffer);
    } else {
      audioData = file;
      fileName = customMetadata?.fileName || 'audio_' + Date.now();
    }
    
    // Detect format
    const format = AudioFormatDetector.detect(audioData);
    const mimeType = AudioFormatDetector.getMimeType(format);
    
    // Generate unique ID
    const id = this.generateId(fileName);
    
    // Extract metadata based on format
    let extractedMetadata: Partial<AudioMetadata> = {};
    if (format === 'wav') {
      extractedMetadata = WAVParser.parse(audioData);
    }
    
    // Generate waveform for visualization
    const waveform = await WaveformGenerator.generate(audioData, 100);
    
    // Analyze for compression
    const compressionAnalysis = await compressionEngine.analyzeData(audioData);
    console.log(`  Format: ${format}`);
    console.log(`  Size: ${this.formatBytes(audioData.length)}`);
    console.log(`  Should compress: ${compressionAnalysis.recommendedAlgorithm !== 'none'}`);
    
    // Compress if beneficial (mainly for WAV files)
    let processedData = audioData;
    let compressed = false;
    let compressionRatio = 0;
    
    if (compressionAnalysis.recommendedAlgorithm !== 'none') {
      const compressionResult = await compressionEngine.compress(audioData);
      if (compressionResult.compressionRatio > 0.1) {
        processedData = compressionResult.data;
        compressed = true;
        compressionRatio = compressionResult.compressionRatio;
        console.log(`  ✓ Compressed: ${this.formatBytes(audioData.length)} → ${this.formatBytes(processedData.length)}`);
      }
    }
    
    // Encrypt for privacy
    const encrypted = await encryptionEngine.encrypt(processedData, undefined, {
      compressed,
      fileType: 'audio'
    });
    
    console.log(`  ✓ Encrypted: ${this.formatBytes(encrypted.data.length)}`);
    
    // Create complete metadata
    const metadata: AudioMetadata = {
      id,
      fileName,
      fileSize: audioData.length,
      mimeType,
      format,
      storedAt: Date.now(),
      storageSize: encrypted.data.length,
      compressed,
      encrypted: true,
      compressionRatio,
      playCount: 0,
      waveform,
      ...extractedMetadata,
      ...customMetadata
    };
    
    // Store in local database
    if (audioData.length > 5 * 1024 * 1024) {
      // For large files, use chunked storage
      await this.storeChunked(id, encrypted.data, metadata);
    } else {
      // For smaller files, store as single entity
      await this.storeSingle(id, encrypted.data, metadata);
    }
    
    console.log(`  ✓ Stored in database: ${id}`);
    
    return metadata;
  }
  
  /**
   * Retrieve an audio file from storage
   */
  async retrieveAudio(id: string): Promise<{ metadata: AudioMetadata; data: Uint8Array } | null> {
    const stored = this.storage.get(id);
    if (!stored) {
      console.log(`Audio file ${id} not found`);
      return null;
    }
    
    console.log(`🎵 Retrieving audio: ${stored.metadata.fileName}`);
    
    // Retrieve data (handle chunked storage)
    let encryptedData: Uint8Array;
    
    if (stored.chunks && stored.chunks.size > 0) {
      // Reassemble chunks
      const chunks = Array.from(stored.chunks.values());
      const totalSize = chunks.reduce((sum, chunk) => sum + chunk.length, 0);
      encryptedData = new Uint8Array(totalSize);
      
      let offset = 0;
      for (const chunk of chunks) {
        encryptedData.set(chunk, offset);
        offset += chunk.length;
      }
    } else {
      encryptedData = stored.data;
    }
    
    // Decrypt
    const decrypted = await encryptionEngine.decrypt({
      algorithm: 'AES-GCM',
      iv: new Uint8Array(12), // Would be stored with data in production
      salt: new Uint8Array(16),
      data: encryptedData,
      timestamp: stored.metadata.storedAt
    });
    
    // Decompress if needed
    let audioData = decrypted;
    if (stored.metadata.compressed) {
      audioData = await compressionEngine.decompress({
        algorithm: stored.metadata.format === 'wav' ? 'deflate' : 'none',
        originalSize: stored.metadata.fileSize,
        compressedSize: decrypted.length,
        compressionRatio: stored.metadata.compressionRatio || 0,
        compressionTime: 0,
        data: decrypted
      });
    }
    
    // Update playback metadata
    stored.metadata.lastPlayed = Date.now();
    stored.metadata.playCount++;
    
    console.log(`  ✓ Retrieved: ${this.formatBytes(audioData.length)}`);
    
    return {
      metadata: stored.metadata,
      data: audioData
    };
  }
  
  /**
   * Create a playable URL for an audio file
   */
  async createPlayableURL(id: string): Promise<string | null> {
    const audio = await this.retrieveAudio(id);
    if (!audio) return null;
    
    // Create blob URL for playback
    const blob = new Blob([audio.data], { type: audio.metadata.mimeType });
    const url = URL.createObjectURL(blob);
    
    console.log(`  ✓ Created playable URL for: ${audio.metadata.fileName}`);
    
    return url;
  }
  
  /**
   * Stream audio for progressive playback (for large files)
   */
  async *streamAudio(id: string, chunkSize: number = 64 * 1024): AsyncGenerator<Uint8Array> {
    const stored = this.storage.get(id);
    if (!stored) return;
    
    if (stored.chunks && stored.chunks.size > 0) {
      // Stream chunks directly
      for (const [index, chunk] of stored.chunks) {
        // Decrypt chunk
        const decrypted = await encryptionEngine.decrypt({
          algorithm: 'AES-GCM',
          iv: new Uint8Array(12),
          salt: new Uint8Array(16),
          data: chunk,
          timestamp: stored.metadata.storedAt
        });
        
        yield decrypted;
      }
    } else {
      // Stream from single file
      const audio = await this.retrieveAudio(id);
      if (!audio) return;
      
      // Yield in chunks
      for (let i = 0; i < audio.data.length; i += chunkSize) {
        yield audio.data.slice(i, Math.min(i + chunkSize, audio.data.length));
      }
    }
  }
  
  /**
   * List all stored audio files
   */
  async listAudioFiles(): Promise<AudioMetadata[]> {
    return Array.from(this.storage.values()).map(stored => stored.metadata);
  }
  
  /**
   * Search audio files by metadata
   */
  async searchAudio(query: {
    artist?: string;
    album?: string;
    title?: string;
    genre?: string;
    format?: AudioMetadata['format'];
    tags?: string[];
  }): Promise<AudioMetadata[]> {
    const results: AudioMetadata[] = [];
    
    for (const stored of this.storage.values()) {
      const metadata = stored.metadata;
      let matches = true;
      
      if (query.artist && metadata.artist?.toLowerCase() !== query.artist.toLowerCase()) {
        matches = false;
      }
      if (query.album && metadata.album?.toLowerCase() !== query.album.toLowerCase()) {
        matches = false;
      }
      if (query.title && !metadata.title?.toLowerCase().includes(query.title.toLowerCase())) {
        matches = false;
      }
      if (query.genre && metadata.genre?.toLowerCase() !== query.genre.toLowerCase()) {
        matches = false;
      }
      if (query.format && metadata.format !== query.format) {
        matches = false;
      }
      if (query.tags && query.tags.length > 0) {
        const hasAllTags = query.tags.every(tag => 
          metadata.tags?.includes(tag)
        );
        if (!hasAllTags) matches = false;
      }
      
      if (matches) {
        results.push(metadata);
      }
    }
    
    return results;
  }
  
  /**
   * Delete an audio file
   */
  async deleteAudio(id: string): Promise<boolean> {
    const stored = this.storage.get(id);
    if (!stored) return false;
    
    // Clear chunks if any
    if (stored.chunks) {
      stored.chunks.clear();
    }
    
    // Remove from storage
    this.storage.delete(id);
    
    console.log(`  ✓ Deleted audio: ${stored.metadata.fileName}`);
    
    return true;
  }
  
  /**
   * Get storage statistics
   */
  getStorageStats(): {
    totalFiles: number;
    totalSize: number;
    totalStorageSize: number;
    byFormat: Record<string, { count: number; size: number }>;
    averageCompressionRatio: number;
  } {
    const stats = {
      totalFiles: 0,
      totalSize: 0,
      totalStorageSize: 0,
      byFormat: {} as Record<string, { count: number; size: number }>,
      averageCompressionRatio: 0
    };
    
    let totalCompressionRatio = 0;
    let compressedCount = 0;
    
    for (const stored of this.storage.values()) {
      const metadata = stored.metadata;
      
      stats.totalFiles++;
      stats.totalSize += metadata.fileSize;
      stats.totalStorageSize += metadata.storageSize;
      
      if (!stats.byFormat[metadata.format]) {
        stats.byFormat[metadata.format] = { count: 0, size: 0 };
      }
      stats.byFormat[metadata.format].count++;
      stats.byFormat[metadata.format].size += metadata.fileSize;
      
      if (metadata.compressed && metadata.compressionRatio) {
        totalCompressionRatio += metadata.compressionRatio;
        compressedCount++;
      }
    }
    
    if (compressedCount > 0) {
      stats.averageCompressionRatio = totalCompressionRatio / compressedCount;
    }
    
    return stats;
  }
  
  /**
   * Private helper methods
   */
  private async storeSingle(id: string, data: Uint8Array, metadata: AudioMetadata): Promise<void> {
    this.storage.set(id, {
      metadata,
      data
    });
    
    // If storage adapter is available, persist to database
    if (this.storageAdapter) {
      await this.storageAdapter.write(`audio_${id}`, data, metadata);
    }
  }
  
  private async storeChunked(id: string, data: Uint8Array, metadata: AudioMetadata): Promise<void> {
    const chunks = new Map<number, Uint8Array>();
    
    for (let i = 0, chunkIndex = 0; i < data.length; i += this.maxChunkSize, chunkIndex++) {
      const chunk = data.slice(i, Math.min(i + this.maxChunkSize, data.length));
      chunks.set(chunkIndex, chunk);
      
      // Store each chunk separately in database
      if (this.storageAdapter) {
        await this.storageAdapter.write(`audio_${id}_chunk_${chunkIndex}`, chunk, {
          parentId: id,
          chunkIndex,
          totalChunks: Math.ceil(data.length / this.maxChunkSize)
        });
      }
    }
    
    this.storage.set(id, {
      metadata,
      data: new Uint8Array(0), // Don't store full data in memory for large files
      chunks
    });
  }
  
  private generateId(fileName: string): string {
    const timestamp = Date.now();
    const random = Math.random().toString(36).substring(7);
    const sanitized = fileName.replace(/[^a-z0-9]/gi, '_').toLowerCase();
    return `${sanitized}_${timestamp}_${random}`;
  }
  
  private formatBytes(bytes: number): string {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(2)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  }
}

// Export singleton instance
export const audioStorage = new AudioStorageManager();