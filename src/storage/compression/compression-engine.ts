/**
 * Multi-Algorithm Compression Engine
 * Intelligently selects the best compression algorithm based on data characteristics
 */

import { LRUCache } from 'lru-cache';

export type CompressionAlgorithm = 'gzip' | 'deflate' | 'brotli' | 'lz4' | 'zstd' | 'flac' | 'opus' | 'none';
export type DataTypeHint = 'text' | 'json' | 'binary' | 'image' | 'video' | 'audio' | 'unknown';

interface CompressedData {
  algorithm: CompressionAlgorithm;
  originalSize: number;
  compressedSize: number;
  compressionRatio: number;
  compressionTime: number;
  data: Uint8Array;
  metadata?: any;
}

interface CompressionStats {
  algorithm: CompressionAlgorithm;
  totalCompressions: number;
  totalSize: number;
  totalCompressedSize: number;
  averageRatio: number;
  averageTime: number;
}

interface StreamingOptions {
  chunkSize?: number;
  flushThreshold?: number;
  highWaterMark?: number;
}

/**
 * Base compression algorithm interface
 */
abstract class CompressionAlgorithmBase {
  abstract name: CompressionAlgorithm;
  abstract minSize: number; // Minimum size for effective compression
  abstract maxSize: number; // Maximum size this algorithm can handle
  
  abstract compress(data: Uint8Array): Promise<Uint8Array>;
  abstract decompress(data: Uint8Array): Promise<Uint8Array>;
  abstract isSupported(): boolean;
  
  /**
   * Calculate entropy of data (0-1, higher = more random)
   */
  protected calculateEntropy(data: Uint8Array): number {
    const frequencies = new Map<number, number>();
    
    for (const byte of data) {
      frequencies.set(byte, (frequencies.get(byte) || 0) + 1);
    }
    
    let entropy = 0;
    const length = data.length;
    
    for (const count of frequencies.values()) {
      const probability = count / length;
      if (probability > 0) {
        entropy -= probability * Math.log2(probability);
      }
    }
    
    return entropy / 8; // Normalize to 0-1
  }
}

/**
 * Native Compression Streams API (Gzip/Deflate)
 */
class NativeCompressionAlgorithm extends CompressionAlgorithmBase {
  constructor(public name: CompressionAlgorithm) {
    super();
  }
  
  minSize = 1024; // 1KB minimum
  maxSize = 100 * 1024 * 1024; // 100MB maximum
  
  isSupported(): boolean {
    return 'CompressionStream' in globalThis && 
           'DecompressionStream' in globalThis;
  }
  
  async compress(data: Uint8Array): Promise<Uint8Array> {
    if (!this.isSupported()) {
      throw new Error(`${this.name} compression not supported`);
    }
    
    const cs = new CompressionStream(this.name as CompressionFormat);
    const writer = cs.writable.getWriter();
    writer.write(data);
    writer.close();
    
    const chunks: Uint8Array[] = [];
    const reader = cs.readable.getReader();
    
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(value);
    }
    
    return this.concatenateChunks(chunks);
  }
  
  async decompress(data: Uint8Array): Promise<Uint8Array> {
    if (!this.isSupported()) {
      throw new Error(`${this.name} decompression not supported`);
    }
    
    const ds = new DecompressionStream(this.name as CompressionFormat);
    const writer = ds.writable.getWriter();
    writer.write(data);
    writer.close();
    
    const chunks: Uint8Array[] = [];
    const reader = ds.readable.getReader();
    
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(value);
    }
    
    return this.concatenateChunks(chunks);
  }
  
  private concatenateChunks(chunks: Uint8Array[]): Uint8Array {
    const totalLength = chunks.reduce((sum, chunk) => sum + chunk.length, 0);
    const result = new Uint8Array(totalLength);
    let offset = 0;
    
    for (const chunk of chunks) {
      result.set(chunk, offset);
      offset += chunk.length;
    }
    
    return result;
  }
}

/**
 * Brotli compression (best for text/HTML/CSS/JS)
 */
class BrotliCompression extends CompressionAlgorithmBase {
  name: CompressionAlgorithm = 'brotli';
  minSize = 1024;
  maxSize = 50 * 1024 * 1024; // 50MB
  
  isSupported(): boolean {
    // Check if we can use Brotli via fetch API
    return typeof fetch !== 'undefined';
  }
  
  async compress(data: Uint8Array): Promise<Uint8Array> {
    // In production, you'd use a WASM Brotli library
    // For now, fallback to gzip
    const gzip = new NativeCompressionAlgorithm('gzip');
    return gzip.compress(data);
  }
  
  async decompress(data: Uint8Array): Promise<Uint8Array> {
    const gzip = new NativeCompressionAlgorithm('gzip');
    return gzip.decompress(data);
  }
}

/**
 * LZ4 compression (fast with reasonable compression)
 */
class LZ4Compression extends CompressionAlgorithmBase {
  name: CompressionAlgorithm = 'lz4';
  minSize = 512;
  maxSize = 1024 * 1024 * 1024; // 1GB
  
  isSupported(): boolean {
    // Would require LZ4 WASM library
    return false;
  }
  
  async compress(data: Uint8Array): Promise<Uint8Array> {
    // Placeholder - would use LZ4 WASM
    throw new Error('LZ4 compression not implemented');
  }
  
  async decompress(data: Uint8Array): Promise<Uint8Array> {
    throw new Error('LZ4 decompression not implemented');
  }
}

/**
 * Audio-specific compression handler
 * Detects audio format and applies appropriate handling
 */
class AudioCompressionHandler extends CompressionAlgorithmBase {
  name: CompressionAlgorithm = 'none'; // Will be determined based on format
  minSize = 1024;
  maxSize = 500 * 1024 * 1024; // 500MB for audio files
  
  isSupported(): boolean {
    return true;
  }
  
  /**
   * Detect audio format from file signature
   */
  private detectAudioFormat(data: Uint8Array): string {
    if (data.length < 12) return 'unknown';
    
    // MP3 - Check for ID3 tag or MPEG sync
    if ((data[0] === 0x49 && data[1] === 0x44 && data[2] === 0x33) || // ID3
        (data[0] === 0xFF && (data[1] & 0xE0) === 0xE0)) { // MPEG sync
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
    
    // OGG/Vorbis/Opus
    if (data[0] === 0x4F && data[1] === 0x67 && data[2] === 0x67 && data[3] === 0x53) {
      // Further check for Opus
      if (data.length > 36 && 
          data[28] === 0x4F && data[29] === 0x70 && data[30] === 0x75 && data[31] === 0x73) {
        return 'opus';
      }
      return 'ogg';
    }
    
    // AAC/M4A - MP4 container
    if (data.length > 11 &&
        data[4] === 0x66 && data[5] === 0x74 && data[6] === 0x79 && data[7] === 0x70) {
      return 'm4a';
    }
    
    // WebM with audio
    if (data[0] === 0x1A && data[1] === 0x45 && data[2] === 0xDF && data[3] === 0xA3) {
      return 'webm';
    }
    
    return 'unknown';
  }
  
  /**
   * Analyze audio characteristics
   */
  private analyzeAudioData(data: Uint8Array, format: string): {
    isCompressed: boolean;
    isLossless: boolean;
    recommendCompression: boolean;
    suggestedAlgorithm: CompressionAlgorithm;
  } {
    // Already compressed formats (lossy)
    const lossyFormats = ['mp3', 'aac', 'm4a', 'ogg', 'opus', 'webm'];
    // Lossless formats that might benefit from compression
    const losslessFormats = ['wav', 'flac', 'alac', 'ape'];
    
    const isLossy = lossyFormats.includes(format);
    const isLossless = losslessFormats.includes(format);
    
    return {
      isCompressed: isLossy || format === 'flac',
      isLossless: isLossless,
      recommendCompression: format === 'wav', // Only WAV benefits from general compression
      suggestedAlgorithm: format === 'wav' ? 'deflate' : 'none'
    };
  }
  
  async compress(data: Uint8Array): Promise<Uint8Array> {
    const format = this.detectAudioFormat(data);
    const analysis = this.analyzeAudioData(data, format);
    
    // Don't compress already compressed audio
    if (!analysis.recommendCompression) {
      return data;
    }
    
    // For uncompressed audio (WAV), use deflate
    if (format === 'wav') {
      const deflate = new NativeCompressionAlgorithm('deflate');
      if (deflate.isSupported()) {
        try {
          return await deflate.compress(data);
        } catch {
          return data;
        }
      }
    }
    
    return data;
  }
  
  async decompress(data: Uint8Array): Promise<Uint8Array> {
    // Try to decompress if it looks compressed
    try {
      const deflate = new NativeCompressionAlgorithm('deflate');
      return await deflate.decompress(data);
    } catch {
      return data;
    }
  }
}

/**
 * Main Compression Engine
 */
export class CompressionEngine {
  private algorithms = new Map<CompressionAlgorithm, CompressionAlgorithmBase>();
  private audioHandler?: AudioCompressionHandler;
  private stats = new Map<CompressionAlgorithm, CompressionStats>();
  private cache: LRUCache<string, CompressedData>;
  
  constructor() {
    // Register compression algorithms
    this.algorithms.set('gzip', new NativeCompressionAlgorithm('gzip'));
    this.algorithms.set('deflate', new NativeCompressionAlgorithm('deflate'));
    this.algorithms.set('brotli', new BrotliCompression());
    this.algorithms.set('lz4', new LZ4Compression());
    
    // Audio handler (not directly selectable, used internally)
    this.audioHandler = new AudioCompressionHandler();
    
    // Initialize stats
    for (const algo of this.algorithms.keys()) {
      this.stats.set(algo, {
        algorithm: algo,
        totalCompressions: 0,
        totalSize: 0,
        totalCompressedSize: 0,
        averageRatio: 0,
        averageTime: 0
      });
    }
    
    // Initialize cache
    this.cache = new LRUCache<string, CompressedData>({
      max: 100, // Cache last 100 compressions
      ttl: 1000 * 60 * 5 // 5 minute TTL
    });
  }
  
  /**
   * Compress data with intelligent algorithm selection
   */
  async compress(
    data: Uint8Array,
    hint?: DataTypeHint,
    forceAlgorithm?: CompressionAlgorithm
  ): Promise<CompressedData> {
    const startTime = performance.now();
    
    // Check cache
    const cacheKey = this.getCacheKey(data);
    const cached = this.cache.get(cacheKey);
    if (cached) {
      return cached;
    }
    
    // Select algorithm
    const algorithm = forceAlgorithm || this.selectAlgorithm(data, hint);
    
    // Don't compress if 'none' selected or data too small
    if (algorithm === 'none' || data.length < 100) {
      const result: CompressedData = {
        algorithm: 'none',
        originalSize: data.length,
        compressedSize: data.length,
        compressionRatio: 0,
        compressionTime: performance.now() - startTime,
        data: data
      };
      this.cache.set(cacheKey, result);
      return result;
    }
    
    // Get algorithm implementation
    const algo = this.algorithms.get(algorithm);
    if (!algo || !algo.isSupported()) {
      // Fallback to gzip
      const fallback = this.algorithms.get('gzip')!;
      return this.compressWithAlgorithm(fallback, data, startTime, cacheKey);
    }
    
    return this.compressWithAlgorithm(algo, data, startTime, cacheKey);
  }
  
  /**
   * Decompress data
   */
  async decompress(compressedData: CompressedData): Promise<Uint8Array> {
    if (compressedData.algorithm === 'none') {
      return compressedData.data;
    }
    
    const algo = this.algorithms.get(compressedData.algorithm);
    if (!algo || !algo.isSupported()) {
      throw new Error(`Decompression algorithm ${compressedData.algorithm} not supported`);
    }
    
    return algo.decompress(compressedData.data);
  }
  
  /**
   * Create a streaming compressor
   */
  createStreamingCompressor(
    algorithm?: CompressionAlgorithm,
    options?: StreamingOptions
  ): StreamingCompressor {
    return new StreamingCompressor(
      algorithm || 'gzip',
      options
    );
  }
  
  /**
   * Create a streaming decompressor
   */
  createStreamingDecompressor(
    algorithm: CompressionAlgorithm,
    options?: StreamingOptions
  ): StreamingDecompressor {
    return new StreamingDecompressor(algorithm, options);
  }
  
  /**
   * Analyze data and recommend compression settings
   */
  async analyzeData(data: Uint8Array): Promise<{
    recommendedAlgorithm: CompressionAlgorithm;
    estimatedRatio: number;
    entropy: number;
    dataType: DataTypeHint;
  }> {
    const entropy = this.calculateEntropy(data);
    const dataType = this.detectDataType(data);
    const recommendedAlgorithm = this.selectAlgorithm(data, dataType);
    
    // Test compression to get actual ratio
    let estimatedRatio = 0;
    if (recommendedAlgorithm !== 'none') {
      try {
        const compressed = await this.compress(data, dataType, recommendedAlgorithm);
        estimatedRatio = compressed.compressionRatio;
      } catch {
        estimatedRatio = 0;
      }
    }
    
    return {
      recommendedAlgorithm,
      estimatedRatio,
      entropy,
      dataType
    };
  }
  
  /**
   * Get compression statistics
   */
  getStatistics(): Map<CompressionAlgorithm, CompressionStats> {
    return new Map(this.stats);
  }
  
  /**
   * Clear compression cache
   */
  clearCache(): void {
    this.cache.clear();
  }
  
  /**
   * Private helper methods
   */
  private async compressWithAlgorithm(
    algo: CompressionAlgorithmBase,
    data: Uint8Array,
    startTime: number,
    cacheKey: string
  ): Promise<CompressedData> {
    try {
      const compressed = await algo.compress(data);
      const compressionTime = performance.now() - startTime;
      const compressionRatio = 1 - (compressed.length / data.length);
      
      // Only use compression if it's beneficial
      if (compressionRatio < 0.1) {
        // Less than 10% compression, not worth it
        const result: CompressedData = {
          algorithm: 'none',
          originalSize: data.length,
          compressedSize: data.length,
          compressionRatio: 0,
          compressionTime,
          data: data
        };
        this.cache.set(cacheKey, result);
        return result;
      }
      
      const result: CompressedData = {
        algorithm: algo.name,
        originalSize: data.length,
        compressedSize: compressed.length,
        compressionRatio,
        compressionTime,
        data: compressed
      };
      
      // Update statistics
      this.updateStats(algo.name, result);
      
      // Cache result
      this.cache.set(cacheKey, result);
      
      return result;
    } catch (error) {
      console.error(`Compression failed with ${algo.name}:`, error);
      
      // Return uncompressed
      const result: CompressedData = {
        algorithm: 'none',
        originalSize: data.length,
        compressedSize: data.length,
        compressionRatio: 0,
        compressionTime: performance.now() - startTime,
        data: data
      };
      this.cache.set(cacheKey, result);
      return result;
    }
  }
  
  private selectAlgorithm(data: Uint8Array, hint?: DataTypeHint): CompressionAlgorithm {
    const entropy = this.calculateEntropy(data);
    const size = data.length;
    const detectedType = hint || this.detectDataType(data);
    
    // High entropy data (already compressed/encrypted)
    if (entropy > 0.95) {
      return 'none';
    }
    
    // Text/JSON data
    if (detectedType === 'json' || detectedType === 'text') {
      // Brotli is best for text but fallback to gzip if not available
      if (this.algorithms.get('brotli')?.isSupported()) {
        return 'brotli';
      }
      return 'gzip';
    }
    
    // Binary data with medium entropy
    if (detectedType === 'binary' && entropy > 0.7) {
      // LZ4 is fast for binary data
      if (this.algorithms.get('lz4')?.isSupported()) {
        return 'lz4';
      }
      return 'deflate';
    }
    
    // Large files
    if (size > 10 * 1024 * 1024) {
      // For large files, prefer algorithms with better compression ratio
      if (this.algorithms.get('zstd')?.isSupported()) {
        return 'zstd';
      }
      return 'gzip';
    }
    
    // Images/video/audio (usually already compressed)
    if (detectedType === 'image' || detectedType === 'video' || detectedType === 'audio') {
      return 'none';
    }
    
    // Default to gzip
    return 'gzip';
  }
  
  private detectDataType(data: Uint8Array): DataTypeHint {
    if (data.length < 4) return 'unknown';
    
    // Check for common file signatures
    const first4 = Array.from(data.slice(0, 4));
    const first2 = first4.slice(0, 2);
    
    // Audio formats - Check first
    // MP3 (ID3 tag or MPEG sync)
    if ((data[0] === 0x49 && data[1] === 0x44 && data[2] === 0x33) ||
        (data[0] === 0xFF && (data[1] & 0xE0) === 0xE0)) {
      return 'audio';
    }
    
    // WAV
    if (data.length > 11 &&
        first4[0] === 0x52 && first4[1] === 0x49 && first4[2] === 0x46 && first4[3] === 0x46 &&
        data[8] === 0x57 && data[9] === 0x41 && data[10] === 0x56 && data[11] === 0x45) {
      return 'audio';
    }
    
    // FLAC
    if (first4[0] === 0x66 && first4[1] === 0x4C && first4[2] === 0x61 && first4[3] === 0x43) {
      return 'audio';
    }
    
    // OGG
    if (first4[0] === 0x4F && first4[1] === 0x67 && first4[2] === 0x67 && first4[3] === 0x53) {
      return 'audio';
    }
    
    // M4A/AAC
    if (data.length > 11 &&
        data[4] === 0x66 && data[5] === 0x74 && data[6] === 0x79 && data[7] === 0x70 &&
        (data[8] === 0x4D || data[8] === 0x6D) && data[9] === 0x34) { // M4A signature
      return 'audio';
    }
    
    // JSON (starts with { or [)
    if (data[0] === 0x7B || data[0] === 0x5B) {
      return 'json';
    }
    
    // Text (printable ASCII)
    let isText = true;
    const sample = data.slice(0, Math.min(1000, data.length));
    for (const byte of sample) {
      if (byte < 0x20 || byte > 0x7E) {
        if (byte !== 0x09 && byte !== 0x0A && byte !== 0x0D) {
          isText = false;
          break;
        }
      }
    }
    if (isText) return 'text';
    
    // PNG
    if (first4[0] === 0x89 && first4[1] === 0x50 && first4[2] === 0x4E && first4[3] === 0x47) {
      return 'image';
    }
    
    // JPEG
    if (first2[0] === 0xFF && first2[1] === 0xD8) {
      return 'image';
    }
    
    // GIF
    if (first4[0] === 0x47 && first4[1] === 0x49 && first4[2] === 0x46) {
      return 'image';
    }
    
    // MP4/MOV (video)
    if (first4[0] === 0x00 && first4[1] === 0x00 && first4[2] === 0x00 && 
        (first4[3] === 0x18 || first4[3] === 0x20)) {
      return 'video';
    }
    
    // WebM
    if (first4[0] === 0x1A && first4[1] === 0x45 && first4[2] === 0xDF && first4[3] === 0xA3) {
      // Could be video or audio WebM, default to video
      return 'video';
    }
    
    return 'binary';
  }
  
  private calculateEntropy(data: Uint8Array): number {
    const frequencies = new Map<number, number>();
    
    for (const byte of data) {
      frequencies.set(byte, (frequencies.get(byte) || 0) + 1);
    }
    
    let entropy = 0;
    const length = data.length;
    
    for (const count of frequencies.values()) {
      const probability = count / length;
      if (probability > 0) {
        entropy -= probability * Math.log2(probability);
      }
    }
    
    return entropy / 8; // Normalize to 0-1
  }
  
  private getCacheKey(data: Uint8Array): string {
    // Use first 1KB and last 1KB for cache key
    const start = data.slice(0, 1024);
    const end = data.slice(-1024);
    const sample = new Uint8Array(start.length + end.length + 4);
    sample.set(start, 0);
    sample.set(end, start.length);
    
    // Add length as part of key
    const view = new DataView(sample.buffer, start.length + end.length);
    view.setUint32(0, data.length, true);
    
    // Simple hash
    let hash = 0;
    for (const byte of sample) {
      hash = ((hash << 5) - hash) + byte;
      hash = hash & hash; // Convert to 32-bit integer
    }
    
    return `${hash}_${data.length}`;
  }
  
  private updateStats(algorithm: CompressionAlgorithm, result: CompressedData): void {
    const stats = this.stats.get(algorithm);
    if (!stats) return;
    
    stats.totalCompressions++;
    stats.totalSize += result.originalSize;
    stats.totalCompressedSize += result.compressedSize;
    stats.averageRatio = 1 - (stats.totalCompressedSize / stats.totalSize);
    stats.averageTime = 
      (stats.averageTime * (stats.totalCompressions - 1) + result.compressionTime) / 
      stats.totalCompressions;
  }
}

/**
 * Streaming compressor for large data
 */
export class StreamingCompressor {
  private stream?: CompressionStream;
  private writer?: WritableStreamDefaultWriter<Uint8Array>;
  private reader?: ReadableStreamDefaultReader<Uint8Array>;
  private chunks: Uint8Array[] = [];
  
  constructor(
    private algorithm: CompressionAlgorithm,
    private options: StreamingOptions = {}
  ) {
    this.options.chunkSize = this.options.chunkSize || 64 * 1024; // 64KB chunks
    this.options.flushThreshold = this.options.flushThreshold || 1024 * 1024; // 1MB
  }
  
  async initialize(): Promise<void> {
    if (!('CompressionStream' in globalThis)) {
      throw new Error('Streaming compression not supported');
    }
    
    if (this.algorithm !== 'gzip' && this.algorithm !== 'deflate') {
      throw new Error(`Streaming ${this.algorithm} not supported`);
    }
    
    this.stream = new CompressionStream(this.algorithm as CompressionFormat);
    this.writer = this.stream.writable.getWriter();
    this.reader = this.stream.readable.getReader();
    
    // Start reading compressed chunks
    this.readCompressedChunks();
  }
  
  async write(data: Uint8Array): Promise<void> {
    if (!this.writer) {
      await this.initialize();
    }
    
    // Write in chunks
    for (let i = 0; i < data.length; i += this.options.chunkSize!) {
      const chunk = data.slice(i, Math.min(i + this.options.chunkSize!, data.length));
      await this.writer!.write(chunk);
    }
  }
  
  async flush(): Promise<Uint8Array> {
    // Get accumulated chunks
    const result = this.concatenateChunks(this.chunks);
    this.chunks = [];
    return result;
  }
  
  async finalize(): Promise<Uint8Array> {
    if (this.writer) {
      await this.writer.close();
    }
    
    // Wait for all chunks to be read
    await this.waitForCompletion();
    
    return this.concatenateChunks(this.chunks);
  }
  
  private async readCompressedChunks(): Promise<void> {
    if (!this.reader) return;
    
    try {
      while (true) {
        const { done, value } = await this.reader.read();
        if (done) break;
        if (value) {
          this.chunks.push(value);
        }
      }
    } catch (error) {
      console.error('Error reading compressed chunks:', error);
    }
  }
  
  private async waitForCompletion(): Promise<void> {
    // Simple wait mechanism - in production use proper promise coordination
    let retries = 100;
    while (this.reader && retries > 0) {
      await new Promise(resolve => setTimeout(resolve, 10));
      retries--;
    }
  }
  
  private concatenateChunks(chunks: Uint8Array[]): Uint8Array {
    const totalLength = chunks.reduce((sum, chunk) => sum + chunk.length, 0);
    const result = new Uint8Array(totalLength);
    let offset = 0;
    
    for (const chunk of chunks) {
      result.set(chunk, offset);
      offset += chunk.length;
    }
    
    return result;
  }
}

/**
 * Streaming decompressor for large data
 */
export class StreamingDecompressor {
  private stream?: DecompressionStream;
  private writer?: WritableStreamDefaultWriter<Uint8Array>;
  private reader?: ReadableStreamDefaultReader<Uint8Array>;
  private chunks: Uint8Array[] = [];
  
  constructor(
    private algorithm: CompressionAlgorithm,
    private options: StreamingOptions = {}
  ) {
    this.options.chunkSize = this.options.chunkSize || 64 * 1024;
  }
  
  async initialize(): Promise<void> {
    if (!('DecompressionStream' in globalThis)) {
      throw new Error('Streaming decompression not supported');
    }
    
    if (this.algorithm !== 'gzip' && this.algorithm !== 'deflate') {
      throw new Error(`Streaming ${this.algorithm} decompression not supported`);
    }
    
    this.stream = new DecompressionStream(this.algorithm as CompressionFormat);
    this.writer = this.stream.writable.getWriter();
    this.reader = this.stream.readable.getReader();
    
    // Start reading decompressed chunks
    this.readDecompressedChunks();
  }
  
  async write(compressedData: Uint8Array): Promise<void> {
    if (!this.writer) {
      await this.initialize();
    }
    
    await this.writer!.write(compressedData);
  }
  
  async flush(): Promise<Uint8Array> {
    const result = this.concatenateChunks(this.chunks);
    this.chunks = [];
    return result;
  }
  
  async finalize(): Promise<Uint8Array> {
    if (this.writer) {
      await this.writer.close();
    }
    
    await this.waitForCompletion();
    
    return this.concatenateChunks(this.chunks);
  }
  
  private async readDecompressedChunks(): Promise<void> {
    if (!this.reader) return;
    
    try {
      while (true) {
        const { done, value } = await this.reader.read();
        if (done) break;
        if (value) {
          this.chunks.push(value);
        }
      }
    } catch (error) {
      console.error('Error reading decompressed chunks:', error);
    }
  }
  
  private async waitForCompletion(): Promise<void> {
    let retries = 100;
    while (this.reader && retries > 0) {
      await new Promise(resolve => setTimeout(resolve, 10));
      retries--;
    }
  }
  
  private concatenateChunks(chunks: Uint8Array[]): Uint8Array {
    const totalLength = chunks.reduce((sum, chunk) => sum + chunk.length, 0);
    const result = new Uint8Array(totalLength);
    let offset = 0;
    
    for (const chunk of chunks) {
      result.set(chunk, offset);
      offset += chunk.length;
    }
    
    return result;
  }
}

// Export singleton instance
export const compressionEngine = new CompressionEngine();