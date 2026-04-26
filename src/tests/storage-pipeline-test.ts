/**
 * Storage Pipeline Test
 * Demonstrates the complete flow: Compression → Encryption → Storage
 * With special handling for audio and other media files
 */

import { compressionEngine } from '../storage/compression/compression-engine';
import { encryptionEngine, SecureStringEncryption } from '../storage/encryption/encryption-engine';

// Test data generators
function generateTestFile(type: string, size: number): { data: Uint8Array; name: string } {
  const encoder = new TextEncoder();
  let data: Uint8Array;
  let name: string;
  
  switch (type) {
    case 'document':
      // Simulate a text document
      const text = `Important Document\n${'This is sensitive information. '.repeat(Math.floor(size / 30))}`;
      data = encoder.encode(text.slice(0, size));
      name = 'document.txt';
      break;
    
    case 'audio-wav':
      // Simulate WAV file (uncompressed audio)
      data = new Uint8Array(size);
      // WAV header
      data[0] = 0x52; data[1] = 0x49; data[2] = 0x46; data[3] = 0x46; // RIFF
      data[8] = 0x57; data[9] = 0x41; data[10] = 0x56; data[11] = 0x45; // WAVE
      // Fill with audio-like data
      for (let i = 44; i < size; i++) {
        data[i] = Math.floor(128 + 127 * Math.sin(i / 10));
      }
      name = 'recording.wav';
      break;
    
    case 'audio-mp3':
      // Simulate MP3 file (already compressed)
      data = new Uint8Array(size);
      // MP3 ID3 header
      data[0] = 0x49; data[1] = 0x44; data[2] = 0x33; // ID3
      // High entropy data (simulating compressed audio)
      for (let i = 3; i < size; i++) {
        data[i] = Math.floor(Math.random() * 256);
      }
      name = 'song.mp3';
      break;
    
    case 'audio-flac':
      // Simulate FLAC file (lossless compression)
      data = new Uint8Array(size);
      // FLAC header
      data[0] = 0x66; data[1] = 0x4C; data[2] = 0x61; data[3] = 0x43; // fLaC
      // Medium entropy data
      for (let i = 4; i < size; i++) {
        data[i] = (i * 37) % 256;
      }
      name = 'music.flac';
      break;
    
    case 'database':
      // Simulate database/JSON data
      const dbData = {
        users: Array.from({ length: 100 }, (_, i) => ({
          id: i,
          name: `User ${i}`,
          email: `user${i}@secure.com`,
          password_hash: `hash_${Math.random().toString(36)}`,
          ssn: `${Math.floor(Math.random() * 900000000 + 100000000)}`
        }))
      };
      const json = JSON.stringify(dbData, null, 2);
      data = encoder.encode(json.slice(0, size).padEnd(size, ' '));
      name = 'users.json';
      break;
    
    case 'image':
      // Simulate JPEG (already compressed)
      data = new Uint8Array(size);
      data[0] = 0xFF; data[1] = 0xD8; // JPEG marker
      for (let i = 2; i < size; i++) {
        data[i] = Math.floor(Math.random() * 256);
      }
      name = 'photo.jpg';
      break;
    
    default:
      data = crypto.getRandomValues(new Uint8Array(size));
      name = 'file.bin';
  }
  
  return { data, name };
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(2)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatPercent(ratio: number): string {
  return `${(ratio * 100).toFixed(1)}%`;
}

function formatTime(ms: number): string {
  if (ms < 1) return `${(ms * 1000).toFixed(2)} μs`;
  if (ms < 1000) return `${ms.toFixed(2)} ms`;
  return `${(ms / 1000).toFixed(2)} s`;
}

/**
 * Test complete pipeline for different file types
 */
async function testCompletePipeline() {
  console.log('\n╔═══════════════════════════════════════════════════════════════╗');
  console.log('║          COMPLETE STORAGE PIPELINE TEST                       ║');
  console.log('║          Compression → Encryption → Storage                   ║');
  console.log('╚═══════════════════════════════════════════════════════════════╝\n');
  
  // Initialize encryption with master password
  console.log('🔐 Initializing encryption engine...');
  await encryptionEngine.initialize('MySecurePassword123!@#');
  console.log();
  
  const testFiles = [
    { type: 'document', size: 50 * 1024, description: 'Text Document (50KB)' },
    { type: 'audio-wav', size: 500 * 1024, description: 'WAV Audio (500KB, uncompressed)' },
    { type: 'audio-mp3', size: 200 * 1024, description: 'MP3 Audio (200KB, compressed)' },
    { type: 'audio-flac', size: 300 * 1024, description: 'FLAC Audio (300KB, lossless)' },
    { type: 'database', size: 100 * 1024, description: 'User Database (100KB, sensitive)' },
    { type: 'image', size: 150 * 1024, description: 'JPEG Image (150KB)' }
  ];
  
  const results = [];
  
  for (const testFile of testFiles) {
    console.log(`═══════════════════════════════════════════════════════════════`);
    console.log(`📁 Processing: ${testFile.description}`);
    console.log(`═══════════════════════════════════════════════════════════════`);
    
    const { data: originalData, name } = generateTestFile(testFile.type, testFile.size);
    console.log(`  File: ${name}`);
    console.log(`  Original size: ${formatBytes(originalData.length)}\n`);
    
    // Step 1: Analyze and Compress
    console.log('📊 Step 1: Analysis & Compression');
    console.log('  ────────────────────────────────');
    
    const compressionAnalysis = await compressionEngine.analyzeData(originalData);
    console.log(`  • Data type detected: ${compressionAnalysis.dataType}`);
    console.log(`  • Entropy: ${compressionAnalysis.entropy.toFixed(3)}`);
    console.log(`  • Recommended compression: ${compressionAnalysis.recommendedAlgorithm}`);
    
    const compressStart = performance.now();
    const compressed = await compressionEngine.compress(originalData);
    const compressTime = performance.now() - compressStart;
    
    console.log(`  • Algorithm used: ${compressed.algorithm}`);
    console.log(`  • Compressed size: ${formatBytes(compressed.compressedSize)}`);
    console.log(`  • Compression ratio: ${formatPercent(compressed.compressionRatio)} reduction`);
    console.log(`  • Compression time: ${formatTime(compressTime)}\n`);
    
    // Step 2: Analyze and Encrypt
    console.log('🔒 Step 2: Encryption');
    console.log('  ──────────────────');
    
    const encryptionAnalysis = encryptionEngine.analyzeEncryptionNeeds(
      compressed.data,
      compressionAnalysis.dataType
    );
    
    console.log(`  • Should encrypt: ${encryptionAnalysis.shouldEncrypt ? 'Yes' : 'No'}`);
    console.log(`  • Security level: ${encryptionAnalysis.securityLevel}`);
    console.log(`  • Algorithm: ${encryptionAnalysis.recommendedAlgorithm}`);
    
    let finalData = compressed.data;
    let encryptTime = 0;
    let encrypted: any = null;
    
    if (encryptionAnalysis.shouldEncrypt) {
      const encryptStart = performance.now();
      encrypted = await encryptionEngine.encrypt(compressed.data, undefined, {
        compressed: compressed.algorithm !== 'none',
        fileType: compressionAnalysis.dataType
      });
      encryptTime = performance.now() - encryptStart;
      finalData = encrypted.data;
      
      console.log(`  • Encrypted size: ${formatBytes(encrypted.data.length)}`);
      console.log(`  • Encryption overhead: ${formatPercent((encrypted.data.length - compressed.compressedSize) / compressed.compressedSize)}`);
      console.log(`  • Encryption time: ${formatTime(encryptTime)}`);
      console.log(`  • Key ID: ${encrypted.keyId.substring(0, 8)}...`);
    }
    
    console.log();
    
    // Step 3: Storage Summary
    console.log('💾 Step 3: Storage Summary');
    console.log('  ───────────────────────');
    
    const totalProcessingTime = compressTime + encryptTime;
    const finalSize = finalData.length;
    const totalReduction = 1 - (finalSize / originalData.length);
    
    console.log(`  • Final storage size: ${formatBytes(finalSize)}`);
    console.log(`  • Total space saved: ${formatPercent(totalReduction)}`);
    console.log(`  • Total processing time: ${formatTime(totalProcessingTime)}`);
    console.log(`  • Throughput: ${formatBytes(originalData.length / (totalProcessingTime / 1000))}/s`);
    
    // Step 4: Verify Round-trip
    console.log('\n✅ Step 4: Verification (decrypt & decompress)');
    console.log('  ───────────────────────────────────────────');
    
    let decrypted = compressed.data;
    if (encrypted) {
      const decryptStart = performance.now();
      decrypted = await encryptionEngine.decrypt(encrypted);
      const decryptTime = performance.now() - decryptStart;
      console.log(`  • Decryption time: ${formatTime(decryptTime)}`);
    }
    
    if (compressed.algorithm !== 'none') {
      const decompressStart = performance.now();
      const decompressed = await compressionEngine.decompress({
        ...compressed,
        data: decrypted
      });
      const decompressTime = performance.now() - decompressStart;
      console.log(`  • Decompression time: ${formatTime(decompressTime)}`);
      
      // Verify data integrity
      const isValid = decompressed.length === originalData.length &&
                     decompressed.every((byte, i) => byte === originalData[i]);
      console.log(`  • Data integrity: ${isValid ? '✅ Verified' : '❌ Failed'}`);
    }
    
    // Store results for summary
    results.push({
      name,
      type: testFile.type,
      originalSize: originalData.length,
      compressedSize: compressed.compressedSize,
      encryptedSize: encrypted ? encrypted.data.length : compressed.compressedSize,
      finalSize,
      compressionRatio: compressed.compressionRatio,
      totalReduction,
      compressionAlgorithm: compressed.algorithm,
      encrypted: encryptionAnalysis.shouldEncrypt,
      securityLevel: encryptionAnalysis.securityLevel,
      totalTime: totalProcessingTime
    });
    
    console.log('\n');
  }
  
  // Display summary
  console.log('╔═══════════════════════════════════════════════════════════════╗');
  console.log('║                      PIPELINE SUMMARY                         ║');
  console.log('╚═══════════════════════════════════════════════════════════════╝\n');
  
  console.log('📊 Processing Results:\n');
  console.log('┌──────────────────┬──────────┬──────────┬──────────┬──────────┬──────────┐');
  console.log('│ File             │ Original │ Compress │ Encrypt  │ Final    │ Saved    │');
  console.log('├──────────────────┼──────────┼──────────┼──────────┼──────────┼──────────┤');
  
  for (const result of results) {
    console.log(
      `│ ${result.name.padEnd(16)} │ ` +
      `${formatBytes(result.originalSize).padStart(8)} │ ` +
      `${result.compressionAlgorithm !== 'none' ? formatBytes(result.compressedSize).padStart(8) : '    -    '} │ ` +
      `${result.encrypted ? '    ✓    ' : '    -    '} │ ` +
      `${formatBytes(result.finalSize).padStart(8)} │ ` +
      `${formatPercent(result.totalReduction).padStart(8)} │`
    );
  }
  
  console.log('└──────────────────┴──────────┴──────────┴──────────┴──────────┴──────────┘\n');
  
  // Security summary
  console.log('🔐 Security Summary:\n');
  const highSecurity = results.filter(r => r.securityLevel === 'high');
  const encrypted = results.filter(r => r.encrypted);
  
  console.log(`  • Files processed: ${results.length}`);
  console.log(`  • Files encrypted: ${encrypted.length} (${formatPercent(encrypted.length / results.length)})`);
  console.log(`  • High security files: ${highSecurity.length}`);
  console.log(`  • Encryption algorithm: AES-256-GCM`);
  console.log(`  • Key management: Per-file keys with master key`);
  
  // Performance summary
  console.log('\n⚡ Performance Summary:\n');
  const totalOriginal = results.reduce((sum, r) => sum + r.originalSize, 0);
  const totalFinal = results.reduce((sum, r) => sum + r.finalSize, 0);
  const totalTime = results.reduce((sum, r) => sum + r.totalTime, 0);
  
  console.log(`  • Total data processed: ${formatBytes(totalOriginal)}`);
  console.log(`  • Total storage used: ${formatBytes(totalFinal)}`);
  console.log(`  • Overall reduction: ${formatPercent(1 - (totalFinal / totalOriginal))}`);
  console.log(`  • Total processing time: ${formatTime(totalTime)}`);
  console.log(`  • Average throughput: ${formatBytes(totalOriginal / (totalTime / 1000))}/s`);
  
  // Get engine statistics
  const compressionStats = compressionEngine.getStatistics();
  const encryptionStats = encryptionEngine.getStatistics();
  
  console.log('\n📈 Engine Statistics:\n');
  console.log('  Compression:');
  for (const [algo, stats] of compressionStats) {
    if (stats.totalCompressions > 0) {
      console.log(`    • ${algo}: ${stats.totalCompressions} operations, avg ratio: ${formatPercent(stats.averageRatio)}`);
    }
  }
  
  console.log('\n  Encryption:');
  console.log(`    • Total encryptions: ${encryptionStats.totalEncryptions}`);
  console.log(`    • Total decryptions: ${encryptionStats.totalDecryptions}`);
  console.log(`    • Data encrypted: ${formatBytes(encryptionStats.totalBytesEncrypted)}`);
  console.log(`    • Avg encryption time: ${formatTime(encryptionStats.averageEncryptionTime)}`);
}

/**
 * Test streaming pipeline for large files
 */
async function testStreamingPipeline() {
  console.log('\n╔═══════════════════════════════════════════════════════════════╗');
  console.log('║              STREAMING PIPELINE TEST                          ║');
  console.log('║              Large File Processing                            ║');
  console.log('╚═══════════════════════════════════════════════════════════════╝\n');
  
  console.log('📻 Simulating large audio file processing (10MB WAV file)...\n');
  
  // Create streaming data source (simulated WAV file)
  async function* generateAudioStream(totalSize: number, chunkSize: number) {
    let bytesGenerated = 0;
    
    while (bytesGenerated < totalSize) {
      const remainingBytes = totalSize - bytesGenerated;
      const currentChunkSize = Math.min(chunkSize, remainingBytes);
      const chunk = new Uint8Array(currentChunkSize);
      
      // Generate audio-like data
      for (let i = 0; i < currentChunkSize; i++) {
        chunk[i] = Math.floor(128 + 127 * Math.sin((bytesGenerated + i) / 100));
      }
      
      yield chunk;
      bytesGenerated += currentChunkSize;
      
      // Progress indicator
      const progress = (bytesGenerated / totalSize) * 100;
      if (progress % 20 === 0) {
        console.log(`  Processing: ${progress.toFixed(0)}%`);
      }
    }
  }
  
  const totalSize = 10 * 1024 * 1024; // 10MB
  const chunkSize = 512 * 1024; // 512KB chunks
  
  console.log('Step 1: Streaming compression');
  console.log('──────────────────────────────');
  
  const compressor = compressionEngine.createStreamingCompressor('deflate');
  await compressor.initialize();
  
  let compressedSize = 0;
  const compressedChunks: Uint8Array[] = [];
  
  const compressStart = performance.now();
  for await (const chunk of generateAudioStream(totalSize, chunkSize)) {
    await compressor.write(chunk);
  }
  const compressed = await compressor.finalize();
  const compressTime = performance.now() - compressStart;
  compressedSize = compressed.length;
  
  console.log(`\n  ✓ Compressed ${formatBytes(totalSize)} → ${formatBytes(compressedSize)}`);
  console.log(`  ✓ Compression ratio: ${formatPercent(1 - (compressedSize / totalSize))}`);
  console.log(`  ✓ Time: ${formatTime(compressTime)}`);
  console.log(`  ✓ Throughput: ${formatBytes(totalSize / (compressTime / 1000))}/s\n`);
  
  console.log('Step 2: Streaming encryption');
  console.log('──────────────────────────');
  
  // Convert compressed data to stream
  async function* compressedStream() {
    for (let i = 0; i < compressed.length; i += chunkSize) {
      yield compressed.slice(i, Math.min(i + chunkSize, compressed.length));
    }
  }
  
  const encryptedChunks: any[] = [];
  const encryptStart = performance.now();
  
  for await (const encryptedChunk of encryptionEngine.encryptStream(compressedStream())) {
    encryptedChunks.push(encryptedChunk);
  }
  const encryptTime = performance.now() - encryptStart;
  
  const totalEncryptedSize = encryptedChunks.reduce((sum, chunk) => sum + chunk.data.length, 0);
  
  console.log(`  ✓ Encrypted ${formatBytes(compressedSize)} → ${formatBytes(totalEncryptedSize)}`);
  console.log(`  ✓ Chunks: ${encryptedChunks.length}`);
  console.log(`  ✓ Time: ${formatTime(encryptTime)}`);
  console.log(`  ✓ Throughput: ${formatBytes(compressedSize / (encryptTime / 1000))}/s\n`);
  
  console.log('📊 Streaming Pipeline Summary:');
  console.log('────────────────────────────');
  console.log(`  • Original size: ${formatBytes(totalSize)}`);
  console.log(`  • Final size: ${formatBytes(totalEncryptedSize)}`);
  console.log(`  • Total reduction: ${formatPercent(1 - (totalEncryptedSize / totalSize))}`);
  console.log(`  • Total time: ${formatTime(compressTime + encryptTime)}`);
  console.log(`  • Overall throughput: ${formatBytes(totalSize / ((compressTime + encryptTime) / 1000))}/s`);
}

/**
 * Test secure string encryption
 */
async function testSecureStrings() {
  console.log('\n╔═══════════════════════════════════════════════════════════════╗');
  console.log('║              SECURE STRING ENCRYPTION TEST                    ║');
  console.log('╚═══════════════════════════════════════════════════════════════╝\n');
  
  const stringEncryption = new SecureStringEncryption(encryptionEngine);
  
  const testStrings = [
    { text: 'user@example.com', description: 'Email address' },
    { text: 'Password123!@#', description: 'Password' },
    { text: '4532-1234-5678-9012', description: 'Credit card' },
    { text: '123-45-6789', description: 'SSN' },
    { text: JSON.stringify({ apiKey: 'example-api-key', secret: 'placeholder-secret' }), description: 'API credentials' }
  ];
  
  console.log('🔐 Encrypting sensitive strings:\n');
  
  const encrypted: { original: string; encrypted: string; description: string }[] = [];
  
  for (const test of testStrings) {
    const encryptedText = await stringEncryption.encryptString(test.text);
    encrypted.push({
      original: test.text,
      encrypted: encryptedText,
      description: test.description
    });
    
    console.log(`  ${test.description}:`);
    console.log(`    Original: ${test.text}`);
    console.log(`    Encrypted: ${encryptedText.substring(0, 32)}...`);
    console.log(`    Length: ${test.text.length} → ${encryptedText.length} chars\n`);
  }
  
  console.log('🔓 Verifying decryption:\n');
  
  for (const item of encrypted) {
    const decrypted = await stringEncryption.decryptString(item.encrypted);
    const isValid = decrypted === item.original;
    
    console.log(`  ${item.description}: ${isValid ? '✅ Valid' : '❌ Failed'}`);
  }
}

// Main test runner
export async function runStoragePipelineTests() {
  try {
    await testCompletePipeline();
    await testStreamingPipeline();
    await testSecureStrings();
    
    console.log('\n╔═══════════════════════════════════════════════════════════════╗');
    console.log('║           ✅ ALL PIPELINE TESTS COMPLETED                     ║');
    console.log('╚═══════════════════════════════════════════════════════════════╝\n');
    
    // Cleanup
    encryptionEngine.shutdown();
    compressionEngine.clearCache();
  } catch (error) {
    console.error('\n❌ Test failed:', error);
  }
}

// Run if executed directly
if (import.meta.url === `file://${process.argv[1]}`) {
  runStoragePipelineTests();
}
