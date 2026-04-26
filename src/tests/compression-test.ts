/**
 * Compression Engine Test & Demonstration
 * Shows how the multi-algorithm compression engine works
 */

import { compressionEngine, StreamingCompressor, StreamingDecompressor } from '../storage/compression/compression-engine';

// Helper to generate test data
function generateTestData(type: 'text' | 'json' | 'binary' | 'random', size: number): Uint8Array {
  const encoder = new TextEncoder();
  
  switch (type) {
    case 'text':
      // Repetitive text data (highly compressible)
      const text = 'Lorem ipsum dolor sit amet, consectetur adipiscing elit. '.repeat(Math.floor(size / 57));
      return encoder.encode(text.slice(0, size));
    
    case 'json':
      // JSON data structure (compressible)
      const jsonData = {
        users: Array.from({ length: Math.floor(size / 100) }, (_, i) => ({
          id: i,
          name: `User ${i}`,
          email: `user${i}@example.com`,
          age: Math.floor(Math.random() * 60) + 20,
          active: Math.random() > 0.5
        }))
      };
      return encoder.encode(JSON.stringify(jsonData, null, 2).slice(0, size));
    
    case 'binary':
      // Binary data with some patterns (moderately compressible)
      const binary = new Uint8Array(size);
      for (let i = 0; i < size; i++) {
        binary[i] = (i % 256) ^ ((i >> 8) % 256);
      }
      return binary;
    
    case 'random':
      // Random data (not compressible)
      const random = new Uint8Array(size);
      crypto.getRandomValues(random);
      return random;
  }
}

// Helper to format bytes
function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(2)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

// Helper to format percentage
function formatPercent(ratio: number): string {
  return `${(ratio * 100).toFixed(1)}%`;
}

async function testBasicCompression() {
  console.log('\n═══════════════════════════════════════════════════════════════');
  console.log('                    BASIC COMPRESSION TESTS                    ');
  console.log('═══════════════════════════════════════════════════════════════\n');
  
  const testCases = [
    { type: 'text' as const, size: 10240, name: 'Text Document (10KB)' },
    { type: 'json' as const, size: 51200, name: 'JSON Data (50KB)' },
    { type: 'binary' as const, size: 102400, name: 'Binary Data (100KB)' },
    { type: 'random' as const, size: 10240, name: 'Random Data (10KB)' }
  ];
  
  for (const testCase of testCases) {
    console.log(`📦 Testing: ${testCase.name}`);
    console.log('─'.repeat(50));
    
    const data = generateTestData(testCase.type, testCase.size);
    
    // Analyze data first
    const analysis = await compressionEngine.analyzeData(data);
    console.log(`  📊 Data Analysis:`);
    console.log(`     • Entropy: ${analysis.entropy.toFixed(3)} (${analysis.entropy > 0.9 ? 'High' : analysis.entropy > 0.7 ? 'Medium' : 'Low'})`);
    console.log(`     • Detected Type: ${analysis.dataType}`);
    console.log(`     • Recommended Algorithm: ${analysis.recommendedAlgorithm}`);
    
    // Compress with recommended algorithm
    const compressed = await compressionEngine.compress(data);
    
    console.log(`\n  🗜️  Compression Results:`);
    console.log(`     • Algorithm Used: ${compressed.algorithm}`);
    console.log(`     • Original Size: ${formatBytes(compressed.originalSize)}`);
    console.log(`     • Compressed Size: ${formatBytes(compressed.compressedSize)}`);
    console.log(`     • Compression Ratio: ${formatPercent(compressed.compressionRatio)} reduction`);
    console.log(`     • Compression Time: ${compressed.compressionTime.toFixed(2)}ms`);
    
    // Verify decompression
    if (compressed.algorithm !== 'none') {
      const decompressed = await compressionEngine.decompress(compressed);
      const isValid = decompressed.length === data.length && 
                     decompressed.every((byte, i) => byte === data[i]);
      console.log(`     • Decompression: ${isValid ? '✅ Valid' : '❌ Failed'}`);
    }
    
    console.log();
  }
}

async function testAlgorithmComparison() {
  console.log('\n═══════════════════════════════════════════════════════════════');
  console.log('                   ALGORITHM COMPARISON TEST                   ');
  console.log('═══════════════════════════════════════════════════════════════\n');
  
  const textData = generateTestData('text', 51200); // 50KB of text
  const algorithms: Array<'gzip' | 'deflate' | 'brotli'> = ['gzip', 'deflate', 'brotli'];
  
  console.log('📝 Compressing 50KB of text data with different algorithms:\n');
  
  const results = [];
  
  for (const algorithm of algorithms) {
    try {
      const startTime = performance.now();
      const compressed = await compressionEngine.compress(textData, undefined, algorithm);
      const compressionTime = performance.now() - startTime;
      
      results.push({
        algorithm,
        compressedSize: compressed.compressedSize,
        ratio: compressed.compressionRatio,
        time: compressionTime
      });
      
      console.log(`  ${algorithm.toUpperCase()}:`);
      console.log(`    • Size: ${formatBytes(compressed.compressedSize)}`);
      console.log(`    • Ratio: ${formatPercent(compressed.compressionRatio)}`);
      console.log(`    • Time: ${compressionTime.toFixed(2)}ms`);
      console.log();
    } catch (error) {
      console.log(`  ${algorithm.toUpperCase()}: Not supported`);
      console.log();
    }
  }
  
  // Find best performing
  if (results.length > 0) {
    const bestRatio = results.reduce((best, curr) => 
      curr.ratio > best.ratio ? curr : best
    );
    const fastest = results.reduce((fast, curr) => 
      curr.time < fast.time ? curr : fast
    );
    
    console.log('  🏆 Results:');
    console.log(`     • Best Compression: ${bestRatio.algorithm} (${formatPercent(bestRatio.ratio)})`);
    console.log(`     • Fastest: ${fastest.algorithm} (${fastest.time.toFixed(2)}ms)`);
  }
}

async function testStreamingCompression() {
  console.log('\n═══════════════════════════════════════════════════════════════');
  console.log('                  STREAMING COMPRESSION TEST                   ');
  console.log('═══════════════════════════════════════════════════════════════\n');
  
  console.log('📡 Testing streaming compression for large data...\n');
  
  // Create 5MB of text data in chunks
  const chunkSize = 512 * 1024; // 512KB chunks
  const totalChunks = 10;
  
  const compressor = compressionEngine.createStreamingCompressor('gzip');
  await compressor.initialize();
  
  console.log(`  Writing ${totalChunks} chunks of ${formatBytes(chunkSize)} each...`);
  
  let totalOriginalSize = 0;
  for (let i = 0; i < totalChunks; i++) {
    const chunk = generateTestData('text', chunkSize);
    totalOriginalSize += chunk.length;
    await compressor.write(chunk);
    
    // Show progress
    if ((i + 1) % 2 === 0) {
      console.log(`    • Processed ${i + 1}/${totalChunks} chunks (${formatBytes(totalOriginalSize)})`);
    }
  }
  
  console.log('\n  Finalizing compression...');
  const compressed = await compressor.finalize();
  
  const ratio = 1 - (compressed.length / totalOriginalSize);
  console.log(`\n  ✅ Streaming Compression Complete:`);
  console.log(`     • Original Size: ${formatBytes(totalOriginalSize)}`);
  console.log(`     • Compressed Size: ${formatBytes(compressed.length)}`);
  console.log(`     • Compression Ratio: ${formatPercent(ratio)}`);
  
  // Test streaming decompression
  console.log('\n  Testing streaming decompression...');
  const decompressor = compressionEngine.createStreamingDecompressor('gzip');
  await decompressor.initialize();
  
  // Write compressed data in chunks
  const decompressChunkSize = Math.floor(compressed.length / 5);
  for (let i = 0; i < compressed.length; i += decompressChunkSize) {
    const chunk = compressed.slice(i, Math.min(i + decompressChunkSize, compressed.length));
    await decompressor.write(chunk);
  }
  
  const decompressed = await decompressor.finalize();
  console.log(`     • Decompressed Size: ${formatBytes(decompressed.length)}`);
  console.log(`     • Validation: ${decompressed.length === totalOriginalSize ? '✅ Success' : '❌ Failed'}`);
}

async function testCacheEfficiency() {
  console.log('\n═══════════════════════════════════════════════════════════════');
  console.log('                    CACHE EFFICIENCY TEST                      ');
  console.log('═══════════════════════════════════════════════════════════════\n');
  
  const data = generateTestData('text', 10240); // 10KB
  
  console.log('🚀 Testing compression cache performance...\n');
  
  // First compression (cache miss)
  const start1 = performance.now();
  const compressed1 = await compressionEngine.compress(data);
  const time1 = performance.now() - start1;
  
  console.log(`  First compression (cache miss):`);
  console.log(`    • Time: ${time1.toFixed(2)}ms`);
  console.log(`    • Algorithm: ${compressed1.algorithm}`);
  
  // Second compression (cache hit)
  const start2 = performance.now();
  const compressed2 = await compressionEngine.compress(data);
  const time2 = performance.now() - start2;
  
  console.log(`\n  Second compression (cache hit):`);
  console.log(`    • Time: ${time2.toFixed(2)}ms`);
  console.log(`    • Speedup: ${(time1 / time2).toFixed(1)}x faster`);
  
  // Clear cache and test again
  compressionEngine.clearCache();
  
  const start3 = performance.now();
  const compressed3 = await compressionEngine.compress(data);
  const time3 = performance.now() - start3;
  
  console.log(`\n  After cache clear:`);
  console.log(`    • Time: ${time3.toFixed(2)}ms`);
  console.log(`    • Similar to first: ${Math.abs(time3 - time1) < 1 ? '✅ Yes' : '❌ No'}`);
}

async function displayStatistics() {
  console.log('\n═══════════════════════════════════════════════════════════════');
  console.log('                   COMPRESSION STATISTICS                      ');
  console.log('═══════════════════════════════════════════════════════════════\n');
  
  const stats = compressionEngine.getStatistics();
  
  console.log('📈 Algorithm Usage Statistics:\n');
  
  for (const [algorithm, stat] of stats) {
    if (stat.totalCompressions > 0) {
      console.log(`  ${algorithm.toUpperCase()}:`);
      console.log(`    • Total Compressions: ${stat.totalCompressions}`);
      console.log(`    • Total Data Processed: ${formatBytes(stat.totalSize)}`);
      console.log(`    • Total Compressed Size: ${formatBytes(stat.totalCompressedSize)}`);
      console.log(`    • Average Ratio: ${formatPercent(stat.averageRatio)}`);
      console.log(`    • Average Time: ${stat.averageTime.toFixed(2)}ms`);
      console.log();
    }
  }
}

// Main test runner
export async function runCompressionTests() {
  console.log('\n╔═══════════════════════════════════════════════════════════════╗');
  console.log('║           COMPRESSION ENGINE TEST SUITE                       ║');
  console.log('║           Testing Multi-Algorithm Engine                      ║');
  console.log('╚═══════════════════════════════════════════════════════════════╝');
  
  try {
    await testBasicCompression();
    await testAlgorithmComparison();
    await testStreamingCompression();
    await testCacheEfficiency();
    await displayStatistics();
    
    console.log('\n╔═══════════════════════════════════════════════════════════════╗');
    console.log('║                  ✅ ALL TESTS COMPLETED                       ║');
    console.log('╚═══════════════════════════════════════════════════════════════╝\n');
  } catch (error) {
    console.error('\n❌ Test failed:', error);
  }
}

// Run tests if this file is executed directly
if (import.meta.url === `file://${process.argv[1]}`) {
  runCompressionTests();
}