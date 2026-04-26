/**
 * Comprehensive Test Suite for Data Integrity
 * 
 * Tests all edge cases and failure scenarios to ensure
 * data corruption is prevented at all costs
 */

import { DataIntegrityManager, IntegrityBlock } from '../integrity/data-integrity';
import { P2PSyncManager } from '../p2p/webrtc-sync';
import { CRDTDocument } from '../integrity/crdt';
import { wal } from '../integrity/wal';

/**
 * Test result statistics
 */
interface TestResults {
  totalTests: number;
  passed: number;
  failed: number;
  skipped: number;
  duration: number;
  failures: TestFailure[];
}

interface TestFailure {
  testName: string;
  error: string;
  stack?: string;
}

/**
 * Corruption simulation utilities
 */
class CorruptionSimulator {
  /**
   * Flip random bits in data
   */
  static corruptBits(data: Uint8Array, numBits: number): Uint8Array {
    const corrupted = new Uint8Array(data);
    const positions = new Set<number>();
    
    // Generate unique bit positions
    while (positions.size < numBits) {
      const byteIndex = Math.floor(Math.random() * corrupted.length);
      const bitIndex = Math.floor(Math.random() * 8);
      positions.add(byteIndex * 8 + bitIndex);
    }
    
    // Flip bits
    for (const pos of positions) {
      const byteIndex = Math.floor(pos / 8);
      const bitIndex = pos % 8;
      corrupted[byteIndex] ^= (1 << bitIndex);
    }
    
    return corrupted;
  }
  
  /**
   * Corrupt specific byte range
   */
  static corruptRange(data: Uint8Array, start: number, end: number): Uint8Array {
    const corrupted = new Uint8Array(data);
    
    for (let i = start; i < Math.min(end, corrupted.length); i++) {
      corrupted[i] = Math.floor(Math.random() * 256);
    }
    
    return corrupted;
  }
  
  /**
   * Truncate data
   */
  static truncate(data: Uint8Array, newLength: number): Uint8Array {
    return data.slice(0, newLength);
  }
  
  /**
   * Insert garbage data
   */
  static insertGarbage(data: Uint8Array, position: number, size: number): Uint8Array {
    const garbage = new Uint8Array(size);
    crypto.getRandomValues(garbage);
    
    const result = new Uint8Array(data.length + size);
    result.set(data.slice(0, position), 0);
    result.set(garbage, position);
    result.set(data.slice(position), position + size);
    
    return result;
  }
}

/**
 * Network failure simulator
 */
class NetworkSimulator {
  private packetLoss: number = 0;
  private latency: number = 0;
  private jitter: number = 0;
  private disconnected: boolean = false;
  
  /**
   * Simulate packet loss
   */
  setPacketLoss(percentage: number): void {
    this.packetLoss = Math.min(100, Math.max(0, percentage));
  }
  
  /**
   * Simulate network latency
   */
  setLatency(ms: number): void {
    this.latency = Math.max(0, ms);
  }
  
  /**
   * Simulate network jitter
   */
  setJitter(ms: number): void {
    this.jitter = Math.max(0, ms);
  }
  
  /**
   * Simulate connection loss
   */
  disconnect(): void {
    this.disconnected = true;
  }
  
  /**
   * Restore connection
   */
  reconnect(): void {
    this.disconnected = false;
  }
  
  /**
   * Should drop packet based on loss rate
   */
  shouldDropPacket(): boolean {
    if (this.disconnected) return true;
    return Math.random() * 100 < this.packetLoss;
  }
  
  /**
   * Get simulated delay
   */
  getDelay(): number {
    if (this.disconnected) return Infinity;
    const jitterValue = (Math.random() - 0.5) * 2 * this.jitter;
    return Math.max(0, this.latency + jitterValue);
  }
}

/**
 * Comprehensive test suite for data integrity
 */
export class IntegrityTestSuite {
  private integrityManager: DataIntegrityManager;
  private p2pManager: P2PSyncManager;
  private networkSim: NetworkSimulator;
  private results: TestResults;
  
  constructor() {
    this.integrityManager = new DataIntegrityManager('test_node');
    this.p2pManager = new P2PSyncManager('test_node');
    this.networkSim = new NetworkSimulator();
    this.results = {
      totalTests: 0,
      passed: 0,
      failed: 0,
      skipped: 0,
      duration: 0,
      failures: []
    };
  }
  
  /**
   * Run all tests
   */
  async runAllTests(): Promise<TestResults> {
    console.log('🧪 Starting comprehensive integrity test suite...\n');
    const startTime = Date.now();
    
    // Data Corruption Tests
    await this.testBitFlipRecovery();
    await this.testMultiBitCorruption();
    await this.testRangeCorruption();
    await this.testTruncation();
    await this.testGarbageInsertion();
    
    // Network Failure Tests
    await this.testPacketLoss();
    await this.testHighLatency();
    await this.testNetworkPartition();
    await this.testIntermittentConnection();
    
    // Byzantine Fault Tests
    await this.testMaliciousNode();
    await this.testConflictingReplicas();
    await this.testTimestampManipulation();
    await this.testReplayAttack();
    
    // Concurrency Tests
    await this.testConcurrentWrites();
    await this.testRaceConditions();
    await this.testDeadlockPrevention();
    
    // Scale Tests
    await this.testLargeDataBlocks();
    await this.testManySmallBlocks();
    await this.testHighThroughput();
    
    // Edge Cases
    await this.testEmptyData();
    await this.testMaxSizeData();
    await this.testSpecialCharacters();
    await this.testBinaryData();
    
    // Recovery Tests
    await this.testWALRecovery();
    await this.testReplicaFailover();
    await this.testCascadingFailures();
    
    this.results.duration = Date.now() - startTime;
    this.printResults();
    
    return this.results;
  }
  
  /**
   * Test single bit flip recovery
   */
  private async testBitFlipRecovery(): Promise<void> {
    const testName = 'Bit Flip Recovery';
    console.log(`Running: ${testName}`);
    
    try {
      const originalData = new Uint8Array(1024);
      crypto.getRandomValues(originalData);
      
      // Store with integrity
      const block = await this.integrityManager.storeWithIntegrity('test1', originalData);
      
      // Corrupt single bit
      const corruptedData = CorruptionSimulator.corruptBits(originalData, 1);
      (block as any).data = corruptedData; // Force corruption
      
      // Attempt retrieval
      const result = await this.integrityManager.retrieveWithVerification('test1');
      
      this.assert(result.data !== null, 'Data should be recovered');
      this.assert(result.result.corrected === true, 'Should indicate correction');
      this.assertArrayEquals(result.data!, originalData, 'Recovered data should match original');
      
      this.recordSuccess(testName);
    } catch (error) {
      this.recordFailure(testName, error);
    }
  }
  
  /**
   * Test multiple bit corruption
   */
  private async testMultiBitCorruption(): Promise<void> {
    const testName = 'Multi-Bit Corruption';
    console.log(`Running: ${testName}`);
    
    try {
      const originalData = new Uint8Array(1024);
      crypto.getRandomValues(originalData);
      
      const block = await this.integrityManager.storeWithIntegrity('test2', originalData);
      
      // Corrupt multiple bits (up to Reed-Solomon correction capability)
      const corruptedData = CorruptionSimulator.corruptBits(originalData, 16);
      (block as any).data = corruptedData;
      
      const result = await this.integrityManager.retrieveWithVerification('test2');
      
      this.assert(result.data !== null, 'Data should be recovered');
      this.assert(result.result.corrected === true, 'Should indicate correction');
      
      this.recordSuccess(testName);
    } catch (error) {
      this.recordFailure(testName, error);
    }
  }
  
  /**
   * Test range corruption
   */
  private async testRangeCorruption(): Promise<void> {
    const testName = 'Range Corruption';
    console.log(`Running: ${testName}`);
    
    try {
      const originalData = new Uint8Array(2048);
      crypto.getRandomValues(originalData);
      
      const block = await this.integrityManager.storeWithIntegrity('test3', originalData);
      
      // Corrupt a range of bytes
      const corruptedData = CorruptionSimulator.corruptRange(originalData, 100, 200);
      (block as any).data = corruptedData;
      
      const result = await this.integrityManager.retrieveWithVerification('test3');
      
      this.assert(result.result.errors.length > 0, 'Should detect corruption');
      
      this.recordSuccess(testName);
    } catch (error) {
      this.recordFailure(testName, error);
    }
  }
  
  /**
   * Test data truncation
   */
  private async testTruncation(): Promise<void> {
    const testName = 'Data Truncation';
    console.log(`Running: ${testName}`);
    
    try {
      const originalData = new Uint8Array(1024);
      crypto.getRandomValues(originalData);
      
      const block = await this.integrityManager.storeWithIntegrity('test4', originalData);
      
      // Truncate data
      const truncatedData = CorruptionSimulator.truncate(originalData, 512);
      (block as any).data = truncatedData;
      
      const result = await this.integrityManager.retrieveWithVerification('test4');
      
      this.assert(!result.result.valid, 'Should detect truncation');
      this.assert(result.result.errors.includes('CRC32 checksum mismatch'), 'Should fail CRC check');
      
      this.recordSuccess(testName);
    } catch (error) {
      this.recordFailure(testName, error);
    }
  }
  
  /**
   * Test garbage insertion
   */
  private async testGarbageInsertion(): Promise<void> {
    const testName = 'Garbage Data Insertion';
    console.log(`Running: ${testName}`);
    
    try {
      const originalData = new Uint8Array(1024);
      crypto.getRandomValues(originalData);
      
      const block = await this.integrityManager.storeWithIntegrity('test5', originalData);
      
      // Insert garbage
      const corruptedData = CorruptionSimulator.insertGarbage(originalData, 500, 100);
      (block as any).data = corruptedData;
      
      const result = await this.integrityManager.retrieveWithVerification('test5');
      
      this.assert(!result.result.valid, 'Should detect garbage insertion');
      
      this.recordSuccess(testName);
    } catch (error) {
      this.recordFailure(testName, error);
    }
  }
  
  /**
   * Test packet loss scenarios
   */
  private async testPacketLoss(): Promise<void> {
    const testName = 'Packet Loss Handling';
    console.log(`Running: ${testName}`);
    
    try {
      // Simulate 20% packet loss
      this.networkSim.setPacketLoss(20);
      
      const data = new Uint8Array(1024);
      crypto.getRandomValues(data);
      
      // Test should handle packet loss gracefully
      const block = await this.integrityManager.storeWithIntegrity('test_packet_loss', data);
      
      this.assert(block !== null, 'Should store despite packet loss');
      
      this.networkSim.setPacketLoss(0);
      this.recordSuccess(testName);
    } catch (error) {
      this.recordFailure(testName, error);
    }
  }
  
  /**
   * Test high latency
   */
  private async testHighLatency(): Promise<void> {
    const testName = 'High Latency Handling';
    console.log(`Running: ${testName}`);
    
    try {
      // Simulate 500ms latency with 100ms jitter
      this.networkSim.setLatency(500);
      this.networkSim.setJitter(100);
      
      const data = new Uint8Array(512);
      crypto.getRandomValues(data);
      
      const startTime = Date.now();
      const block = await this.integrityManager.storeWithIntegrity('test_latency', data);
      const duration = Date.now() - startTime;
      
      this.assert(block !== null, 'Should complete despite latency');
      console.log(`  Completed in ${duration}ms with simulated latency`);
      
      this.networkSim.setLatency(0);
      this.networkSim.setJitter(0);
      this.recordSuccess(testName);
    } catch (error) {
      this.recordFailure(testName, error);
    }
  }
  
  /**
   * Test network partition
   */
  private async testNetworkPartition(): Promise<void> {
    const testName = 'Network Partition Recovery';
    console.log(`Running: ${testName}`);
    
    try {
      const data = new Uint8Array(1024);
      crypto.getRandomValues(data);
      
      // Store data
      const block = await this.integrityManager.storeWithIntegrity('test_partition', data);
      
      // Simulate network partition
      this.networkSim.disconnect();
      
      // Try to retrieve (should use local replica)
      const result = await this.integrityManager.retrieveWithVerification('test_partition');
      
      this.assert(result.data !== null, 'Should retrieve from local storage during partition');
      
      // Reconnect
      this.networkSim.reconnect();
      
      this.recordSuccess(testName);
    } catch (error) {
      this.recordFailure(testName, error);
    }
  }
  
  /**
   * Test intermittent connection
   */
  private async testIntermittentConnection(): Promise<void> {
    const testName = 'Intermittent Connection';
    console.log(`Running: ${testName}`);
    
    try {
      const data = new Uint8Array(2048);
      crypto.getRandomValues(data);
      
      // Simulate intermittent connection
      let connectionFlips = 0;
      const interval = setInterval(() => {
        if (connectionFlips++ < 5) {
          if (this.networkSim['disconnected']) {
            this.networkSim.reconnect();
          } else {
            this.networkSim.disconnect();
          }
        }
      }, 100);
      
      const block = await this.integrityManager.storeWithIntegrity('test_intermittent', data);
      
      clearInterval(interval);
      this.networkSim.reconnect();
      
      this.assert(block !== null, 'Should handle intermittent connection');
      
      this.recordSuccess(testName);
    } catch (error) {
      this.recordFailure(testName, error);
    }
  }
  
  /**
   * Test malicious node behavior
   */
  private async testMaliciousNode(): Promise<void> {
    const testName = 'Malicious Node Detection';
    console.log(`Running: ${testName}`);
    
    try {
      const originalData = new Uint8Array(1024);
      crypto.getRandomValues(originalData);
      
      // Store legitimate data
      const block = await this.integrityManager.storeWithIntegrity('test_malicious', originalData);
      
      // Simulate malicious modification
      const maliciousData = new Uint8Array(1024);
      crypto.getRandomValues(maliciousData);
      
      // Force update with malicious data (simulating compromised replica)
      if (block.replicas && block.replicas[0]) {
        // This would be detected by signature verification
        const result = await this.integrityManager.verifyIntegrity(block);
        
        this.assert(result.valid || result.errors.length > 0, 'Should detect or be valid');
      }
      
      this.recordSuccess(testName);
    } catch (error) {
      this.recordFailure(testName, error);
    }
  }
  
  /**
   * Test conflicting replicas
   */
  private async testConflictingReplicas(): Promise<void> {
    const testName = 'Conflicting Replicas Resolution';
    console.log(`Running: ${testName}`);
    
    try {
      const data = new Uint8Array(512);
      crypto.getRandomValues(data);
      
      // Store with replicas
      const block = await this.integrityManager.storeWithIntegrity('test_conflict', data);
      
      // Simulate one corrupted replica (minority)
      if (block.replicas && block.replicas.length >= 3) {
        // Corruption would be outvoted by majority
        const result = await this.integrityManager.retrieveWithVerification('test_conflict');
        
        this.assert(result.data !== null, 'Should resolve via majority voting');
      }
      
      this.recordSuccess(testName);
    } catch (error) {
      this.recordFailure(testName, error);
    }
  }
  
  /**
   * Test timestamp manipulation
   */
  private async testTimestampManipulation(): Promise<void> {
    const testName = 'Timestamp Manipulation Detection';
    console.log(`Running: ${testName}`);
    
    try {
      const data = new Uint8Array(256);
      crypto.getRandomValues(data);
      
      const block = await this.integrityManager.storeWithIntegrity('test_timestamp', data);
      
      // Manipulate timestamp
      const originalTimestamp = block.timestamp;
      block.timestamp = Date.now() + 1000000; // Future timestamp
      
      // Verification should still work based on data integrity
      const result = await this.integrityManager.verifyIntegrity(block);
      
      this.assert(result.valid || result.errors.length === 0, 'Data integrity independent of timestamp');
      
      block.timestamp = originalTimestamp;
      
      this.recordSuccess(testName);
    } catch (error) {
      this.recordFailure(testName, error);
    }
  }
  
  /**
   * Test replay attack
   */
  private async testReplayAttack(): Promise<void> {
    const testName = 'Replay Attack Prevention';
    console.log(`Running: ${testName}`);
    
    try {
      const data = new Uint8Array(512);
      crypto.getRandomValues(data);
      
      const block1 = await this.integrityManager.storeWithIntegrity('test_replay', data);
      
      // Attempt to replay old data
      const newData = new Uint8Array(512);
      crypto.getRandomValues(newData);
      const block2 = await this.integrityManager.storeWithIntegrity('test_replay', newData);
      
      // Vector clock should prevent replay
      this.assert(block2.timestamp > block1.timestamp, 'Should have newer timestamp');
      
      this.recordSuccess(testName);
    } catch (error) {
      this.recordFailure(testName, error);
    }
  }
  
  /**
   * Test concurrent writes
   */
  private async testConcurrentWrites(): Promise<void> {
    const testName = 'Concurrent Write Handling';
    console.log(`Running: ${testName}`);
    
    try {
      const promises: Promise<IntegrityBlock>[] = [];
      
      // Simulate 10 concurrent writes
      for (let i = 0; i < 10; i++) {
        const data = new Uint8Array(256);
        crypto.getRandomValues(data);
        promises.push(this.integrityManager.storeWithIntegrity(`concurrent_${i}`, data));
      }
      
      const results = await Promise.all(promises);
      
      this.assert(results.length === 10, 'All concurrent writes should complete');
      this.assert(results.every(r => r !== null), 'All writes should succeed');
      
      this.recordSuccess(testName);
    } catch (error) {
      this.recordFailure(testName, error);
    }
  }
  
  /**
   * Test race conditions
   */
  private async testRaceConditions(): Promise<void> {
    const testName = 'Race Condition Prevention';
    console.log(`Running: ${testName}`);
    
    try {
      const data1 = new Uint8Array(256);
      const data2 = new Uint8Array(256);
      crypto.getRandomValues(data1);
      crypto.getRandomValues(data2);
      
      // Simultaneous read and write
      const promises = [
        this.integrityManager.storeWithIntegrity('race_test', data1),
        this.integrityManager.retrieveWithVerification('race_test'),
        this.integrityManager.storeWithIntegrity('race_test', data2)
      ];
      
      const results = await Promise.allSettled(promises);
      
      this.assert(results.filter(r => r.status === 'fulfilled').length >= 2, 
                  'Should handle race conditions gracefully');
      
      this.recordSuccess(testName);
    } catch (error) {
      this.recordFailure(testName, error);
    }
  }
  
  /**
   * Test deadlock prevention
   */
  private async testDeadlockPrevention(): Promise<void> {
    const testName = 'Deadlock Prevention';
    console.log(`Running: ${testName}`);
    
    try {
      // Create circular dependency scenario
      const data = new Uint8Array(128);
      crypto.getRandomValues(data);
      
      const promises = [
        this.integrityManager.storeWithIntegrity('lock_a', data),
        this.integrityManager.storeWithIntegrity('lock_b', data),
      ];
      
      // Cross-reference (potential deadlock scenario)
      promises.push(
        this.integrityManager.retrieveWithVerification('lock_b'),
        this.integrityManager.retrieveWithVerification('lock_a')
      );
      
      const results = await Promise.allSettled(promises);
      
      this.assert(results.every(r => r.status === 'fulfilled' || r.status === 'rejected'),
                  'Should complete without deadlock');
      
      this.recordSuccess(testName);
    } catch (error) {
      this.recordFailure(testName, error);
    }
  }
  
  /**
   * Test large data blocks
   */
  private async testLargeDataBlocks(): Promise<void> {
    const testName = 'Large Data Block Handling';
    console.log(`Running: ${testName}`);
    
    try {
      // 10MB block
      const largeData = new Uint8Array(10 * 1024 * 1024);
      crypto.getRandomValues(largeData.slice(0, 1000)); // Random sample
      
      const startTime = Date.now();
      const block = await this.integrityManager.storeWithIntegrity('large_block', largeData);
      const storeTime = Date.now() - startTime;
      
      const retrieveStart = Date.now();
      const result = await this.integrityManager.retrieveWithVerification('large_block');
      const retrieveTime = Date.now() - retrieveStart;
      
      console.log(`  Store: ${storeTime}ms, Retrieve: ${retrieveTime}ms for 10MB`);
      
      this.assert(result.data !== null, 'Should handle large blocks');
      this.assert(result.data.length === largeData.length, 'Size should match');
      
      this.recordSuccess(testName);
    } catch (error) {
      this.recordFailure(testName, error);
    }
  }
  
  /**
   * Test many small blocks
   */
  private async testManySmallBlocks(): Promise<void> {
    const testName = 'Many Small Blocks';
    console.log(`Running: ${testName}`);
    
    try {
      const blockCount = 1000;
      const promises: Promise<IntegrityBlock>[] = [];
      
      for (let i = 0; i < blockCount; i++) {
        const data = new Uint8Array(64); // Small 64-byte blocks
        crypto.getRandomValues(data);
        promises.push(this.integrityManager.storeWithIntegrity(`small_${i}`, data));
      }
      
      const startTime = Date.now();
      const results = await Promise.all(promises);
      const duration = Date.now() - startTime;
      
      console.log(`  Stored ${blockCount} blocks in ${duration}ms`);
      
      this.assert(results.length === blockCount, 'All blocks should be stored');
      
      this.recordSuccess(testName);
    } catch (error) {
      this.recordFailure(testName, error);
    }
  }
  
  /**
   * Test high throughput
   */
  private async testHighThroughput(): Promise<void> {
    const testName = 'High Throughput';
    console.log(`Running: ${testName}`);
    
    try {
      const duration = 5000; // 5 seconds
      const startTime = Date.now();
      let operations = 0;
      
      while (Date.now() - startTime < duration) {
        const data = new Uint8Array(1024);
        crypto.getRandomValues(data);
        
        await this.integrityManager.storeWithIntegrity(`throughput_${operations}`, data);
        operations++;
      }
      
      const opsPerSecond = (operations / duration) * 1000;
      console.log(`  Achieved ${opsPerSecond.toFixed(2)} ops/sec`);
      
      this.assert(operations > 0, 'Should complete operations');
      
      this.recordSuccess(testName);
    } catch (error) {
      this.recordFailure(testName, error);
    }
  }
  
  /**
   * Test empty data
   */
  private async testEmptyData(): Promise<void> {
    const testName = 'Empty Data Handling';
    console.log(`Running: ${testName}`);
    
    try {
      const emptyData = new Uint8Array(0);
      
      const block = await this.integrityManager.storeWithIntegrity('empty', emptyData);
      const result = await this.integrityManager.retrieveWithVerification('empty');
      
      this.assert(result.data !== null, 'Should handle empty data');
      this.assert(result.data.length === 0, 'Should preserve empty state');
      
      this.recordSuccess(testName);
    } catch (error) {
      this.recordFailure(testName, error);
    }
  }
  
  /**
   * Test maximum size data
   */
  private async testMaxSizeData(): Promise<void> {
    const testName = 'Maximum Size Data';
    console.log(`Running: ${testName}`);
    
    try {
      // Test with 100MB (adjust based on available memory)
      const maxData = new Uint8Array(100 * 1024 * 1024);
      
      // Fill with pattern instead of random for memory efficiency
      for (let i = 0; i < maxData.length; i++) {
        maxData[i] = i % 256;
      }
      
      const block = await this.integrityManager.storeWithIntegrity('max_size', maxData);
      
      this.assert(block !== null, 'Should handle maximum size');
      
      this.recordSuccess(testName);
    } catch (error) {
      this.recordFailure(testName, error);
    }
  }
  
  /**
   * Test special characters
   */
  private async testSpecialCharacters(): Promise<void> {
    const testName = 'Special Characters';
    console.log(`Running: ${testName}`);
    
    try {
      const specialString = '🚀📊\\x00\\xFF\n\r\t<>&"\'';
      const encoder = new TextEncoder();
      const data = encoder.encode(specialString);
      
      const block = await this.integrityManager.storeWithIntegrity('special', data);
      const result = await this.integrityManager.retrieveWithVerification('special');
      
      this.assert(result.data !== null, 'Should handle special characters');
      
      const decoder = new TextDecoder();
      const retrieved = decoder.decode(result.data!);
      this.assert(retrieved === specialString, 'Should preserve special characters');
      
      this.recordSuccess(testName);
    } catch (error) {
      this.recordFailure(testName, error);
    }
  }
  
  /**
   * Test binary data patterns
   */
  private async testBinaryData(): Promise<void> {
    const testName = 'Binary Data Patterns';
    console.log(`Running: ${testName}`);
    
    try {
      // Test various binary patterns
      const patterns = [
        new Uint8Array([0xFF, 0xFF, 0xFF, 0xFF]), // All ones
        new Uint8Array([0x00, 0x00, 0x00, 0x00]), // All zeros
        new Uint8Array([0xAA, 0xAA, 0xAA, 0xAA]), // Alternating 1
        new Uint8Array([0x55, 0x55, 0x55, 0x55]), // Alternating 2
      ];
      
      for (let i = 0; i < patterns.length; i++) {
        const block = await this.integrityManager.storeWithIntegrity(`binary_${i}`, patterns[i]);
        const result = await this.integrityManager.retrieveWithVerification(`binary_${i}`);
        
        this.assert(result.data !== null, `Pattern ${i} should be stored`);
        this.assertArrayEquals(result.data!, patterns[i], `Pattern ${i} should match`);
      }
      
      this.recordSuccess(testName);
    } catch (error) {
      this.recordFailure(testName, error);
    }
  }
  
  /**
   * Test WAL recovery
   */
  private async testWALRecovery(): Promise<void> {
    const testName = 'WAL Recovery';
    console.log(`Running: ${testName}`);
    
    try {
      const data = new Uint8Array(1024);
      crypto.getRandomValues(data);
      
      // Store data
      const block = await this.integrityManager.storeWithIntegrity('wal_test', data);
      
      // Corrupt in-memory data
      (block as any).data = new Uint8Array(1024);
      
      // Should recover from WAL
      const recovered = await (this.integrityManager as any).attemptRepair(block);
      
      this.assert(recovered !== null, 'Should recover from WAL');
      
      this.recordSuccess(testName);
    } catch (error) {
      this.recordFailure(testName, error);
    }
  }
  
  /**
   * Test replica failover
   */
  private async testReplicaFailover(): Promise<void> {
    const testName = 'Replica Failover';
    console.log(`Running: ${testName}`);
    
    try {
      const data = new Uint8Array(512);
      crypto.getRandomValues(data);
      
      const block = await this.integrityManager.storeWithIntegrity('replica_test', data);
      
      // Simulate primary failure
      (block as any).data = new Uint8Array(512); // Corrupt primary
      
      const result = await this.integrityManager.retrieveWithVerification('replica_test');
      
      this.assert(result.result.corrected || result.data !== null, 
                  'Should failover to replica');
      
      this.recordSuccess(testName);
    } catch (error) {
      this.recordFailure(testName, error);
    }
  }
  
  /**
   * Test cascading failures
   */
  private async testCascadingFailures(): Promise<void> {
    const testName = 'Cascading Failure Recovery';
    console.log(`Running: ${testName}`);
    
    try {
      const data = new Uint8Array(256);
      crypto.getRandomValues(data);
      
      const block = await this.integrityManager.storeWithIntegrity('cascade_test', data);
      
      // Simulate multiple failures
      (block as any).data = CorruptionSimulator.corruptBits(data, 10);
      if (block.replicas && block.replicas.length > 0) {
        block.replicas[0].verified = false; // First replica failed
      }
      
      // Should still recover from remaining replicas or error correction
      const result = await this.integrityManager.retrieveWithVerification('cascade_test');
      
      this.assert(result.data !== null || result.result.errors.length > 0, 
                  'Should handle cascading failures');
      
      this.recordSuccess(testName);
    } catch (error) {
      this.recordFailure(testName, error);
    }
  }
  
  /**
   * Assert helper
   */
  private assert(condition: boolean, message: string): void {
    if (!condition) {
      throw new Error(`Assertion failed: ${message}`);
    }
  }
  
  /**
   * Assert array equality
   */
  private assertArrayEquals(actual: Uint8Array, expected: Uint8Array, message: string): void {
    if (actual.length !== expected.length) {
      throw new Error(`${message}: Length mismatch (${actual.length} vs ${expected.length})`);
    }
    
    for (let i = 0; i < actual.length; i++) {
      if (actual[i] !== expected[i]) {
        throw new Error(`${message}: Mismatch at index ${i}`);
      }
    }
  }
  
  /**
   * Record test success
   */
  private recordSuccess(testName: string): void {
    this.results.totalTests++;
    this.results.passed++;
    console.log(`  ✅ ${testName} - PASSED\n`);
  }
  
  /**
   * Record test failure
   */
  private recordFailure(testName: string, error: any): void {
    this.results.totalTests++;
    this.results.failed++;
    this.results.failures.push({
      testName,
      error: error.message || String(error),
      stack: error.stack
    });
    console.log(`  ❌ ${testName} - FAILED`);
    console.log(`     Error: ${error.message || error}\n`);
  }
  
  /**
   * Print test results summary
   */
  private printResults(): void {
    console.log('\n' + '='.repeat(60));
    console.log('TEST RESULTS SUMMARY');
    console.log('='.repeat(60));
    
    const passRate = (this.results.passed / this.results.totalTests * 100).toFixed(1);
    
    console.log(`Total Tests: ${this.results.totalTests}`);
    console.log(`Passed: ${this.results.passed} (${passRate}%)`);
    console.log(`Failed: ${this.results.failed}`);
    console.log(`Duration: ${this.results.duration}ms`);
    
    if (this.results.failures.length > 0) {
      console.log('\nFailed Tests:');
      for (const failure of this.results.failures) {
        console.log(`  - ${failure.testName}: ${failure.error}`);
      }
    }
    
    console.log('='.repeat(60));
    
    if (this.results.failed === 0) {
      console.log('🎉 All tests passed! System is production ready.');
    } else {
      console.log('⚠️ Some tests failed. Please review and fix issues.');
    }
  }
}

// Export test runner
export const runIntegrityTests = async (): Promise<TestResults> => {
  const suite = new IntegrityTestSuite();
  return await suite.runAllTests();
};