/**
 * Real-time Telemetry and Performance Monitoring Dashboard
 * 
 * Features:
 * - Performance metrics collection
 * - Real-time health monitoring
 * - Anomaly detection
 * - Alert system
 * - Performance profiling
 * - Resource usage tracking
 */

import { DataIntegrityManager } from '../integrity/data-integrity';
import { P2PSyncManager } from '../p2p/webrtc-sync';
import { wal } from '../integrity/wal';

/**
 * Performance metric types
 */
export interface PerformanceMetrics {
  timestamp: number;
  cpu: CPUMetrics;
  memory: MemoryMetrics;
  storage: StorageMetrics;
  network: NetworkMetrics;
  operations: OperationMetrics;
  integrity: IntegrityMetrics;
  p2p: P2PMetrics;
}

interface CPUMetrics {
  usage: number; // Percentage
  threads: number;
  loadAverage: number[];
}

interface MemoryMetrics {
  used: number; // Bytes
  total: number;
  heap: number;
  external: number;
  arrayBuffers: number;
}

interface StorageMetrics {
  used: number; // Bytes
  available: number;
  quota: number;
  walSize: number;
  blockCount: number;
  replicaCount: number;
}

interface NetworkMetrics {
  bytesIn: number;
  bytesOut: number;
  latency: number; // ms
  packetLoss: number; // percentage
  bandwidth: number; // Mbps
  connections: number;
}

interface OperationMetrics {
  reads: number;
  writes: number;
  readLatency: number; // ms
  writeLatency: number; // ms
  throughput: number; // ops/sec
  queueLength: number;
  errors: number;
}

interface IntegrityMetrics {
  corruptionEvents: number;
  repairSuccesses: number;
  repairFailures: number;
  checksumFailures: number;
  replicationLag: number; // ms
  lastScan: number;
}

interface P2PMetrics {
  connectedPeers: number;
  totalPeers: number;
  syncOperations: number;
  syncLatency: number; // ms
  messagesSent: number;
  messagesReceived: number;
  dataTransferred: number; // bytes
}

/**
 * Alert severity levels
 */
export enum AlertSeverity {
  INFO = 'info',
  WARNING = 'warning',
  ERROR = 'error',
  CRITICAL = 'critical'
}

/**
 * Alert definition
 */
export interface Alert {
  id: string;
  timestamp: number;
  severity: AlertSeverity;
  category: string;
  message: string;
  details?: any;
  resolved: boolean;
}

/**
 * Performance threshold configuration
 */
export interface ThresholdConfig {
  cpuUsage: number; // Max CPU %
  memoryUsage: number; // Max memory %
  storageUsage: number; // Max storage %
  latency: number; // Max latency ms
  packetLoss: number; // Max packet loss %
  corruptionRate: number; // Max corruption events per hour
  errorRate: number; // Max errors per minute
}

/**
 * Telemetry and monitoring dashboard
 */
export class TelemetryDashboard {
  private metrics: PerformanceMetrics[] = [];
  private alerts: Alert[] = [];
  private collectors: Map<string, NodeJS.Timer> = new Map();
  private thresholds: ThresholdConfig;
  private metricsBuffer: PerformanceMetrics[] = [];
  private maxMetricsHistory = 10000;
  private collectionInterval = 1000; // 1 second
  private anomalyDetector: AnomalyDetector;
  private alertManager: AlertManager;
  private isCollecting = false;
  
  // Performance counters
  private operationCounters = {
    reads: 0,
    writes: 0,
    errors: 0,
    syncOps: 0,
    messagesSent: 0,
    messagesReceived: 0
  };
  
  // Timing measurements
  private timings = {
    readLatencies: [] as number[],
    writeLatencies: [] as number[],
    syncLatencies: [] as number[]
  };
  
  constructor(
    private integrityManager: DataIntegrityManager,
    private p2pManager: P2PSyncManager
  ) {
    this.thresholds = {
      cpuUsage: 80,
      memoryUsage: 85,
      storageUsage: 90,
      latency: 1000,
      packetLoss: 5,
      corruptionRate: 10,
      errorRate: 100
    };
    
    this.anomalyDetector = new AnomalyDetector();
    this.alertManager = new AlertManager(this.thresholds);
  }
  
  /**
   * Start telemetry collection
   */
  startCollection(): void {
    if (this.isCollecting) {
      console.log('Telemetry collection already running');
      return;
    }
    
    console.log('📊 Starting telemetry collection...');
    this.isCollecting = true;
    
    // Start metric collectors
    this.startMetricCollectors();
    
    // Start anomaly detection
    this.startAnomalyDetection();
    
    console.log('✅ Telemetry dashboard active');
  }
  
  /**
   * Start metric collectors
   */
  private startMetricCollectors(): void {
    // Main metrics collector
    const mainCollector = setInterval(async () => {
      const metrics = await this.collectMetrics();
      this.recordMetrics(metrics);
      
      // Check for alerts
      const alerts = this.alertManager.checkThresholds(metrics);
      this.processAlerts(alerts);
      
    }, this.collectionInterval);
    
    this.collectors.set('main', mainCollector);
    
    // Slow metrics collector (every 10 seconds)
    const slowCollector = setInterval(async () => {
      await this.collectSlowMetrics();
    }, 10000);
    
    this.collectors.set('slow', slowCollector);
    
    // Integrity scanner (every minute)
    const integrityCollector = setInterval(async () => {
      await this.collectIntegrityMetrics();
    }, 60000);
    
    this.collectors.set('integrity', integrityCollector);
  }
  
  /**
   * Collect current metrics
   */
  private async collectMetrics(): Promise<PerformanceMetrics> {
    const timestamp = Date.now();
    
    // Collect CPU metrics
    const cpu = this.collectCPUMetrics();
    
    // Collect memory metrics
    const memory = this.collectMemoryMetrics();
    
    // Collect storage metrics
    const storage = await this.collectStorageMetrics();
    
    // Collect network metrics
    const network = this.collectNetworkMetrics();
    
    // Collect operation metrics
    const operations = this.collectOperationMetrics();
    
    // Collect integrity metrics
    const integrity = this.collectIntegrityStats();
    
    // Collect P2P metrics
    const p2p = this.collectP2PMetrics();
    
    return {
      timestamp,
      cpu,
      memory,
      storage,
      network,
      operations,
      integrity,
      p2p
    };
  }
  
  /**
   * Collect CPU metrics
   */
  private collectCPUMetrics(): CPUMetrics {
    // In browser environment, use Performance API
    const usage = performance.now() % 100; // Simulated for browser
    
    return {
      usage,
      threads: navigator.hardwareConcurrency || 1,
      loadAverage: [usage / 100, usage / 100, usage / 100]
    };
  }
  
  /**
   * Collect memory metrics
   */
  private collectMemoryMetrics(): MemoryMetrics {
    // Use performance.memory if available (Chrome)
    const memory = (performance as any).memory;
    
    if (memory) {
      return {
        used: memory.usedJSHeapSize,
        total: memory.totalJSHeapSize,
        heap: memory.usedJSHeapSize,
        external: 0,
        arrayBuffers: 0
      };
    }
    
    // Fallback estimation
    return {
      used: 100 * 1024 * 1024, // 100MB estimate
      total: 1024 * 1024 * 1024, // 1GB estimate
      heap: 100 * 1024 * 1024,
      external: 0,
      arrayBuffers: 0
    };
  }
  
  /**
   * Collect storage metrics
   */
  private async collectStorageMetrics(): Promise<StorageMetrics> {
    let quota = 0;
    let usage = 0;
    
    // Check storage quota
    if ('storage' in navigator && 'estimate' in navigator.storage) {
      const estimate = await navigator.storage.estimate();
      quota = estimate.quota || 0;
      usage = estimate.usage || 0;
    }
    
    // Get integrity stats
    const integrityStats = this.integrityManager.getIntegrityStats();
    
    return {
      used: usage,
      available: quota - usage,
      quota,
      walSize: await this.estimateWALSize(),
      blockCount: integrityStats.totalBlocks,
      replicaCount: integrityStats.totalBlocks * integrityStats.replicationFactor
    };
  }
  
  /**
   * Collect network metrics
   */
  private collectNetworkMetrics(): NetworkMetrics {
    // Get P2P stats
    const p2pStats = this.p2pManager.getPeerStats();
    
    // Calculate average latency
    const avgLatency = this.timings.syncLatencies.length > 0
      ? this.timings.syncLatencies.reduce((a, b) => a + b, 0) / this.timings.syncLatencies.length
      : 0;
    
    return {
      bytesIn: this.operationCounters.messagesReceived * 1024, // Estimate
      bytesOut: this.operationCounters.messagesSent * 1024, // Estimate
      latency: avgLatency,
      packetLoss: 0, // Would need actual measurement
      bandwidth: 10, // Mbps estimate
      connections: p2pStats.connectedPeers
    };
  }
  
  /**
   * Collect operation metrics
   */
  private collectOperationMetrics(): OperationMetrics {
    const readLatency = this.calculateAverageLatency(this.timings.readLatencies);
    const writeLatency = this.calculateAverageLatency(this.timings.writeLatencies);
    
    const throughput = (this.operationCounters.reads + this.operationCounters.writes) / 
                       (this.collectionInterval / 1000);
    
    return {
      reads: this.operationCounters.reads,
      writes: this.operationCounters.writes,
      readLatency,
      writeLatency,
      throughput,
      queueLength: 0, // Would need actual queue implementation
      errors: this.operationCounters.errors
    };
  }
  
  /**
   * Collect integrity statistics
   */
  private collectIntegrityStats(): IntegrityMetrics {
    const stats = this.integrityManager.getIntegrityStats();
    
    return {
      corruptionEvents: stats.corruptionEvents,
      repairSuccesses: 0, // Would track in integrity manager
      repairFailures: 0,
      checksumFailures: 0,
      replicationLag: 0,
      lastScan: stats.lastScan
    };
  }
  
  /**
   * Collect P2P metrics
   */
  private collectP2PMetrics(): P2PMetrics {
    const stats = this.p2pManager.getPeerStats();
    
    return {
      connectedPeers: stats.connectedPeers,
      totalPeers: stats.totalPeers,
      syncOperations: this.operationCounters.syncOps,
      syncLatency: this.calculateAverageLatency(this.timings.syncLatencies),
      messagesSent: this.operationCounters.messagesSent,
      messagesReceived: this.operationCounters.messagesReceived,
      dataTransferred: (this.operationCounters.messagesSent + this.operationCounters.messagesReceived) * 1024
    };
  }
  
  /**
   * Collect slow metrics
   */
  private async collectSlowMetrics(): Promise<void> {
    // Collect metrics that don't need frequent updates
    // This could include disk I/O, detailed memory analysis, etc.
  }
  
  /**
   * Collect integrity metrics
   */
  private async collectIntegrityMetrics(): Promise<void> {
    // Trigger integrity scan if needed
    // Collect detailed corruption statistics
  }
  
  /**
   * Record metrics
   */
  private recordMetrics(metrics: PerformanceMetrics): void {
    this.metrics.push(metrics);
    
    // Maintain history limit
    if (this.metrics.length > this.maxMetricsHistory) {
      this.metrics = this.metrics.slice(-this.maxMetricsHistory);
    }
    
    // Add to buffer for batch processing
    this.metricsBuffer.push(metrics);
    
    // Process buffer if large enough
    if (this.metricsBuffer.length >= 10) {
      this.processMetricsBuffer();
    }
  }
  
  /**
   * Process metrics buffer
   */
  private processMetricsBuffer(): void {
    // Batch process metrics for efficiency
    // Could send to remote monitoring service
    
    // Detect anomalies
    for (const metrics of this.metricsBuffer) {
      const anomalies = this.anomalyDetector.detect(metrics);
      if (anomalies.length > 0) {
        this.handleAnomalies(anomalies);
      }
    }
    
    // Clear buffer
    this.metricsBuffer = [];
  }
  
  /**
   * Start anomaly detection
   */
  private startAnomalyDetection(): void {
    // Run anomaly detection every 5 seconds
    const detector = setInterval(() => {
      if (this.metrics.length < 10) return;
      
      const recentMetrics = this.metrics.slice(-10);
      const anomalies = this.anomalyDetector.detectPattern(recentMetrics);
      
      if (anomalies.length > 0) {
        this.handleAnomalies(anomalies);
      }
    }, 5000);
    
    this.collectors.set('anomaly', detector);
  }
  
  /**
   * Handle detected anomalies
   */
  private handleAnomalies(anomalies: Anomaly[]): void {
    for (const anomaly of anomalies) {
      const alert: Alert = {
        id: this.generateAlertId(),
        timestamp: Date.now(),
        severity: anomaly.severity,
        category: 'anomaly',
        message: anomaly.message,
        details: anomaly.details,
        resolved: false
      };
      
      this.alerts.push(alert);
      
      // Take action based on severity
      if (anomaly.severity === AlertSeverity.CRITICAL) {
        this.handleCriticalAlert(alert);
      }
    }
  }
  
  /**
   * Process alerts
   */
  private processAlerts(alerts: Alert[]): void {
    for (const alert of alerts) {
      this.alerts.push(alert);
      
      // Log alert
      console.warn(`⚠️ Alert: ${alert.message}`);
      
      // Auto-resolve if needed
      if (alert.severity === AlertSeverity.INFO) {
        setTimeout(() => {
          alert.resolved = true;
        }, 30000); // Auto-resolve info alerts after 30 seconds
      }
    }
  }
  
  /**
   * Handle critical alert
   */
  private handleCriticalAlert(alert: Alert): void {
    console.error(`🚨 CRITICAL ALERT: ${alert.message}`);
    
    // Take emergency actions
    switch (alert.category) {
      case 'corruption':
        // Trigger immediate integrity scan
        this.integrityManager.startIntegrityScanning();
        break;
      
      case 'memory':
        // Attempt to free memory
        this.freeMemory();
        break;
      
      case 'storage':
        // Clean up old data
        this.cleanupStorage();
        break;
    }
  }
  
  /**
   * Calculate average latency
   */
  private calculateAverageLatency(latencies: number[]): number {
    if (latencies.length === 0) return 0;
    
    const sum = latencies.reduce((a, b) => a + b, 0);
    return sum / latencies.length;
  }
  
  /**
   * Estimate WAL size
   */
  private async estimateWALSize(): Promise<number> {
    // In production, would get actual WAL size
    return 10 * 1024 * 1024; // 10MB estimate
  }
  
  /**
   * Free memory
   */
  private freeMemory(): void {
    // Clear old metrics
    if (this.metrics.length > 1000) {
      this.metrics = this.metrics.slice(-1000);
    }
    
    // Clear timing arrays
    this.timings.readLatencies = this.timings.readLatencies.slice(-100);
    this.timings.writeLatencies = this.timings.writeLatencies.slice(-100);
    this.timings.syncLatencies = this.timings.syncLatencies.slice(-100);
    
    // Force garbage collection if available
    if (global.gc) {
      global.gc();
    }
  }
  
  /**
   * Cleanup storage
   */
  private async cleanupStorage(): Promise<void> {
    // Would implement storage cleanup
    console.log('Cleaning up storage...');
  }
  
  /**
   * Record operation timing
   */
  recordOperationTiming(operation: 'read' | 'write' | 'sync', latency: number): void {
    switch (operation) {
      case 'read':
        this.timings.readLatencies.push(latency);
        this.operationCounters.reads++;
        break;
      case 'write':
        this.timings.writeLatencies.push(latency);
        this.operationCounters.writes++;
        break;
      case 'sync':
        this.timings.syncLatencies.push(latency);
        this.operationCounters.syncOps++;
        break;
    }
    
    // Keep timing arrays bounded
    if (this.timings.readLatencies.length > 1000) {
      this.timings.readLatencies = this.timings.readLatencies.slice(-1000);
    }
    if (this.timings.writeLatencies.length > 1000) {
      this.timings.writeLatencies = this.timings.writeLatencies.slice(-1000);
    }
    if (this.timings.syncLatencies.length > 1000) {
      this.timings.syncLatencies = this.timings.syncLatencies.slice(-1000);
    }
  }
  
  /**
   * Record error
   */
  recordError(error: Error, category: string): void {
    this.operationCounters.errors++;
    
    const alert: Alert = {
      id: this.generateAlertId(),
      timestamp: Date.now(),
      severity: AlertSeverity.ERROR,
      category,
      message: error.message,
      details: { stack: error.stack },
      resolved: false
    };
    
    this.alerts.push(alert);
  }
  
  /**
   * Get current metrics
   */
  getCurrentMetrics(): PerformanceMetrics | null {
    return this.metrics.length > 0 ? this.metrics[this.metrics.length - 1] : null;
  }
  
  /**
   * Get metrics history
   */
  getMetricsHistory(duration: number): PerformanceMetrics[] {
    const cutoff = Date.now() - duration;
    return this.metrics.filter(m => m.timestamp >= cutoff);
  }
  
  /**
   * Get active alerts
   */
  getActiveAlerts(): Alert[] {
    return this.alerts.filter(a => !a.resolved);
  }
  
  /**
   * Get dashboard summary
   */
  getDashboardSummary(): DashboardSummary {
    const current = this.getCurrentMetrics();
    const activeAlerts = this.getActiveAlerts();
    
    return {
      status: this.calculateSystemStatus(current, activeAlerts),
      metrics: current,
      alerts: {
        total: this.alerts.length,
        active: activeAlerts.length,
        critical: activeAlerts.filter(a => a.severity === AlertSeverity.CRITICAL).length,
        errors: activeAlerts.filter(a => a.severity === AlertSeverity.ERROR).length,
        warnings: activeAlerts.filter(a => a.severity === AlertSeverity.WARNING).length
      },
      health: this.calculateHealthScore(current, activeAlerts),
      uptime: Date.now() // Would track actual uptime
    };
  }
  
  /**
   * Calculate system status
   */
  private calculateSystemStatus(
    metrics: PerformanceMetrics | null,
    alerts: Alert[]
  ): 'healthy' | 'degraded' | 'critical' | 'unknown' {
    if (!metrics) return 'unknown';
    
    const criticalAlerts = alerts.filter(a => a.severity === AlertSeverity.CRITICAL);
    if (criticalAlerts.length > 0) return 'critical';
    
    const errorAlerts = alerts.filter(a => a.severity === AlertSeverity.ERROR);
    if (errorAlerts.length > 3) return 'critical';
    if (errorAlerts.length > 0) return 'degraded';
    
    // Check metrics
    if (metrics.cpu.usage > this.thresholds.cpuUsage) return 'degraded';
    if (metrics.memory.used / metrics.memory.total > this.thresholds.memoryUsage / 100) return 'degraded';
    
    return 'healthy';
  }
  
  /**
   * Calculate health score
   */
  private calculateHealthScore(
    metrics: PerformanceMetrics | null,
    alerts: Alert[]
  ): number {
    if (!metrics) return 0;
    
    let score = 100;
    
    // Deduct for alerts
    score -= alerts.filter(a => a.severity === AlertSeverity.CRITICAL).length * 20;
    score -= alerts.filter(a => a.severity === AlertSeverity.ERROR).length * 10;
    score -= alerts.filter(a => a.severity === AlertSeverity.WARNING).length * 5;
    
    // Deduct for high resource usage
    if (metrics.cpu.usage > this.thresholds.cpuUsage) score -= 10;
    if (metrics.memory.used / metrics.memory.total > this.thresholds.memoryUsage / 100) score -= 10;
    
    // Deduct for poor network
    if (metrics.network.latency > this.thresholds.latency) score -= 5;
    
    return Math.max(0, Math.min(100, score));
  }
  
  /**
   * Generate alert ID
   */
  private generateAlertId(): string {
    return `alert_${Date.now()}_${Math.random().toString(36).substr(2, 9)}`;
  }
  
  /**
   * Export metrics for analysis
   */
  exportMetrics(): string {
    return JSON.stringify({
      metrics: this.metrics,
      alerts: this.alerts,
      summary: this.getDashboardSummary()
    }, null, 2);
  }
  
  /**
   * Stop telemetry collection
   */
  stopCollection(): void {
    console.log('Stopping telemetry collection...');
    
    // Clear all collectors
    for (const [name, timer] of this.collectors) {
      clearInterval(timer);
    }
    this.collectors.clear();
    
    this.isCollecting = false;
    console.log('Telemetry collection stopped');
  }
}

/**
 * Anomaly detector
 */
class AnomalyDetector {
  private patterns: Map<string, number[]> = new Map();
  private thresholds = {
    cpuSpike: 30, // % sudden increase
    memoryLeak: 10, // MB/minute
    latencySpike: 500, // ms sudden increase
    errorRate: 10 // errors per minute
  };
  
  /**
   * Detect anomalies in single metrics
   */
  detect(metrics: PerformanceMetrics): Anomaly[] {
    const anomalies: Anomaly[] = [];
    
    // Check CPU spike
    if (metrics.cpu.usage > 90) {
      anomalies.push({
        type: 'cpu_spike',
        severity: AlertSeverity.WARNING,
        message: `High CPU usage: ${metrics.cpu.usage.toFixed(1)}%`,
        details: { usage: metrics.cpu.usage }
      });
    }
    
    // Check memory usage
    const memoryUsage = (metrics.memory.used / metrics.memory.total) * 100;
    if (memoryUsage > 85) {
      anomalies.push({
        type: 'memory_high',
        severity: AlertSeverity.WARNING,
        message: `High memory usage: ${memoryUsage.toFixed(1)}%`,
        details: { used: metrics.memory.used, total: metrics.memory.total }
      });
    }
    
    // Check high latency
    if (metrics.operations.readLatency > 1000 || metrics.operations.writeLatency > 1000) {
      anomalies.push({
        type: 'latency_high',
        severity: AlertSeverity.ERROR,
        message: `High operation latency detected`,
        details: { 
          readLatency: metrics.operations.readLatency,
          writeLatency: metrics.operations.writeLatency
        }
      });
    }
    
    return anomalies;
  }
  
  /**
   * Detect patterns in metrics history
   */
  detectPattern(metrics: PerformanceMetrics[]): Anomaly[] {
    const anomalies: Anomaly[] = [];
    
    if (metrics.length < 2) return anomalies;
    
    // Check for memory leak pattern
    const memoryTrend = this.calculateTrend(metrics.map(m => m.memory.used));
    if (memoryTrend > this.thresholds.memoryLeak * 1024 * 1024) {
      anomalies.push({
        type: 'memory_leak',
        severity: AlertSeverity.CRITICAL,
        message: 'Potential memory leak detected',
        details: { trend: memoryTrend }
      });
    }
    
    // Check for increasing error rate
    const errorTrend = this.calculateTrend(metrics.map(m => m.operations.errors));
    if (errorTrend > this.thresholds.errorRate) {
      anomalies.push({
        type: 'error_rate_increasing',
        severity: AlertSeverity.ERROR,
        message: 'Error rate increasing',
        details: { trend: errorTrend }
      });
    }
    
    return anomalies;
  }
  
  /**
   * Calculate trend (rate of change)
   */
  private calculateTrend(values: number[]): number {
    if (values.length < 2) return 0;
    
    // Simple linear regression
    const n = values.length;
    let sumX = 0, sumY = 0, sumXY = 0, sumX2 = 0;
    
    for (let i = 0; i < n; i++) {
      sumX += i;
      sumY += values[i];
      sumXY += i * values[i];
      sumX2 += i * i;
    }
    
    const slope = (n * sumXY - sumX * sumY) / (n * sumX2 - sumX * sumX);
    return slope;
  }
}

/**
 * Alert manager
 */
class AlertManager {
  constructor(private thresholds: ThresholdConfig) {}
  
  /**
   * Check thresholds and generate alerts
   */
  checkThresholds(metrics: PerformanceMetrics): Alert[] {
    const alerts: Alert[] = [];
    
    // Check CPU threshold
    if (metrics.cpu.usage > this.thresholds.cpuUsage) {
      alerts.push({
        id: `alert_cpu_${Date.now()}`,
        timestamp: Date.now(),
        severity: AlertSeverity.WARNING,
        category: 'cpu',
        message: `CPU usage (${metrics.cpu.usage.toFixed(1)}%) exceeds threshold (${this.thresholds.cpuUsage}%)`,
        resolved: false
      });
    }
    
    // Check memory threshold
    const memoryUsage = (metrics.memory.used / metrics.memory.total) * 100;
    if (memoryUsage > this.thresholds.memoryUsage) {
      alerts.push({
        id: `alert_memory_${Date.now()}`,
        timestamp: Date.now(),
        severity: AlertSeverity.WARNING,
        category: 'memory',
        message: `Memory usage (${memoryUsage.toFixed(1)}%) exceeds threshold (${this.thresholds.memoryUsage}%)`,
        resolved: false
      });
    }
    
    // Check storage threshold
    const storageUsage = (metrics.storage.used / metrics.storage.quota) * 100;
    if (storageUsage > this.thresholds.storageUsage) {
      alerts.push({
        id: `alert_storage_${Date.now()}`,
        timestamp: Date.now(),
        severity: AlertSeverity.ERROR,
        category: 'storage',
        message: `Storage usage (${storageUsage.toFixed(1)}%) exceeds threshold (${this.thresholds.storageUsage}%)`,
        resolved: false
      });
    }
    
    return alerts;
  }
}

/**
 * Anomaly definition
 */
interface Anomaly {
  type: string;
  severity: AlertSeverity;
  message: string;
  details?: any;
}

/**
 * Dashboard summary
 */
export interface DashboardSummary {
  status: 'healthy' | 'degraded' | 'critical' | 'unknown';
  metrics: PerformanceMetrics | null;
  alerts: {
    total: number;
    active: number;
    critical: number;
    errors: number;
    warnings: number;
  };
  health: number; // 0-100 score
  uptime: number;
}

// Export singleton instance
export const telemetryDashboard = (
  integrityManager: DataIntegrityManager,
  p2pManager: P2PSyncManager
) => new TelemetryDashboard(integrityManager, p2pManager);