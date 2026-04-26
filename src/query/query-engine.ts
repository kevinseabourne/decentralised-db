/**
 * Query Engine for Decentralized Database
 * Provides SQL-like querying capabilities with indexing and full-text search
 * Optimized for both structured data and media files including audio
 */

import { audioStorage, AudioMetadata } from '../storage/audio/audio-storage-manager';

// Query types
export type QueryOperator = '=' | '!=' | '>' | '<' | '>=' | '<=' | 'LIKE' | 'IN' | 'NOT IN' | 'BETWEEN' | 'IS NULL' | 'IS NOT NULL';
export type LogicalOperator = 'AND' | 'OR' | 'NOT';
export type OrderDirection = 'ASC' | 'DESC';
export type JoinType = 'INNER' | 'LEFT' | 'RIGHT' | 'FULL';

// Data types
export type DataType = 'string' | 'number' | 'boolean' | 'date' | 'array' | 'object' | 'binary';

// Query condition
export interface QueryCondition {
  field: string;
  operator: QueryOperator;
  value: any;
  dataType?: DataType;
}

// Complex query with logical operators
export interface ComplexCondition {
  logic: LogicalOperator;
  conditions: (QueryCondition | ComplexCondition)[];
}

// Query options
export interface QueryOptions {
  select?: string[]; // Fields to select
  where?: QueryCondition | ComplexCondition;
  orderBy?: { field: string; direction: OrderDirection }[];
  groupBy?: string[];
  having?: QueryCondition | ComplexCondition;
  limit?: number;
  offset?: number;
  distinct?: boolean;
  joins?: JoinConfig[];
  fullTextSearch?: { fields: string[]; query: string };
}

// Join configuration
export interface JoinConfig {
  collection: string;
  type: JoinType;
  on: { left: string; right: string };
  alias?: string;
}

// Index definition
export interface IndexDefinition {
  name: string;
  collection: string;
  fields: string[];
  unique?: boolean;
  sparse?: boolean; // Don't index documents missing the field
  partial?: QueryCondition; // Partial index with condition
  fullText?: boolean; // Full-text search index
}

// Query result
export interface QueryResult<T = any> {
  data: T[];
  count: number;
  executionTime: number;
  indexesUsed: string[];
  cached: boolean;
}

// Aggregation operations
export type AggregateFunction = 'COUNT' | 'SUM' | 'AVG' | 'MIN' | 'MAX' | 'FIRST' | 'LAST';

export interface AggregateConfig {
  function: AggregateFunction;
  field?: string;
  alias: string;
}

// Collection schema
export interface CollectionSchema {
  name: string;
  fields: Record<string, FieldDefinition>;
  indexes: IndexDefinition[];
  primaryKey?: string;
  timestamps?: boolean;
}

export interface FieldDefinition {
  type: DataType;
  required?: boolean;
  unique?: boolean;
  default?: any;
  index?: boolean;
  fullText?: boolean;
}

/**
 * B-Tree implementation for indexing
 */
class BTreeNode<K, V> {
  keys: K[] = [];
  values: V[][] = []; // Multiple values per key for non-unique indexes
  children: BTreeNode<K, V>[] = [];
  leaf: boolean = true;
  
  constructor(public degree: number) {}
  
  insert(key: K, value: V): void {
    const index = this.keys.findIndex(k => k >= key);
    
    if (index === -1) {
      this.keys.push(key);
      this.values.push([value]);
    } else if (this.keys[index] === key) {
      this.values[index].push(value);
    } else {
      this.keys.splice(index, 0, key);
      this.values.splice(index, 0, [value]);
    }
  }
  
  search(key: K): V[] | null {
    const index = this.keys.findIndex(k => k >= key);
    
    if (index !== -1 && this.keys[index] === key) {
      return this.values[index];
    }
    
    if (this.leaf) {
      return null;
    }
    
    const childIndex = index === -1 ? this.keys.length : index;
    return this.children[childIndex]?.search(key) || null;
  }
  
  range(min: K, max: K): V[] {
    const result: V[] = [];
    
    for (let i = 0; i < this.keys.length; i++) {
      if (this.keys[i] >= min && this.keys[i] <= max) {
        result.push(...this.values[i]);
      }
    }
    
    if (!this.leaf) {
      for (const child of this.children) {
        result.push(...child.range(min, max));
      }
    }
    
    return result;
  }
}

/**
 * Index manager for efficient querying
 */
class IndexManager {
  private indexes = new Map<string, BTreeNode<any, string>>(); // index name -> B-tree
  private fullTextIndexes = new Map<string, Map<string, Set<string>>>(); // index name -> term -> document IDs
  
  /**
   * Create an index
   */
  createIndex(definition: IndexDefinition, documents: any[]): void {
    console.log(`📇 Creating index: ${definition.name}`);
    
    if (definition.fullText) {
      this.createFullTextIndex(definition, documents);
    } else {
      this.createBTreeIndex(definition, documents);
    }
  }
  
  private createBTreeIndex(definition: IndexDefinition, documents: any[]): void {
    const btree = new BTreeNode<any, string>(100); // degree 100 B-tree
    
    for (const doc of documents) {
      if (!doc.id) continue;
      
      // Handle composite indexes
      if (definition.fields.length === 1) {
        const value = this.getFieldValue(doc, definition.fields[0]);
        if (value !== undefined && (!definition.sparse || value !== null)) {
          btree.insert(value, doc.id);
        }
      } else {
        const compositeKey = definition.fields.map(field => 
          this.getFieldValue(doc, field)
        ).join('_');
        btree.insert(compositeKey, doc.id);
      }
    }
    
    this.indexes.set(definition.name, btree);
  }
  
  private createFullTextIndex(definition: IndexDefinition, documents: any[]): void {
    const index = new Map<string, Set<string>>();
    
    for (const doc of documents) {
      if (!doc.id) continue;
      
      for (const field of definition.fields) {
        const text = this.getFieldValue(doc, field);
        if (typeof text === 'string') {
          const terms = this.tokenize(text.toLowerCase());
          
          for (const term of terms) {
            if (!index.has(term)) {
              index.set(term, new Set());
            }
            index.get(term)!.add(doc.id);
          }
        }
      }
    }
    
    this.fullTextIndexes.set(definition.name, index);
  }
  
  /**
   * Search using an index
   */
  searchIndex(indexName: string, condition: QueryCondition): string[] {
    const btree = this.indexes.get(indexName);
    if (!btree) return [];
    
    switch (condition.operator) {
      case '=':
        return btree.search(condition.value) || [];
      
      case '>':
      case '>=':
      case '<':
      case '<=':
        // For range queries, would need to implement properly
        return [];
      
      case 'BETWEEN':
        if (Array.isArray(condition.value) && condition.value.length === 2) {
          return btree.range(condition.value[0], condition.value[1]);
        }
        return [];
      
      default:
        return [];
    }
  }
  
  /**
   * Full-text search
   */
  fullTextSearch(indexName: string, query: string): string[] {
    const index = this.fullTextIndexes.get(indexName);
    if (!index) return [];
    
    const terms = this.tokenize(query.toLowerCase());
    const resultSets = terms.map(term => index.get(term) || new Set<string>());
    
    if (resultSets.length === 0) return [];
    
    // Intersection of all term results
    let intersection = new Set(resultSets[0]);
    for (let i = 1; i < resultSets.length; i++) {
      intersection = new Set([...intersection].filter(x => resultSets[i].has(x)));
    }
    
    return Array.from(intersection);
  }
  
  private getFieldValue(obj: any, field: string): any {
    const parts = field.split('.');
    let value = obj;
    
    for (const part of parts) {
      value = value?.[part];
      if (value === undefined) break;
    }
    
    return value;
  }
  
  private tokenize(text: string): string[] {
    // Simple tokenization - in production, use a proper tokenizer
    return text
      .split(/\s+/)
      .filter(token => token.length > 2)
      .map(token => token.replace(/[^a-z0-9]/gi, ''));
  }
}

/**
 * Query planner for optimization
 */
class QueryPlanner {
  constructor(private indexManager: IndexManager) {}
  
  /**
   * Create an execution plan for a query
   */
  plan(query: QueryOptions, availableIndexes: IndexDefinition[]): ExecutionPlan {
    const plan: ExecutionPlan = {
      steps: [],
      estimatedCost: 0,
      indexesUsed: []
    };
    
    // 1. Determine if we can use indexes for WHERE clause
    if (query.where) {
      const indexStep = this.planIndexUsage(query.where, availableIndexes);
      if (indexStep) {
        plan.steps.push(indexStep);
        plan.indexesUsed.push(indexStep.index!);
      } else {
        plan.steps.push({ type: 'full-scan', cost: 1000 });
      }
    }
    
    // 2. Plan joins if any
    if (query.joins) {
      for (const join of query.joins) {
        plan.steps.push({
          type: 'join',
          joinType: join.type,
          cost: 500
        });
      }
    }
    
    // 3. Plan sorting if needed
    if (query.orderBy) {
      const sortIndex = this.findSortIndex(query.orderBy, availableIndexes);
      if (sortIndex) {
        plan.steps.push({ type: 'index-sort', index: sortIndex.name, cost: 10 });
        plan.indexesUsed.push(sortIndex.name);
      } else {
        plan.steps.push({ type: 'sort', cost: 100 });
      }
    }
    
    // 4. Plan grouping
    if (query.groupBy) {
      plan.steps.push({ type: 'group', cost: 200 });
    }
    
    // Calculate total cost
    plan.estimatedCost = plan.steps.reduce((sum, step) => sum + step.cost, 0);
    
    return plan;
  }
  
  private planIndexUsage(
    condition: QueryCondition | ComplexCondition,
    indexes: IndexDefinition[]
  ): ExecutionStep | null {
    if ('field' in condition) {
      // Simple condition
      const index = indexes.find(idx => 
        idx.fields.length === 1 && idx.fields[0] === condition.field
      );
      
      if (index) {
        return {
          type: 'index-scan',
          index: index.name,
          cost: 10
        };
      }
    }
    
    return null;
  }
  
  private findSortIndex(
    orderBy: { field: string; direction: OrderDirection }[],
    indexes: IndexDefinition[]
  ): IndexDefinition | null {
    if (orderBy.length !== 1) return null;
    
    return indexes.find(idx => 
      idx.fields.length === 1 && idx.fields[0] === orderBy[0].field
    ) || null;
  }
}

interface ExecutionPlan {
  steps: ExecutionStep[];
  estimatedCost: number;
  indexesUsed: string[];
}

interface ExecutionStep {
  type: 'full-scan' | 'index-scan' | 'join' | 'sort' | 'index-sort' | 'group';
  index?: string;
  joinType?: JoinType;
  cost: number;
}

/**
 * Main Query Engine
 */
export class QueryEngine {
  private collections = new Map<string, any[]>(); // collection name -> documents
  private schemas = new Map<string, CollectionSchema>();
  private indexManager = new IndexManager();
  private planner = new QueryPlanner(this.indexManager);
  private queryCache = new Map<string, QueryResult>(); // Query result cache
  
  constructor() {
    // Initialize with audio collection
    this.registerAudioCollection();
  }
  
  /**
   * Register a collection with schema
   */
  registerCollection(schema: CollectionSchema): void {
    this.schemas.set(schema.name, schema);
    this.collections.set(schema.name, []);
    
    console.log(`📚 Registered collection: ${schema.name}`);
  }
  
  /**
   * Execute a query
   */
  async query<T = any>(
    collection: string,
    options: QueryOptions = {}
  ): Promise<QueryResult<T>> {
    const startTime = performance.now();
    
    // Check cache
    const cacheKey = this.getCacheKey(collection, options);
    const cached = this.queryCache.get(cacheKey);
    if (cached && Date.now() - cached.executionTime < 60000) {
      return { ...cached, cached: true };
    }
    
    // Get collection data
    let documents = await this.getCollectionData(collection);
    
    // Create execution plan
    const schema = this.schemas.get(collection);
    const plan = schema ? 
      this.planner.plan(options, schema.indexes) : 
      { steps: [{ type: 'full-scan' as const, cost: 1000 }], estimatedCost: 1000, indexesUsed: [] };
    
    console.log(`🔍 Query plan for ${collection}:`, plan);
    
    // Execute query
    // 1. Apply WHERE conditions
    if (options.where) {
      documents = this.applyWhere(documents, options.where);
    }
    
    // 2. Apply full-text search
    if (options.fullTextSearch) {
      documents = this.applyFullTextSearch(documents, options.fullTextSearch);
    }
    
    // 3. Apply DISTINCT
    if (options.distinct) {
      documents = this.applyDistinct(documents);
    }
    
    // 4. Apply GROUP BY
    if (options.groupBy) {
      documents = this.applyGroupBy(documents, options.groupBy);
    }
    
    // 5. Apply HAVING (after grouping)
    if (options.having) {
      documents = this.applyWhere(documents, options.having);
    }
    
    // 6. Apply ORDER BY
    if (options.orderBy) {
      documents = this.applyOrderBy(documents, options.orderBy);
    }
    
    // 7. Apply LIMIT and OFFSET
    const totalCount = documents.length;
    if (options.offset) {
      documents = documents.slice(options.offset);
    }
    if (options.limit) {
      documents = documents.slice(0, options.limit);
    }
    
    // 8. Apply SELECT (projection)
    if (options.select && options.select.length > 0) {
      documents = this.applySelect(documents, options.select);
    }
    
    const result: QueryResult<T> = {
      data: documents as T[],
      count: totalCount,
      executionTime: performance.now() - startTime,
      indexesUsed: plan.indexesUsed,
      cached: false
    };
    
    // Cache result
    this.queryCache.set(cacheKey, result);
    
    return result;
  }
  
  /**
   * Insert documents into a collection
   */
  async insert(collection: string, documents: any | any[]): Promise<void> {
    const docs = Array.isArray(documents) ? documents : [documents];
    const coll = this.collections.get(collection) || [];
    
    // Add timestamps if configured
    const schema = this.schemas.get(collection);
    if (schema?.timestamps) {
      const now = Date.now();
      for (const doc of docs) {
        if (!doc.createdAt) doc.createdAt = now;
        doc.updatedAt = now;
      }
    }
    
    // Add IDs if missing
    for (const doc of docs) {
      if (!doc.id) {
        doc.id = this.generateId();
      }
    }
    
    coll.push(...docs);
    this.collections.set(collection, coll);
    
    // Update indexes
    if (schema) {
      for (const index of schema.indexes) {
        this.indexManager.createIndex(index, coll);
      }
    }
    
    // Clear cache for this collection
    this.clearCollectionCache(collection);
    
    console.log(`✅ Inserted ${docs.length} documents into ${collection}`);
  }
  
  /**
   * Update documents in a collection
   */
  async update(
    collection: string,
    where: QueryCondition | ComplexCondition,
    updates: any
  ): Promise<number> {
    const coll = this.collections.get(collection) || [];
    let updatedCount = 0;
    
    // Add update timestamp
    const schema = this.schemas.get(collection);
    if (schema?.timestamps) {
      updates.updatedAt = Date.now();
    }
    
    for (const doc of coll) {
      if (this.evaluateCondition(doc, where)) {
        Object.assign(doc, updates);
        updatedCount++;
      }
    }
    
    // Rebuild indexes if needed
    if (schema && updatedCount > 0) {
      for (const index of schema.indexes) {
        this.indexManager.createIndex(index, coll);
      }
    }
    
    // Clear cache
    this.clearCollectionCache(collection);
    
    console.log(`✅ Updated ${updatedCount} documents in ${collection}`);
    
    return updatedCount;
  }
  
  /**
   * Delete documents from a collection
   */
  async delete(
    collection: string,
    where: QueryCondition | ComplexCondition
  ): Promise<number> {
    const coll = this.collections.get(collection) || [];
    const originalLength = coll.length;
    
    const filtered = coll.filter(doc => !this.evaluateCondition(doc, where));
    const deletedCount = originalLength - filtered.length;
    
    this.collections.set(collection, filtered);
    
    // Rebuild indexes
    const schema = this.schemas.get(collection);
    if (schema && deletedCount > 0) {
      for (const index of schema.indexes) {
        this.indexManager.createIndex(index, filtered);
      }
    }
    
    // Clear cache
    this.clearCollectionCache(collection);
    
    console.log(`✅ Deleted ${deletedCount} documents from ${collection}`);
    
    return deletedCount;
  }
  
  /**
   * Aggregate functions
   */
  async aggregate(
    collection: string,
    pipeline: AggregateConfig[],
    options?: QueryOptions
  ): Promise<any[]> {
    let documents = await this.getCollectionData(collection);
    
    // Apply initial filtering
    if (options?.where) {
      documents = this.applyWhere(documents, options.where);
    }
    
    const results: any[] = [];
    
    for (const stage of pipeline) {
      switch (stage.function) {
        case 'COUNT':
          results.push({
            [stage.alias]: documents.length
          });
          break;
        
        case 'SUM':
          if (stage.field) {
            const sum = documents.reduce((acc, doc) => 
              acc + (this.getFieldValue(doc, stage.field!) || 0), 0
            );
            results.push({ [stage.alias]: sum });
          }
          break;
        
        case 'AVG':
          if (stage.field && documents.length > 0) {
            const sum = documents.reduce((acc, doc) => 
              acc + (this.getFieldValue(doc, stage.field!) || 0), 0
            );
            results.push({ [stage.alias]: sum / documents.length });
          }
          break;
        
        case 'MIN':
          if (stage.field && documents.length > 0) {
            const values = documents.map(doc => this.getFieldValue(doc, stage.field!));
            results.push({ [stage.alias]: Math.min(...values) });
          }
          break;
        
        case 'MAX':
          if (stage.field && documents.length > 0) {
            const values = documents.map(doc => this.getFieldValue(doc, stage.field!));
            results.push({ [stage.alias]: Math.max(...values) });
          }
          break;
      }
    }
    
    return results;
  }
  
  /**
   * Private helper methods
   */
  private async getCollectionData(collection: string): Promise<any[]> {
    // Special handling for audio collection
    if (collection === 'audio') {
      const audioFiles = await audioStorage.listAudioFiles();
      return audioFiles;
    }
    
    return this.collections.get(collection) || [];
  }
  
  private applyWhere(documents: any[], condition: QueryCondition | ComplexCondition): any[] {
    return documents.filter(doc => this.evaluateCondition(doc, condition));
  }
  
  private evaluateCondition(doc: any, condition: QueryCondition | ComplexCondition): boolean {
    if ('logic' in condition) {
      // Complex condition with logical operators
      switch (condition.logic) {
        case 'AND':
          return condition.conditions.every(cond => this.evaluateCondition(doc, cond));
        
        case 'OR':
          return condition.conditions.some(cond => this.evaluateCondition(doc, cond));
        
        case 'NOT':
          return !this.evaluateCondition(doc, condition.conditions[0]);
        
        default:
          return false;
      }
    } else {
      // Simple condition
      const value = this.getFieldValue(doc, condition.field);
      
      switch (condition.operator) {
        case '=':
          return value === condition.value;
        
        case '!=':
          return value !== condition.value;
        
        case '>':
          return value > condition.value;
        
        case '<':
          return value < condition.value;
        
        case '>=':
          return value >= condition.value;
        
        case '<=':
          return value <= condition.value;
        
        case 'LIKE':
          if (typeof value === 'string' && typeof condition.value === 'string') {
            const pattern = condition.value.replace(/%/g, '.*').replace(/_/g, '.');
            return new RegExp(`^${pattern}$`, 'i').test(value);
          }
          return false;
        
        case 'IN':
          return Array.isArray(condition.value) && condition.value.includes(value);
        
        case 'NOT IN':
          return Array.isArray(condition.value) && !condition.value.includes(value);
        
        case 'BETWEEN':
          return Array.isArray(condition.value) && 
                 condition.value.length === 2 &&
                 value >= condition.value[0] && 
                 value <= condition.value[1];
        
        case 'IS NULL':
          return value === null || value === undefined;
        
        case 'IS NOT NULL':
          return value !== null && value !== undefined;
        
        default:
          return false;
      }
    }
  }
  
  private applyFullTextSearch(
    documents: any[],
    search: { fields: string[]; query: string }
  ): any[] {
    const query = search.query.toLowerCase();
    
    return documents.filter(doc => {
      for (const field of search.fields) {
        const value = this.getFieldValue(doc, field);
        if (typeof value === 'string' && value.toLowerCase().includes(query)) {
          return true;
        }
      }
      return false;
    });
  }
  
  private applyDistinct(documents: any[]): any[] {
    const seen = new Set<string>();
    const result: any[] = [];
    
    for (const doc of documents) {
      const key = JSON.stringify(doc);
      if (!seen.has(key)) {
        seen.add(key);
        result.push(doc);
      }
    }
    
    return result;
  }
  
  private applyGroupBy(documents: any[], fields: string[]): any[] {
    const groups = new Map<string, any[]>();
    
    for (const doc of documents) {
      const key = fields.map(field => this.getFieldValue(doc, field)).join('_');
      
      if (!groups.has(key)) {
        groups.set(key, []);
      }
      groups.get(key)!.push(doc);
    }
    
    // Return first document from each group (simplified)
    return Array.from(groups.values()).map(group => group[0]);
  }
  
  private applyOrderBy(
    documents: any[],
    orderBy: { field: string; direction: OrderDirection }[]
  ): any[] {
    return documents.sort((a, b) => {
      for (const order of orderBy) {
        const aVal = this.getFieldValue(a, order.field);
        const bVal = this.getFieldValue(b, order.field);
        
        if (aVal < bVal) return order.direction === 'ASC' ? -1 : 1;
        if (aVal > bVal) return order.direction === 'ASC' ? 1 : -1;
      }
      return 0;
    });
  }
  
  private applySelect(documents: any[], fields: string[]): any[] {
    return documents.map(doc => {
      const result: any = {};
      
      for (const field of fields) {
        result[field] = this.getFieldValue(doc, field);
      }
      
      return result;
    });
  }
  
  private getFieldValue(obj: any, field: string): any {
    const parts = field.split('.');
    let value = obj;
    
    for (const part of parts) {
      value = value?.[part];
      if (value === undefined) break;
    }
    
    return value;
  }
  
  private getCacheKey(collection: string, options: QueryOptions): string {
    return `${collection}_${JSON.stringify(options)}`;
  }
  
  private clearCollectionCache(collection: string): void {
    for (const key of this.queryCache.keys()) {
      if (key.startsWith(collection)) {
        this.queryCache.delete(key);
      }
    }
  }
  
  private generateId(): string {
    return Date.now().toString(36) + Math.random().toString(36).substr(2);
  }
  
  /**
   * Register audio collection with schema
   */
  private registerAudioCollection(): void {
    this.registerCollection({
      name: 'audio',
      fields: {
        id: { type: 'string', required: true, unique: true },
        fileName: { type: 'string', required: true, index: true },
        format: { type: 'string', index: true },
        artist: { type: 'string', index: true, fullText: true },
        album: { type: 'string', index: true, fullText: true },
        title: { type: 'string', fullText: true },
        duration: { type: 'number', index: true },
        fileSize: { type: 'number', index: true },
        storedAt: { type: 'date', index: true }
      },
      indexes: [
        { name: 'audio_artist_idx', collection: 'audio', fields: ['artist'] },
        { name: 'audio_album_idx', collection: 'audio', fields: ['album'] },
        { name: 'audio_format_idx', collection: 'audio', fields: ['format'] },
        { name: 'audio_size_idx', collection: 'audio', fields: ['fileSize'] },
        { name: 'audio_text_idx', collection: 'audio', fields: ['artist', 'album', 'title'], fullText: true }
      ],
      primaryKey: 'id',
      timestamps: false // Already handled by audio storage
    });
  }
}

// Export singleton instance
export const queryEngine = new QueryEngine();