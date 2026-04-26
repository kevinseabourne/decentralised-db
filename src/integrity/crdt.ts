/**
 * Conflict-free Replicated Data Types (CRDT) Implementation
 * Enables automatic conflict resolution in distributed systems
 * 
 * Implemented CRDTs:
 * - G-Counter: Grow-only counter
 * - PN-Counter: Increment/decrement counter  
 * - LWW-Register: Last-Write-Wins register
 * - OR-Set: Observed-Remove Set
 * - RGA: Replicated Growable Array (for ordered lists)
 */

/**
 * Vector Clock for causality tracking
 */
export class VectorClock {
  private clock: Map<string, number>;
  
  constructor(nodeId?: string) {
    this.clock = new Map();
    if (nodeId) {
      this.clock.set(nodeId, 0);
    }
  }
  
  /**
   * Increment clock for a node
   */
  increment(nodeId: string): void {
    const current = this.clock.get(nodeId) || 0;
    this.clock.set(nodeId, current + 1);
  }
  
  /**
   * Get clock value for a node
   */
  get(nodeId: string): number {
    return this.clock.get(nodeId) || 0;
  }
  
  /**
   * Merge with another vector clock
   */
  merge(other: VectorClock): void {
    for (const [nodeId, value] of other.clock) {
      const current = this.clock.get(nodeId) || 0;
      this.clock.set(nodeId, Math.max(current, value));
    }
  }
  
  /**
   * Compare two vector clocks
   */
  compare(other: VectorClock): 'before' | 'after' | 'concurrent' | 'equal' {
    let isBefore = false;
    let isAfter = false;
    
    // Check all nodes in both clocks
    const allNodes = new Set([...this.clock.keys(), ...other.clock.keys()]);
    
    for (const nodeId of allNodes) {
      const thisValue = this.get(nodeId);
      const otherValue = other.get(nodeId);
      
      if (thisValue < otherValue) {
        isBefore = true;
      } else if (thisValue > otherValue) {
        isAfter = true;
      }
    }
    
    if (isBefore && !isAfter) return 'before';
    if (!isBefore && isAfter) return 'after';
    if (!isBefore && !isAfter) return 'equal';
    return 'concurrent';
  }
  
  /**
   * Check if this clock happens-before other
   */
  happensBefore(other: VectorClock): boolean {
    const comparison = this.compare(other);
    return comparison === 'before' || comparison === 'equal';
  }
  
  /**
   * Clone the vector clock
   */
  clone(): VectorClock {
    const cloned = new VectorClock();
    cloned.clock = new Map(this.clock);
    return cloned;
  }
  
  /**
   * Convert to JSON
   */
  toJSON(): Record<string, number> {
    return Object.fromEntries(this.clock);
  }
  
  /**
   * Create from JSON
   */
  static fromJSON(json: Record<string, number>): VectorClock {
    const clock = new VectorClock();
    clock.clock = new Map(Object.entries(json));
    return clock;
  }
}

/**
 * G-Counter: Grow-only counter
 * Can only increment, never decrement
 */
export class GCounter {
  private counts: Map<string, number>;
  
  constructor(private nodeId: string) {
    this.counts = new Map();
    this.counts.set(nodeId, 0);
  }
  
  /**
   * Increment the counter
   */
  increment(value: number = 1): void {
    if (value < 0) {
      throw new Error('G-Counter can only increment with positive values');
    }
    const current = this.counts.get(this.nodeId) || 0;
    this.counts.set(this.nodeId, current + value);
  }
  
  /**
   * Get the total value
   */
  value(): number {
    let sum = 0;
    for (const count of this.counts.values()) {
      sum += count;
    }
    return sum;
  }
  
  /**
   * Merge with another G-Counter
   */
  merge(other: GCounter): void {
    for (const [nodeId, count] of other.counts) {
      const current = this.counts.get(nodeId) || 0;
      this.counts.set(nodeId, Math.max(current, count));
    }
  }
  
  /**
   * Clone the counter
   */
  clone(): GCounter {
    const cloned = new GCounter(this.nodeId);
    cloned.counts = new Map(this.counts);
    return cloned;
  }
  
  /**
   * Serialize to JSON
   */
  toJSON(): { nodeId: string; counts: Record<string, number> } {
    return {
      nodeId: this.nodeId,
      counts: Object.fromEntries(this.counts)
    };
  }
  
  /**
   * Deserialize from JSON
   */
  static fromJSON(json: { nodeId: string; counts: Record<string, number> }): GCounter {
    const counter = new GCounter(json.nodeId);
    counter.counts = new Map(Object.entries(json.counts));
    return counter;
  }
}

/**
 * PN-Counter: Increment/decrement counter
 * Combines two G-Counters (positive and negative)
 */
export class PNCounter {
  private positive: GCounter;
  private negative: GCounter;
  
  constructor(private nodeId: string) {
    this.positive = new GCounter(nodeId);
    this.negative = new GCounter(nodeId);
  }
  
  /**
   * Increment the counter
   */
  increment(value: number = 1): void {
    if (value < 0) {
      this.negative.increment(Math.abs(value));
    } else {
      this.positive.increment(value);
    }
  }
  
  /**
   * Decrement the counter
   */
  decrement(value: number = 1): void {
    this.negative.increment(value);
  }
  
  /**
   * Get the total value
   */
  value(): number {
    return this.positive.value() - this.negative.value();
  }
  
  /**
   * Merge with another PN-Counter
   */
  merge(other: PNCounter): void {
    this.positive.merge(other.positive);
    this.negative.merge(other.negative);
  }
  
  /**
   * Clone the counter
   */
  clone(): PNCounter {
    const cloned = new PNCounter(this.nodeId);
    cloned.positive = this.positive.clone();
    cloned.negative = this.negative.clone();
    return cloned;
  }
  
  /**
   * Serialize to JSON
   */
  toJSON(): any {
    return {
      nodeId: this.nodeId,
      positive: this.positive.toJSON(),
      negative: this.negative.toJSON()
    };
  }
  
  /**
   * Deserialize from JSON
   */
  static fromJSON(json: any): PNCounter {
    const counter = new PNCounter(json.nodeId);
    counter.positive = GCounter.fromJSON(json.positive);
    counter.negative = GCounter.fromJSON(json.negative);
    return counter;
  }
}

/**
 * LWW-Register: Last-Write-Wins Register
 * Resolves conflicts by timestamp
 */
export class LWWRegister<T> {
  private timestamp: number;
  private nodeId: string;
  private _value: T | undefined;
  
  constructor(nodeId: string, value?: T) {
    this.nodeId = nodeId;
    this.timestamp = Date.now();
    this._value = value;
  }
  
  /**
   * Set a new value
   */
  set(value: T): void {
    this.timestamp = Date.now();
    this._value = value;
  }
  
  /**
   * Get the current value
   */
  get(): T | undefined {
    return this._value;
  }
  
  /**
   * Merge with another LWW-Register
   */
  merge(other: LWWRegister<T>): void {
    if (other.timestamp > this.timestamp) {
      this.timestamp = other.timestamp;
      this._value = other._value;
      this.nodeId = other.nodeId;
    } else if (other.timestamp === this.timestamp && other.nodeId > this.nodeId) {
      // Tie-breaker using node ID
      this._value = other._value;
      this.nodeId = other.nodeId;
    }
  }
  
  /**
   * Clone the register
   */
  clone(): LWWRegister<T> {
    const cloned = new LWWRegister<T>(this.nodeId, this._value);
    cloned.timestamp = this.timestamp;
    return cloned;
  }
  
  /**
   * Serialize to JSON
   */
  toJSON(): any {
    return {
      nodeId: this.nodeId,
      timestamp: this.timestamp,
      value: this._value
    };
  }
  
  /**
   * Deserialize from JSON
   */
  static fromJSON<T>(json: any): LWWRegister<T> {
    const register = new LWWRegister<T>(json.nodeId, json.value);
    register.timestamp = json.timestamp;
    return register;
  }
}

/**
 * OR-Set: Observed-Remove Set
 * Adds are uniquely tagged, removes only affect observed adds
 */
export class ORSet<T> {
  private adds: Map<string, Set<T>>;
  private removes: Map<string, Set<T>>;
  private vectorClock: VectorClock;
  
  constructor(private nodeId: string) {
    this.adds = new Map();
    this.removes = new Map();
    this.vectorClock = new VectorClock(nodeId);
  }
  
  /**
   * Add an element to the set
   */
  add(element: T): void {
    this.vectorClock.increment(this.nodeId);
    const tag = `${this.nodeId}:${this.vectorClock.get(this.nodeId)}`;
    
    if (!this.adds.has(tag)) {
      this.adds.set(tag, new Set());
    }
    this.adds.get(tag)!.add(element);
  }
  
  /**
   * Remove an element from the set
   */
  remove(element: T): void {
    // Remove all observed tags for this element
    for (const [tag, elements] of this.adds) {
      if (elements.has(element)) {
        if (!this.removes.has(tag)) {
          this.removes.set(tag, new Set());
        }
        this.removes.get(tag)!.add(element);
      }
    }
  }
  
  /**
   * Check if element exists in the set
   */
  has(element: T): boolean {
    for (const [tag, elements] of this.adds) {
      if (elements.has(element)) {
        const removed = this.removes.get(tag);
        if (!removed || !removed.has(element)) {
          return true;
        }
      }
    }
    return false;
  }
  
  /**
   * Get all elements in the set
   */
  values(): T[] {
    const result = new Set<T>();
    
    for (const [tag, elements] of this.adds) {
      const removed = this.removes.get(tag);
      for (const element of elements) {
        if (!removed || !removed.has(element)) {
          result.add(element);
        }
      }
    }
    
    return Array.from(result);
  }
  
  /**
   * Merge with another OR-Set
   */
  merge(other: ORSet<T>): void {
    // Merge adds
    for (const [tag, elements] of other.adds) {
      if (!this.adds.has(tag)) {
        this.adds.set(tag, new Set());
      }
      for (const element of elements) {
        this.adds.get(tag)!.add(element);
      }
    }
    
    // Merge removes
    for (const [tag, elements] of other.removes) {
      if (!this.removes.has(tag)) {
        this.removes.set(tag, new Set());
      }
      for (const element of elements) {
        this.removes.get(tag)!.add(element);
      }
    }
    
    // Merge vector clocks
    this.vectorClock.merge(other.vectorClock);
  }
  
  /**
   * Get size of the set
   */
  size(): number {
    return this.values().length;
  }
  
  /**
   * Clear the set
   */
  clear(): void {
    // Remove all elements
    for (const element of this.values()) {
      this.remove(element);
    }
  }

  /**
   * Serialize to JSON
   */
  toJSON(): {
    nodeId: string;
    adds: Array<[string, T[]]>;
    removes: Array<[string, T[]]>;
    vectorClock: Record<string, number>;
  } {
    return {
      nodeId: this.nodeId,
      adds: Array.from(this.adds.entries(), ([tag, elements]) => [tag, Array.from(elements)]),
      removes: Array.from(this.removes.entries(), ([tag, elements]) => [tag, Array.from(elements)]),
      vectorClock: this.vectorClock.toJSON(),
    };
  }

  /**
   * Deserialize from JSON
   */
  static fromJSON<T>(json: {
    nodeId: string;
    adds?: Array<[string, T[]]>;
    removes?: Array<[string, T[]]>;
    vectorClock?: Record<string, number>;
  }): ORSet<T> {
    const set = new ORSet<T>(json.nodeId);
    set.adds = new Map(
      (json.adds ?? []).map(([tag, elements]) => [tag, new Set(elements)])
    );
    set.removes = new Map(
      (json.removes ?? []).map(([tag, elements]) => [tag, new Set(elements)])
    );
    if (json.vectorClock) {
      set.vectorClock = VectorClock.fromJSON(json.vectorClock);
    }
    return set;
  }
}

/**
 * RGA: Replicated Growable Array
 * For ordered lists with concurrent editing
 */
export class RGA<T> {
  private tombstones: Set<string>;
  private elements: Map<string, { value: T; next: string | null; timestamp: number }>;
  private head: string | null;
  private vectorClock: VectorClock;
  
  constructor(private nodeId: string) {
    this.tombstones = new Set();
    this.elements = new Map();
    this.head = null;
    this.vectorClock = new VectorClock(nodeId);
  }
  
  /**
   * Insert element at index
   */
  insert(index: number, value: T): void {
    this.vectorClock.increment(this.nodeId);
    const timestamp = Date.now();
    const id = `${this.nodeId}:${this.vectorClock.get(this.nodeId)}:${timestamp}`;
    
    let current = this.head;
    let prev: string | null = null;
    let currentIndex = 0;
    
    // Find position
    while (current !== null && currentIndex < index) {
      if (!this.tombstones.has(current)) {
        currentIndex++;
      }
      prev = current;
      current = this.elements.get(current)?.next || null;
    }
    
    // Insert element
    this.elements.set(id, {
      value,
      next: current,
      timestamp
    });
    
    if (prev === null) {
      this.head = id;
    } else {
      const prevElement = this.elements.get(prev);
      if (prevElement) {
        prevElement.next = id;
      }
    }
  }
  
  /**
   * Remove element at index
   */
  remove(index: number): void {
    let current = this.head;
    let currentIndex = 0;
    
    while (current !== null) {
      if (!this.tombstones.has(current)) {
        if (currentIndex === index) {
          this.tombstones.add(current);
          return;
        }
        currentIndex++;
      }
      current = this.elements.get(current)?.next || null;
    }
  }
  
  /**
   * Get element at index
   */
  get(index: number): T | undefined {
    let current = this.head;
    let currentIndex = 0;
    
    while (current !== null) {
      if (!this.tombstones.has(current)) {
        if (currentIndex === index) {
          return this.elements.get(current)?.value;
        }
        currentIndex++;
      }
      current = this.elements.get(current)?.next || null;
    }
    
    return undefined;
  }
  
  /**
   * Get all elements as array
   */
  toArray(): T[] {
    const result: T[] = [];
    let current = this.head;
    
    while (current !== null) {
      if (!this.tombstones.has(current)) {
        const element = this.elements.get(current);
        if (element) {
          result.push(element.value);
        }
      }
      current = this.elements.get(current)?.next || null;
    }
    
    return result;
  }
  
  /**
   * Merge with another RGA
   */
  merge(other: RGA<T>): void {
    // Merge elements
    for (const [id, element] of other.elements) {
      if (!this.elements.has(id)) {
        this.elements.set(id, { ...element });
      }
    }
    
    // Merge tombstones
    for (const tombstone of other.tombstones) {
      this.tombstones.add(tombstone);
    }
    
    // Merge vector clocks
    this.vectorClock.merge(other.vectorClock);
    
    // Rebuild linked list
    this.rebuild();
  }
  
  /**
   * Rebuild the linked list after merge
   */
  private rebuild(): void {
    const sortedElements = Array.from(this.elements.entries()).sort((a, b) => {
      const aTimestamp = a[1].timestamp;
      const bTimestamp = b[1].timestamp;
      if (aTimestamp !== bTimestamp) {
        return aTimestamp - bTimestamp;
      }
      return a[0].localeCompare(b[0]); // Tie-breaker using ID
    });
    
    this.head = sortedElements.length > 0 ? sortedElements[0][0] : null;
    
    for (let i = 0; i < sortedElements.length - 1; i++) {
      const currentId = sortedElements[i][0];
      const nextId = sortedElements[i + 1][0];
      const currentElement = this.elements.get(currentId);
      if (currentElement) {
        currentElement.next = nextId;
      }
    }
    
    if (sortedElements.length > 0) {
      const lastId = sortedElements[sortedElements.length - 1][0];
      const lastElement = this.elements.get(lastId);
      if (lastElement) {
        lastElement.next = null;
      }
    }
  }
  
  /**
   * Get length of array (excluding tombstones)
   */
  length(): number {
    return this.toArray().length;
  }

  /**
   * Serialize to JSON
   */
  toJSON(): {
    nodeId: string;
    tombstones: string[];
    elements: Array<[string, { value: T; next: string | null; timestamp: number }]>;
    head: string | null;
    vectorClock: Record<string, number>;
  } {
    return {
      nodeId: this.nodeId,
      tombstones: Array.from(this.tombstones),
      elements: Array.from(this.elements.entries(), ([id, element]) => [id, { ...element }]),
      head: this.head,
      vectorClock: this.vectorClock.toJSON(),
    };
  }

  /**
   * Deserialize from JSON
   */
  static fromJSON<T>(json: {
    nodeId: string;
    tombstones?: string[];
    elements?: Array<[string, { value: T; next: string | null; timestamp: number }]>;
    head?: string | null;
    vectorClock?: Record<string, number>;
  }): RGA<T> {
    const rga = new RGA<T>(json.nodeId);
    rga.tombstones = new Set(json.tombstones ?? []);
    rga.elements = new Map(
      (json.elements ?? []).map(([id, element]) => [id, { ...element }])
    );
    rga.head = json.head ?? null;
    if (json.vectorClock) {
      rga.vectorClock = VectorClock.fromJSON(json.vectorClock);
    }
    return rga;
  }
}

/**
 * CRDT Document: Combines multiple CRDTs for a complete document
 */
export class CRDTDocument {
  private fields: Map<string, any>;
  private vectorClock: VectorClock;
  
  constructor(private nodeId: string) {
    this.fields = new Map();
    this.vectorClock = new VectorClock(nodeId);
  }
  
  /**
   * Set a field with automatic CRDT selection
   */
  setField<T>(key: string, value: T, type: 'lww' | 'counter' | 'set' | 'list' = 'lww'): void {
    this.vectorClock.increment(this.nodeId);
    
    switch (type) {
      case 'counter':
        if (!this.fields.has(key)) {
          this.fields.set(key, new PNCounter(this.nodeId));
        }
        const counter = this.fields.get(key) as PNCounter;
        counter.increment(value as any);
        break;
      
      case 'set':
        if (!this.fields.has(key)) {
          this.fields.set(key, new ORSet<T>(this.nodeId));
        }
        const set = this.fields.get(key) as ORSet<T>;
        if (Array.isArray(value)) {
          for (const item of value) {
            set.add(item);
          }
        } else {
          set.add(value);
        }
        break;
      
      case 'list':
        if (!this.fields.has(key)) {
          this.fields.set(key, new RGA<T>(this.nodeId));
        }
        const list = this.fields.get(key) as RGA<T>;
        if (Array.isArray(value)) {
          for (const item of value) {
            list.insert(list.length(), item);
          }
        } else {
          list.insert(list.length(), value);
        }
        break;
      
      case 'lww':
      default:
        if (!this.fields.has(key)) {
          this.fields.set(key, new LWWRegister<T>(this.nodeId));
        }
        const register = this.fields.get(key) as LWWRegister<T>;
        register.set(value);
        break;
    }
  }
  
  /**
   * Get a field value
   */
  getField<T>(key: string): T | undefined {
    const field = this.fields.get(key);
    if (!field) return undefined;
    
    if (field instanceof LWWRegister) {
      return field.get();
    } else if (field instanceof PNCounter) {
      return field.value() as any;
    } else if (field instanceof ORSet) {
      return field.values() as any;
    } else if (field instanceof RGA) {
      return field.toArray() as any;
    }
    
    return field;
  }
  
  /**
   * Merge with another CRDT document
   */
  merge(other: CRDTDocument): void {
    this.vectorClock.merge(other.vectorClock);
    
    for (const [key, otherField] of other.fields) {
      const thisField = this.fields.get(key);
      
      if (!thisField) {
        // Field doesn't exist, copy it
        this.fields.set(key, otherField);
      } else {
        // Merge fields
        if (thisField.merge && typeof thisField.merge === 'function') {
          thisField.merge(otherField);
        }
      }
    }
  }
  
  /**
   * Get all field keys
   */
  keys(): string[] {
    return Array.from(this.fields.keys());
  }
  
  /**
   * Convert to plain object
   */
  toObject(): Record<string, any> {
    const result: Record<string, any> = {};
    
    for (const [key, field] of this.fields) {
      if (field instanceof LWWRegister) {
        result[key] = field.get();
      } else if (field instanceof PNCounter) {
        result[key] = field.value();
      } else if (field instanceof ORSet) {
        result[key] = field.values();
      } else if (field instanceof RGA) {
        result[key] = field.toArray();
      } else {
        result[key] = field;
      }
    }
    
    return result;
  }

  toJSON(): {
    nodeId: string;
    fields: Record<
      string,
      { type: 'lww' | 'counter' | 'set' | 'list' | 'raw'; state?: any; value?: any }
    >;
    vectorClock: Record<string, number>;
  } {
    const fields: Record<
      string,
      { type: 'lww' | 'counter' | 'set' | 'list' | 'raw'; state?: any; value?: any }
    > = {};

    for (const [key, field] of this.fields) {
      if (field instanceof LWWRegister) {
        fields[key] = { type: 'lww', state: field.toJSON() };
      } else if (field instanceof PNCounter) {
        fields[key] = { type: 'counter', state: field.toJSON() };
      } else if (field instanceof ORSet) {
        fields[key] = { type: 'set', state: field.toJSON() };
      } else if (field instanceof RGA) {
        fields[key] = { type: 'list', state: field.toJSON() };
      } else {
        fields[key] = { type: 'raw', value: field };
      }
    }

    return {
      nodeId: this.nodeId,
      fields,
      vectorClock: this.vectorClock.toJSON(),
    };
  }

  static fromJSON(json: {
    nodeId?: string;
    fields?: Record<
      string,
      { type?: 'lww' | 'counter' | 'set' | 'list' | 'raw'; state?: any; value?: any } | any
    >;
    vectorClock?: Record<string, number>;
  }): CRDTDocument {
    const nodeId = typeof json?.nodeId === 'string' ? json.nodeId : 'remote';
    const document = new CRDTDocument(nodeId);

    for (const [key, entry] of Object.entries(json?.fields ?? {})) {
      if (!entry || typeof entry !== 'object' || !('type' in entry)) {
        document.setField(key, entry);
        continue;
      }

      switch (entry.type) {
        case 'counter':
          if (entry.state) {
            document.fields.set(key, PNCounter.fromJSON(entry.state));
          } else {
            document.setField(key, Number(entry.value) || 0, 'counter');
          }
          break;
        case 'set':
          if (entry.state) {
            document.fields.set(key, ORSet.fromJSON(entry.state));
          } else {
            document.setField(key, Array.isArray(entry.value) ? entry.value : [], 'set');
          }
          break;
        case 'list':
          if (entry.state) {
            document.fields.set(key, RGA.fromJSON(entry.state));
          } else {
            document.setField(key, Array.isArray(entry.value) ? entry.value : [entry.value], 'list');
          }
          break;
        case 'raw':
          document.fields.set(key, entry.value);
          break;
        case 'lww':
        default:
          if (entry.state) {
            document.fields.set(key, LWWRegister.fromJSON(entry.state));
          } else {
            document.setField(key, entry.value, 'lww');
          }
          break;
      }
    }

    if (json?.vectorClock) {
      document.vectorClock = VectorClock.fromJSON(json.vectorClock);
    }

    return document;
  }
  
  /**
   * Get vector clock
   */
  getClock(): VectorClock {
    return this.vectorClock.clone();
  }
}

// Export singleton instances for common use
export const createGCounter = (nodeId: string) => new GCounter(nodeId);
export const createPNCounter = (nodeId: string) => new PNCounter(nodeId);
export const createLWWRegister = <T>(nodeId: string, value?: T) => new LWWRegister<T>(nodeId, value);
export const createORSet = <T>(nodeId: string) => new ORSet<T>(nodeId);
export const createRGA = <T>(nodeId: string) => new RGA<T>(nodeId);
export const createCRDTDocument = (nodeId: string) => new CRDTDocument(nodeId);
