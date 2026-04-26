import { DecentralizedDB as CoreDecentralizedDB, type DecentralizedDBConfig } from './index';
import { CloudSync } from './sync/cloud-sync';
import { RealtimeSync } from './sync/realtime';

const DEFAULT_CLOUD_ENDPOINT = 'https://api.decentralised-db.com';

export interface CloudConfig extends Omit<DecentralizedDBConfig, 'cloudEndpoint'> {
  cloud?: boolean;
  apiKey?: string;
  endpoint?: string;
  cloudEndpoint?: string;
  storage?: 'indexeddb' | 'memory' | 'filesystem';
  p2p?: boolean;
}

function normalizeCloudConfig(config: CloudConfig): DecentralizedDBConfig {
  if (typeof config.apiKey === 'string' && config.apiKey.trim() !== '') {
    throw new Error(
      'API key cloud mode has been removed. Use cloudSync: true with cloudEndpoint and authenticate via the Web3 challenge flow.',
    );
  }

  const endpoint = typeof config.cloudEndpoint === 'string' && config.cloudEndpoint.trim() !== ''
    ? config.cloudEndpoint.trim()
    : typeof config.endpoint === 'string' && config.endpoint.trim() !== ''
      ? config.endpoint.trim()
      : '';
  const cloudRequested = config.cloudSync === true || config.cloud === true || endpoint.length > 0;

  return {
    name: config.name,
    encryption: config.encryption,
    cloudSync: cloudRequested,
    cloudEndpoint: cloudRequested ? (endpoint || DEFAULT_CLOUD_ENDPOINT) : undefined,
  };
}

export class DecentralisedDB extends CoreDecentralizedDB {
  constructor(config: CloudConfig = {}) {
    super(normalizeCloudConfig(config));
  }
}

export { CloudSync, RealtimeSync };
export type { DecentralizedDBConfig };
export default DecentralisedDB;
