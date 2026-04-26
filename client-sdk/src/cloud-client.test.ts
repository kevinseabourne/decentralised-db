import { describe, expect, it } from 'vitest';

import DecentralisedDB from './cloud-client';

describe('cloud client compatibility wrapper', () => {
  it('fails closed when legacy API key mode is requested', () => {
    expect(() => new DecentralisedDB({
      cloud: true,
      apiKey: 'sk_live_legacy-key',
    })).toThrow(/API key cloud mode has been removed/i);
  });

  it('maps endpoint-based cloud mode onto the current SDK surface', () => {
    expect(() => new DecentralisedDB({
      cloud: true,
      endpoint: 'https://api.decentralised-db.com',
    })).not.toThrow();
  });
});
