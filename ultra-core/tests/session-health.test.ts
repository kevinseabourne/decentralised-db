import { describe, expect, it } from 'vitest';

import { DEFAULT_SETTINGS } from '../src/config.js';
import { getSessionHealth } from '../src/session-health.js';

describe('session health', () => {
  it('warns before rollover and rolls over after threshold', () => {
    expect(getSessionHealth(50, DEFAULT_SETTINGS)).toEqual({
      eventCount: 50,
      status: 'healthy',
      needsRollover: false,
    });

    expect(getSessionHealth(300, DEFAULT_SETTINGS)).toEqual({
      eventCount: 300,
      status: 'warn',
      needsRollover: false,
    });

    expect(getSessionHealth(450, DEFAULT_SETTINGS)).toEqual({
      eventCount: 450,
      status: 'rollover',
      needsRollover: true,
    });
  });
});
