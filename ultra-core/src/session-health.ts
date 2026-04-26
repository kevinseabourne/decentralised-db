import type { SessionHealth, UltraCoreSettings } from './types.js';

export function getSessionHealth(eventCount: number, settings: UltraCoreSettings): SessionHealth {
  if (eventCount >= settings.memory.rolloverEventCount) {
    return {
      eventCount,
      status: 'rollover',
      needsRollover: true,
    };
  }

  if (eventCount >= settings.memory.warnEventCount) {
    return {
      eventCount,
      status: 'warn',
      needsRollover: false,
    };
  }

  return {
    eventCount,
    status: 'healthy',
    needsRollover: false,
  };
}
