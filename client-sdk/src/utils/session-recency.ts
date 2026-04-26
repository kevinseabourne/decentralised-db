import type { Session } from '../local/database';

const MAX_SESSION_UPDATED_AT_FUTURE_SKEW_MS = 60_000;

function isFiniteTimestamp(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0;
}

export function normalizeSessionUpdatedAt(session: Pick<Session, 'updatedAt'>, now: number): number {
  return isFiniteTimestamp(session.updatedAt) && session.updatedAt <= now
    ? session.updatedAt
    : now;
}

export function getSessionSortRank(session: Pick<Session, 'updatedAt'>, now: number): number {
  if (!isFiniteTimestamp(session.updatedAt)) {
    return 0;
  }

  return session.updatedAt <= now + MAX_SESSION_UPDATED_AT_FUTURE_SKEW_MS
    ? session.updatedAt
    : 0;
}

export function nextSessionUpdatedAt(
  session: Pick<Session, 'updatedAt'>,
  currentActiveSession: Pick<Session, 'updatedAt'> | null | undefined,
  now: number,
): number {
  const currentRank = currentActiveSession ? getSessionSortRank(currentActiveSession, now) : 0;
  return Math.max(normalizeSessionUpdatedAt(session, now), currentRank + 1, now);
}
