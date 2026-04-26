import {
  authenticateInternalServiceRequest,
  jsonResponse,
  readJsonBody,
} from './sdk-security.js';

const INTERNAL_EMAIL_BODY_MAX_BYTES = 64 * 1024;
const MAX_SUBJECT_CHARS = 200;
const MAX_TEXT_CHARS = 32 * 1024;
const MAX_HTML_CHARS = 64 * 1024;
const SIMPLE_EMAIL_ADDRESS_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function methodNotAllowed(allowedMethods) {
  return jsonResponse(
    { error: 'Method not allowed' },
    405,
    { Allow: allowedMethods.join(', ') },
  );
}

function normalizeTrimmedString(value, maxLength) {
  if (typeof value !== 'string') {
    return '';
  }

  const trimmed = value.trim();
  if (!trimmed) {
    return '';
  }

  return trimmed.slice(0, maxLength);
}

function isValidEmailAddress(value) {
  return SIMPLE_EMAIL_ADDRESS_PATTERN.test(value);
}

function buildEmailPayload(body, env) {
  const to = normalizeTrimmedString(body?.to, 320);
  const subject = normalizeTrimmedString(body?.subject, MAX_SUBJECT_CHARS);
  const text = typeof body?.text === 'string' ? body.text.trim().slice(0, MAX_TEXT_CHARS) : '';
  const html = typeof body?.html === 'string' ? body.html.trim().slice(0, MAX_HTML_CHARS) : '';
  const from = normalizeTrimmedString(env?.EMAIL_NOTIFICATIONS_FROM, 320);

  if (!isValidEmailAddress(from)) {
    return { error: 'Email service is unavailable' };
  }

  if (!isValidEmailAddress(to)) {
    return { error: 'A valid recipient email address is required' };
  }

  if (!subject) {
    return { error: 'A subject is required' };
  }

  if (!text && !html) {
    return { error: 'Email text or html content is required' };
  }

  return {
    to,
    from,
    subject,
    ...(text ? { text } : {}),
    ...(html ? { html } : {}),
  };
}

export async function handleInternalEmailSend(request, env) {
  if (request.method !== 'POST') {
    return methodNotAllowed(['POST']);
  }

  const auth = await authenticateInternalServiceRequest(request, env, {
    unavailableMessage: 'Email service is unavailable',
  });
  if ('response' in auth) {
    return auth.response;
  }

  if (!env?.NOTIFICATIONS_EMAIL || typeof env.NOTIFICATIONS_EMAIL.send !== 'function') {
    return jsonResponse({ error: 'Email service is unavailable' }, 503);
  }

  const bodyResult = await readJsonBody(request, {
    maxBytes: INTERNAL_EMAIL_BODY_MAX_BYTES,
  });
  if ('response' in bodyResult) {
    return bodyResult.response;
  }

  const payload = buildEmailPayload(bodyResult.body, env);
  if ('error' in payload) {
    const status = payload.error === 'Email service is unavailable' ? 503 : 400;
    return jsonResponse({ error: payload.error }, status);
  }

  try {
    const result = await env.NOTIFICATIONS_EMAIL.send(payload);
    return jsonResponse({
      status: 'queued',
      messageId: typeof result?.messageId === 'string' ? result.messageId : null,
      to: payload.to,
      subject: payload.subject,
    });
  } catch (error) {
    console.error('Internal email send failed:', error);
    return jsonResponse({ error: 'Email delivery failed' }, 502);
  }
}
