import 'dotenv/config';
import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import type { Request, Response, NextFunction } from 'express';
import {
  applyExotelStatusCallback,
  createCallRecord,
  getDatabasePath,
  listCallRecords,
  listKnownCallSids,
  listPendingCallsForSync,
} from './server/db.ts';
import type {
  DbCallRecord,
  DbCallStatus,
  DbRecordSource,
} from './server/db.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

function getCliPort(): number | null {
  const portFlagIdx = process.argv.indexOf('--port');
  if (portFlagIdx !== -1 && process.argv[portFlagIdx + 1]) {
    const cliPort = Number(process.argv[portFlagIdx + 1]);
    if (Number.isInteger(cliPort) && cliPort > 0 && cliPort < 65536) {
      return cliPort;
    }
  }
  return null;
}

function getPreferredPorts(): number[] {
  const cliPort = getCliPort();
  if (cliPort !== null) {
    return [cliPort];
  }

  const appPort = Number(process.env.APP_PORT);
  if (Number.isInteger(appPort) && appPort > 0 && appPort < 65536) {
    return [appPort];
  }

  const envPort = Number(process.env.PORT);
  if (Number.isInteger(envPort) && envPort > 0 && envPort < 65536 && envPort !== 3000) {
    // In container previews where PORT (e.g. 8080) is already bound by nginx,
    // fall back cleanly to 3000 instead of crashing with EADDRINUSE.
    return [envPort, 3000];
  }

  return [3000];
}

const REQUEST_TIMEOUT_MS = 15000;

const ALLOWED_LANGUAGES = new Set(['English', 'Tamil', 'Hindi']);
const ALLOWED_VOICES = new Set(['Male', 'Female']);
const ALLOWED_EXOTEL_SUBDOMAINS = new Set([
  'api.exotel.com',
  'api.in.exotel.com',
  'api.sg.exotel.com',
  'ccm-api.exotel.com',
  'ccm-api.in.exotel.com',
]);

type UpstreamBodyType = 'json' | 'text' | 'html' | 'empty' | 'malformed_json';

interface UpstreamRelayResult {
  ok: boolean;
  httpStatus: number;
  contentType: string;
  bodyType: UpstreamBodyType;
  data: unknown;
  rawPreview?: string;
}

function isPrivateOrBlockedIp(ip: string): boolean {
  const normalized = ip.toLowerCase();

  if (normalized === '::1' || normalized === '::') {
    return true;
  }

  if (normalized.startsWith('::ffff:')) {
    const v4Part = normalized.slice('::ffff:'.length);
    if (net.isIPv4(v4Part)) {
      return isPrivateOrBlockedIp(v4Part);
    }
  }

  if (net.isIPv6(normalized)) {
    if (
      normalized.startsWith('fc') ||
      normalized.startsWith('fd') ||
      normalized.startsWith('fe8') ||
      normalized.startsWith('fe9') ||
      normalized.startsWith('fea') ||
      normalized.startsWith('feb')
    ) {
      return true;
    }
    return false;
  }

  if (!net.isIPv4(normalized)) {
    return true;
  }

  const parts = normalized.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return true;
  }

  const [a, b] = parts;
  if (a === 0) return true;
  if (a === 10) return true;
  if (a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a >= 224) return true;

  return false;
}

async function validatePublicWebhookUrl(
  rawUrl: string
): Promise<{ ok: true; url: URL } | { ok: false; error: string }> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return { ok: false, error: 'Invalid webhook URL format.' };
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { ok: false, error: 'Webhook URL must use https:// or http://.' };
  }

  const hostname = parsed.hostname.toLowerCase();
  if (
    !hostname ||
    hostname === 'localhost' ||
    hostname.endsWith('.localhost') ||
    hostname.endsWith('.local') ||
    hostname.endsWith('.internal')
  ) {
    return {
      ok: false,
      error:
        'Server relay cannot target localhost or internal hostnames. Use Direct Browser mode for local n8n testing.',
    };
  }

  if (net.isIP(hostname)) {
    if (isPrivateOrBlockedIp(hostname)) {
      return {
        ok: false,
        error: 'Server relay blocks private, loopback, and link-local IP addresses.',
      };
    }
    return { ok: true, url: parsed };
  }

  try {
    const records = await dns.lookup(hostname, { all: true });
    if (!records.length) {
      return { ok: false, error: 'Unable to resolve webhook hostname.' };
    }
    for (const record of records) {
      if (isPrivateOrBlockedIp(record.address)) {
        return {
          ok: false,
          error: 'Webhook hostname resolves to a restricted private or loopback IP address.',
        };
      }
    }
  } catch {
    return { ok: false, error: 'DNS resolution failed for the configured webhook host.' };
  }

  return { ok: true, url: parsed };
}

function getAllowedOrigins(): Set<string> {
  const origins = new Set<string>(['http://localhost:3000', 'http://127.0.0.1:3000']);

  if (process.env.APP_URL) {
    try {
      origins.add(new URL(process.env.APP_URL).origin);
    } catch {
      // Ignore malformed APP_URL
    }
  }

  if (process.env.ALLOWED_ORIGIN) {
    for (const item of process.env.ALLOWED_ORIGIN.split(',')) {
      const trimmed = item.trim();
      if (trimmed) {
        try {
          origins.add(new URL(trimmed).origin);
        } catch {
          // Ignore malformed origin entry
        }
      }
    }
  }

  return origins;
}

function sanitizePhoneDigits(input: unknown): string {
  if (typeof input !== 'string' && typeof input !== 'number') return '';
  let digits = String(input).replace(/\D/g, '');
  // Normalize Indian local numbers like 07397223528 -> 917397223528 if Exotel strips +91
  if (digits.length === 11 && digits.startsWith('0')) {
    digits = `91${digits.slice(1)}`;
  }
  return digits;
}

function looksLikeHtml(contentType: string, text: string): boolean {
  const lowerType = contentType.toLowerCase();
  if (lowerType.includes('text/html') || lowerType.includes('application/xhtml+xml')) {
    return true;
  }
  const trimmed = text.trimStart();
  return /^<!doctype\s+html/i.test(trimmed) || /^<html[\s>]/i.test(trimmed);
}

function looksLikeJson(contentType: string, text: string): boolean {
  const lowerType = contentType.toLowerCase();
  if (lowerType.includes('application/json') || lowerType.includes('+json')) {
    return true;
  }
  const trimmed = text.trimStart();
  return trimmed.startsWith('{') || trimmed.startsWith('[');
}

function unwrapWebhookObject(body: unknown): Record<string, unknown> | null {
  if (!body || typeof body !== 'object') return null;
  if (Array.isArray(body)) {
    const first = body[0];
    return first && typeof first === 'object' && !Array.isArray(first)
      ? (first as Record<string, unknown>)
      : null;
  }
  return body as Record<string, unknown>;
}

function normalizeExotelTimestamp(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed === '0000-00-00 00:00:00') return null;

  if (/^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}$/.test(trimmed)) {
    const parsed = Date.parse(`${trimmed.replace(/\s+/, 'T')}+05:30`);
    return Number.isFinite(parsed) ? new Date(parsed).toISOString() : null;
  }

  const parsed = Date.parse(trimmed);
  return Number.isFinite(parsed) ? new Date(parsed).toISOString() : null;
}

function mapExotelStatus(rawStatus: unknown, eventType?: unknown): DbCallStatus {
  const status = typeof rawStatus === 'string' ? rawStatus.toLowerCase().trim() : '';
  const event = typeof eventType === 'string' ? eventType.toLowerCase().trim() : '';

  if (status === 'completed' || status === 'complete' || status === 'hangup') {
    return 'completed';
  }
  if (
    status === 'in-progress' ||
    status === 'answered' ||
    status === 'answer' ||
    status === 'connected' ||
    status === 'ongoing'
  ) {
    return 'answered';
  }
  if (status === 'ringing' || status === 'ring') {
    return 'ringing';
  }
  if (status === 'queued' || status === 'initiated' || status === 'dialing') {
    return 'initiated';
  }
  if (status === 'busy') {
    return 'busy';
  }
  if (status === 'no-answer' || status === 'no_answer' || status === 'noanswer' || status === 'unanswered') {
    return 'no-answer';
  }
  if (status === 'failed' || status === 'canceled' || status === 'cancelled' || status === 'rejected' || status === 'error') {
    return 'failed';
  }

  if (event === 'terminal' || event === 'completed') return 'completed';
  if (event === 'answered') return 'answered';
  if (event === 'ringing') return 'ringing';

  return 'pending';
}

function validateSafeHttpUrl(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
      return parsed.toString();
    }
    return null;
  } catch {
    return null;
  }
}

function parseMultipartFormData(rawBuffer: Buffer, contentType: string): Record<string, string> {
  const result: Record<string, string> = {};
  const boundaryMatch = contentType.match(/boundary=(?:"([^"]+)"|([^;\s]+))/i);
  if (!boundaryMatch) return result;
  const boundary = boundaryMatch[1] || boundaryMatch[2];
  if (!boundary) return result;

  const rawLatin1 = rawBuffer.toString('latin1');
  const delimiter = `--${boundary}`;
  const segments = rawLatin1.split(delimiter);

  for (const segment of segments) {
    if (!segment || segment === '--' || segment === '--\r\n') continue;
    const headerEndIdx = segment.indexOf('\r\n\r\n');
    const sepLen = headerEndIdx !== -1 ? 4 : 2;
    const altEndIdx = headerEndIdx !== -1 ? headerEndIdx : segment.indexOf('\n\n');
    if (altEndIdx === -1) continue;

    const headerBlock = segment.slice(0, altEndIdx);
    let valueBlock = segment.slice(altEndIdx + sepLen);
    if (valueBlock.endsWith('\r\n')) {
      valueBlock = valueBlock.slice(0, -2);
    } else if (valueBlock.endsWith('\n')) {
      valueBlock = valueBlock.slice(0, -1);
    }

    const nameMatch = headerBlock.match(/name="([^"]+)"/i);
    if (!nameMatch) continue;
    // Ignore file uploads; Exotel StatusCallback sends text form fields
    if (/filename="/i.test(headerBlock)) continue;

    const fieldName = nameMatch[1];
    result[fieldName] = Buffer.from(valueBlock, 'latin1').toString('utf8').trim();
  }

  return result;
}

function parseExotelCallbackBody(rawBuffer: Buffer, contentType: string): Record<string, unknown> | null {
  const lowerType = contentType.toLowerCase();
  const text = rawBuffer.toString('utf8').replace(/^\uFEFF/, '').trim();

  if (!text) return {};

  if (lowerType.includes('multipart/form-data')) {
    return parseMultipartFormData(rawBuffer, contentType);
  }

  if (lowerType.includes('application/x-www-form-urlencoded')) {
    const params = new URLSearchParams(text);
    const out: Record<string, string> = {};
    for (const [k, v] of params.entries()) {
      out[k] = v;
    }
    return out;
  }

  if (looksLikeJson(contentType, text)) {
    try {
      const parsed = JSON.parse(text) as unknown;
      const unwrapped = unwrapWebhookObject(parsed);
      return unwrapped ?? {};
    } catch {
      return null;
    }
  }

  // Fallback for key=value payloads sent without explicit urlencoded header
  if (text.includes('=') && !text.startsWith('<')) {
    const params = new URLSearchParams(text);
    const out: Record<string, string> = {};
    for (const [k, v] of params.entries()) {
      out[k] = v;
    }
    return out;
  }

  return null;
}

function safeTimingEqual(a: string, b: string): boolean {
  const digestA = crypto.createHash('sha256').update(a).digest();
  const digestB = crypto.createHash('sha256').update(b).digest();
  return crypto.timingSafeEqual(digestA, digestB);
}

type ExotelCallbackAuthMethod = 'basic-auth' | 'callback-token' | 'webhook-secret';

interface ExotelCallbackAuthConfig {
  basicUser: string;
  basicPass: string;
  basicAuthEnabled: boolean;
  basicAuthPartial: boolean;
  callbackToken: string;
  webhookSecret: string;
  configuredMethods: ExotelCallbackAuthMethod[];
  status: 'configured' | 'partial' | 'unconfigured';
}

function getExotelCallbackAuthConfig(): ExotelCallbackAuthConfig {
  const basicUser = process.env.EXOTEL_CALLBACK_BASIC_USER?.trim() || '';
  const basicPass = process.env.EXOTEL_CALLBACK_BASIC_PASS?.trim() || '';
  const basicAuthPartial = Boolean((basicUser && !basicPass) || (!basicUser && basicPass));
  const basicAuthEnabled = Boolean(basicUser && basicPass);
  const callbackToken = process.env.EXOTEL_CALLBACK_TOKEN?.trim() || '';
  const webhookSecret = process.env.EXOTEL_WEBHOOK_SECRET?.trim() || '';

  const configuredMethods: ExotelCallbackAuthMethod[] = [];
  if (basicAuthEnabled) configuredMethods.push('basic-auth');
  if (callbackToken) configuredMethods.push('callback-token');
  if (webhookSecret) configuredMethods.push('webhook-secret');

  const status: 'configured' | 'partial' | 'unconfigured' = basicAuthPartial
    ? 'partial'
    : configuredMethods.length > 0
      ? 'configured'
      : 'unconfigured';

  return {
    basicUser,
    basicPass,
    basicAuthEnabled,
    basicAuthPartial,
    callbackToken,
    webhookSecret,
    configuredMethods,
    status,
  };
}

function extractSingleTrimmedValue(val: unknown): string {
  return typeof val === 'string' ? val.trim() : '';
}

function verifyExotelCallbackAuth(
  req: Request
):
  | { ok: true; verifiedBy: string }
  | { ok: false; status: 401 | 500; error: string; wwwAuthenticate?: string } {
  const config = getExotelCallbackAuthConfig();

  if (config.basicAuthPartial) {
    return {
      ok: false,
      status: 500,
      error:
        'Exotel HTTP Basic Authentication is partially configured. Set both EXOTEL_CALLBACK_BASIC_USER and EXOTEL_CALLBACK_BASIC_PASS.',
    };
  }

  if (config.configuredMethods.length === 0) {
    return {
      ok: false,
      status: 401,
      error:
        'Exotel callback authentication is not configured. Configure EXOTEL_CALLBACK_BASIC_USER/EXOTEL_CALLBACK_BASIC_PASS, EXOTEL_CALLBACK_TOKEN, or EXOTEL_WEBHOOK_SECRET. Unauthenticated callbacks are rejected.',
    };
  }

  const verifiedMethods: string[] = [];
  const rawAuthHeader = extractSingleTrimmedValue(req.headers.authorization);

  if (config.basicAuthEnabled) {
    const basicMatch = /^basic\s+(.+)$/i.exec(rawAuthHeader);
    if (!basicMatch) {
      return {
        ok: false,
        status: 401,
        wwwAuthenticate: 'Basic realm="Exotel StatusCallback"',
        error: 'Missing HTTP Basic Authentication credentials.',
      };
    }

    const encodedCreds = basicMatch[1].trim();
    if (!encodedCreds || !/^[A-Za-z0-9+/=]+$/.test(encodedCreds)) {
      return {
        ok: false,
        status: 401,
        wwwAuthenticate: 'Basic realm="Exotel StatusCallback"',
        error: 'Malformed HTTP Basic Authentication header.',
      };
    }

    const decoded = Buffer.from(encodedCreds, 'base64').toString('utf8');
    const colonIdx = decoded.indexOf(':');
    if (colonIdx < 0) {
      return {
        ok: false,
        status: 401,
        wwwAuthenticate: 'Basic realm="Exotel StatusCallback"',
        error: 'Malformed HTTP Basic Authentication credentials.',
      };
    }

    const providedUser = decoded.slice(0, colonIdx);
    const providedPass = decoded.slice(colonIdx + 1);
    const userOk = safeTimingEqual(providedUser, config.basicUser);
    const passOk = safeTimingEqual(providedPass, config.basicPass);

    if (!userOk || !passOk) {
      return {
        ok: false,
        status: 401,
        wwwAuthenticate: 'Basic realm="Exotel StatusCallback"',
        error: 'Invalid HTTP Basic Authentication credentials.',
      };
    }

    verifiedMethods.push('basic-auth');
  }

  const queryToken = extractSingleTrimmedValue(req.query.token);
  const querySecret = extractSingleTrimmedValue(req.query.secret);
  const headerCallbackToken = extractSingleTrimmedValue(req.headers['x-callback-token']);
  const headerWebhookSecret = extractSingleTrimmedValue(req.headers['x-webhook-secret']);
  const bearerMatch = /^bearer\s+(.+)$/i.exec(rawAuthHeader);
  const bearerToken = bearerMatch ? bearerMatch[1].trim() : '';

  if (config.callbackToken) {
    const tokenCandidates = [
      queryToken,
      headerCallbackToken,
      bearerToken,
      ...(!config.webhookSecret ? [querySecret, headerWebhookSecret] : []),
    ].filter(Boolean);

    const tokenMatched = tokenCandidates.some((candidate) =>
      safeTimingEqual(candidate, config.callbackToken)
    );
    if (!tokenMatched) {
      return {
        ok: false,
        status: 401,
        error: 'Invalid or missing EXOTEL_CALLBACK_TOKEN shared token.',
      };
    }
    verifiedMethods.push('callback-token');
  }

  if (config.webhookSecret) {
    // EXOTEL_WEBHOOK_SECRET is only validated as an explicit application-managed shared token
    // included in the callback URL or custom request headers (Exotel does not send it automatically).
    const secretCandidates = [
      querySecret,
      headerWebhookSecret,
      ...(!config.callbackToken ? [queryToken, headerCallbackToken, bearerToken] : []),
    ].filter(Boolean);

    const secretMatched = secretCandidates.some((candidate) =>
      safeTimingEqual(candidate, config.webhookSecret)
    );
    if (!secretMatched) {
      return {
        ok: false,
        status: 401,
        error:
          'Invalid or missing EXOTEL_WEBHOOK_SECRET shared token (?secret=, ?token=, X-Webhook-Secret, or Bearer).',
      };
    }
    verifiedMethods.push('webhook-secret');
  }

  return {
    ok: true,
    verifiedBy: verifiedMethods.join('+'),
  };
}

function getFieldCaseInsensitive(obj: Record<string, unknown>, ...keys: string[]): unknown {
  const lowerMap = new Map<string, unknown>();
  for (const [k, v] of Object.entries(obj)) {
    lowerMap.set(k.toLowerCase(), v);
  }
  for (const key of keys) {
    if (key in obj && obj[key] !== undefined) return obj[key];
    const found = lowerMap.get(key.toLowerCase());
    if (found !== undefined) return found;
  }
  return undefined;
}

function parsePositiveOrZeroDuration(raw: unknown): number | null {
  if (raw === undefined || raw === null) return null;
  if (typeof raw === 'string' && !raw.trim()) return null;
  const num = Number(raw);
  if (!Number.isFinite(num) || num < 0) return null;
  return Math.round(num);
}

function extractExotelDurationSeconds(
  obj: Record<string, unknown>,
  mappedStatus: DbCallStatus
): number | null {
  const candidates = [
    getFieldCaseInsensitive(obj, 'ConversationDuration', 'conversation_duration'),
    getFieldCaseInsensitive(obj, 'DialCallDuration', 'dial_call_duration'),
    getFieldCaseInsensitive(obj, 'Duration', 'duration'),
    getFieldCaseInsensitive(obj, 'CallDuration', 'call_duration'),
  ].map(parsePositiveOrZeroDuration);

  if (mappedStatus === 'completed' || mappedStatus === 'answered') {
    for (const val of candidates) {
      if (val !== null && val > 0) return val;
    }
    for (const val of candidates) {
      if (val !== null) return val;
    }
    return null;
  }

  for (const val of candidates) {
    if (val !== null) return val;
  }
  return null;
}

function phonesMatch(a: string, b: string): boolean {
  const digitsA = sanitizePhoneDigits(a);
  const digitsB = sanitizePhoneDigits(b);
  if (!digitsA || !digitsB) return false;
  if (digitsA === digitsB) return true;
  if (digitsA.length >= 10 && digitsB.length >= 10) {
    return digitsA.slice(-10) === digitsB.slice(-10);
  }
  return false;
}

function extractCallSidFromObject(obj: Record<string, unknown> | undefined): string | null {
  if (!obj) return null;
  const direct = getFieldCaseInsensitive(obj, 'callSid', 'CallSid', 'call_sid', 'Sid', 'sid');
  if (typeof direct === 'string' && direct.trim()) {
    return direct.trim();
  }
  for (const nestedKey of ['Call', 'call', 'data', 'body', 'exotel', 'result']) {
    const nested = obj[nestedKey];
    if (nested && typeof nested === 'object' && !Array.isArray(nested)) {
      const found = extractCallSidFromObject(nested as Record<string, unknown>);
      if (found) return found;
    }
  }
  return null;
}

function extractRelayOutcomeForRecord(upstream: UpstreamRelayResult): {
  status: DbCallStatus;
  backendStatus: string;
  callSid: string | null;
  statusNote: string;
} {
  if (upstream.bodyType === 'html') {
    return {
      status: 'failed',
      backendStatus: 'Unexpected HTML Response',
      callSid: null,
      statusNote: `n8n webhook returned HTML (HTTP ${upstream.httpStatus}) instead of JSON.`,
    };
  }
  if (upstream.bodyType === 'malformed_json') {
    return {
      status: 'failed',
      backendStatus: 'Malformed JSON Response',
      callSid: null,
      statusNote: `n8n webhook returned malformed JSON (HTTP ${upstream.httpStatus}).`,
    };
  }
  if (!upstream.ok) {
    return {
      status: 'failed',
      backendStatus: 'Rejected by Backend',
      callSid: null,
      statusNote: extractUpstreamErrorText(upstream) || `n8n webhook returned HTTP ${upstream.httpStatus}.`,
    };
  }

  const record = unwrapWebhookObject(upstream.data);
  if (record) {
    const nestedCall =
      record.Call && typeof record.Call === 'object'
        ? (record.Call as Record<string, unknown>)
        : undefined;

    const rawStatus = String(
      record.status ?? record.state ?? record.exotelStatus ?? nestedCall?.Status ?? ''
    )
      .toLowerCase()
      .trim();

    const callSid = extractCallSidFromObject(record);

    if (
      rawStatus === 'failed' ||
      rawStatus === 'error' ||
      rawStatus === 'rejected' ||
      record.ok === false ||
      record.success === false
    ) {
      return {
        status: 'failed',
        backendStatus: 'Rejected by Backend',
        callSid,
        statusNote: extractUpstreamErrorText(upstream) || 'Backend or Exotel rejected the call request.',
      };
    }

    if (
      rawStatus === 'initiated' ||
      rawStatus === 'ringing' ||
      rawStatus === 'queued' ||
      record.initiated === true ||
      Boolean(callSid)
    ) {
      return {
        status: 'initiated',
        backendStatus: 'Call Initiated',
        callSid,
        statusNote: callSid
          ? `Backend confirmed initiation (Call SID: ${callSid}). Waiting for Exotel status callback.`
          : 'Backend confirmed initiation. Waiting for Exotel status callback.',
      };
    }

    if (
      rawStatus === 'accepted' ||
      rawStatus === 'ok' ||
      rawStatus === 'success' ||
      record.accepted === true ||
      record.success === true
    ) {
      return {
        status: 'accepted',
        backendStatus: 'Request Accepted',
        callSid,
        statusNote: 'n8n accepted request. Final status & duration depend on Exotel callback.',
      };
    }
  }

  return {
    status: 'unconfirmed',
    backendStatus: 'Webhook Reached (Unconfirmed)',
    callSid: null,
    statusNote: 'HTTP 200 returned without explicit Call SID or confirmation status.',
  };
}

async function forwardToWebhook(
  targetUrl: URL,
  payload: Record<string, unknown>
): Promise<UpstreamRelayResult> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);

  try {
    const response = await fetch(targetUrl.toString(), {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/plain;q=0.9, */*;q=0.8',
      },
      body: JSON.stringify(payload),
      signal: controller.signal,
    });

    const contentType = response.headers.get('content-type') || '';
    const rawText = await response.text();
    const cleanedText = rawText.replace(/^\uFEFF/, '').trim();
    const rawPreview = cleanedText ? cleanedText.slice(0, 600) : undefined;

    if (!cleanedText || response.status === 204) {
      return {
        ok: response.ok,
        httpStatus: response.status,
        contentType,
        bodyType: 'empty',
        data: null,
      };
    }

    if (looksLikeHtml(contentType, cleanedText)) {
      return {
        ok: false,
        httpStatus: response.status,
        contentType,
        bodyType: 'html',
        data: null,
        rawPreview,
      };
    }

    if (looksLikeJson(contentType, cleanedText)) {
      try {
        const parsed = JSON.parse(cleanedText) as unknown;
        return {
          ok: response.ok,
          httpStatus: response.status,
          contentType,
          bodyType: 'json',
          data: parsed,
        };
      } catch {
        return {
          ok: false,
          httpStatus: response.status,
          contentType,
          bodyType: 'malformed_json',
          data: null,
          rawPreview,
        };
      }
    }

    return {
      ok: response.ok,
      httpStatus: response.status,
      contentType,
      bodyType: 'text',
      data: { rawText: cleanedText.slice(0, 1000) },
      rawPreview,
    };
  } finally {
    clearTimeout(timeout);
  }
}

function extractUpstreamErrorText(upstream: UpstreamRelayResult): string | null {
  const data = upstream.data;
  if (data && typeof data === 'object') {
    const obj = Array.isArray(data) ? data[0] : data;
    if (obj && typeof obj === 'object') {
      const rec = obj as Record<string, unknown>;
      const candidate = rec.message ?? rec.error ?? rec.detail ?? rec.hint ?? rec.rawText;
      if (typeof candidate === 'string' && candidate.trim()) {
        return candidate.trim().slice(0, 300);
      }
    }
  }
  return upstream.rawPreview ? upstream.rawPreview.slice(0, 300) : null;
}

function sendRelayOutcome(
  res: Response,
  routeLabel: string,
  targetHost: string,
  startedAt: number,
  upstream: UpstreamRelayResult,
  callRecord?: DbCallRecord
): void {
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  const durationMs = Date.now() - startedAt;

  console.log(
    `[Relay] ${routeLabel} -> host=${targetHost} upstreamStatus=${upstream.httpStatus} bodyType=${upstream.bodyType} ok=${upstream.ok} durationMs=${durationMs}`
  );

  // IMPORTANT: Never emit HTTP 502/503/504 from /api/* behind AI Studio nginx,
  // because nginx `proxy_intercept_errors on` replaces 502/503/504 with /warmup.html ("Starting Server...").
  if (upstream.bodyType === 'html') {
    res.status(424).json({
      proxied: true,
      ok: false,
      upstreamHttpStatus: upstream.httpStatus,
      upstreamContentType: upstream.contentType,
      upstreamBodyType: upstream.bodyType,
      error: `n8n webhook returned an HTML page (HTTP ${upstream.httpStatus}) instead of JSON. Verify N8N_WEBHOOK_URL points to your active webhook endpoint.`,
      result: upstream.rawPreview ? { rawPreview: upstream.rawPreview } : null,
      callRecord,
    });
    return;
  }

  if (upstream.bodyType === 'malformed_json') {
    res.status(424).json({
      proxied: true,
      ok: false,
      upstreamHttpStatus: upstream.httpStatus,
      upstreamContentType: upstream.contentType,
      upstreamBodyType: upstream.bodyType,
      error: `n8n webhook returned malformed JSON (HTTP ${upstream.httpStatus}). Check your n8n "Respond to Webhook" node output.`,
      result: upstream.rawPreview ? { rawPreview: upstream.rawPreview } : null,
      callRecord,
    });
    return;
  }

  if (!upstream.ok) {
    const upstreamMsg = extractUpstreamErrorText(upstream);
    res.status(424).json({
      proxied: true,
      ok: false,
      upstreamHttpStatus: upstream.httpStatus,
      upstreamContentType: upstream.contentType,
      upstreamBodyType: upstream.bodyType,
      error: upstreamMsg
        ? `n8n webhook returned HTTP ${upstream.httpStatus}: ${upstreamMsg}`
        : `n8n webhook returned HTTP ${upstream.httpStatus}. Verify the n8n workflow is active and listening for POST requests.`,
      result: upstream.data,
      callRecord,
    });
    return;
  }

  res.status(200).json({
    proxied: true,
    ok: true,
    upstreamHttpStatus: upstream.httpStatus,
    upstreamContentType: upstream.contentType,
    upstreamBodyType: upstream.bodyType,
    result: upstream.data,
    callRecord,
  });
}

async function createServer() {
  const app = express();
  app.set('trust proxy', 1);

  const allowedOrigins = getAllowedOrigins();

  app.use('/api', (req: Request, res: Response, next: NextFunction) => {
    const startedAt = Date.now();
    res.on('finish', () => {
      console.log(`[API] ${req.method} ${req.originalUrl} -> ${res.statusCode} (${Date.now() - startedAt}ms)`);
    });

    const origin = req.headers.origin;
    const rawHost = (req.headers['x-forwarded-host'] as string) || req.headers.host || '';
    const host = rawHost.split(',')[0].trim();
    const rawProto = (req.headers['x-forwarded-proto'] as string) || req.protocol || 'http';
    const proto = rawProto.split(',')[0].trim();
    const requestOrigin = host ? `${proto}://${host}` : '';

    if (origin) {
      if (allowedOrigins.has(origin) || (requestOrigin && origin === requestOrigin)) {
        res.setHeader('Access-Control-Allow-Origin', origin);
        res.setHeader('Vary', 'Origin');
      } else if (req.method === 'OPTIONS') {
        res.status(400).json({ error: 'Origin not allowed by CORS policy.' });
        return;
      }
    }

    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader(
      'Access-Control-Allow-Headers',
      'Content-Type, X-Requested-With, X-Call-Origin, X-Callback-Token, X-Webhook-Secret, Authorization'
    );

    if (req.method === 'OPTIONS') {
      res.status(204).end();
      return;
    }

    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    next();
  });

  // Exotel StatusCallback receiver: accepts multipart/form-data, application/x-www-form-urlencoded, and JSON payloads.
  app.post(
    '/api/exotel/status-callback',
    express.raw({ type: '*/*', limit: '64kb' }),
    (req: Request, res: Response) => {
      const authCheck = verifyExotelCallbackAuth(req);
      if (!authCheck.ok) {
        console.warn(`[Exotel Callback] Rejected callback (${authCheck.status}): ${authCheck.error}`);
        if (authCheck.wwwAuthenticate) {
          res.setHeader('WWW-Authenticate', authCheck.wwwAuthenticate);
        }
        // Use HTTP 401/500 (never 403/502/503/504 which nginx intercepts with HTML pages)
        res.status(authCheck.status).json({ received: false, error: authCheck.error });
        return;
      }

      const rawBuffer = Buffer.isBuffer(req.body)
        ? req.body
        : Buffer.from(typeof req.body === 'string' ? req.body : JSON.stringify(req.body || {}));

      const contentType = req.headers['content-type'] || '';
      const parsedBody = parseExotelCallbackBody(rawBuffer, contentType);
      if (!parsedBody) {
        res.status(400).json({
          received: false,
          error: 'Unable to parse Exotel StatusCallback payload (expected JSON, form-urlencoded, or multipart/form-data).',
        });
        return;
      }

      const rawCallSid = getFieldCaseInsensitive(parsedBody, 'CallSid', 'call_sid', 'Sid');
      const callSid = typeof rawCallSid === 'string' ? rawCallSid.trim() : '';
      if (!callSid) {
        res.status(400).json({ received: false, error: 'CallSid is required.' });
        return;
      }

      const rawStatusVal = getFieldCaseInsensitive(parsedBody, 'Status', 'CallStatus', 'state');
      const rawEventVal = getFieldCaseInsensitive(parsedBody, 'EventType', 'event');
      const rawStatusStr = typeof rawStatusVal === 'string' ? rawStatusVal.trim() : '';
      const mappedStatus = mapExotelStatus(rawStatusStr, rawEventVal);

      const phone = sanitizePhoneDigits(
        getFieldCaseInsensitive(parsedBody, 'To', 'Called', 'phone', 'Recipient')
      );

      const callIdHintVal = getFieldCaseInsensitive(parsedBody, 'CustomField', 'callId', 'call_id');
      const callIdHint = typeof callIdHintVal === 'string' && callIdHintVal.trim() ? callIdHintVal.trim() : null;

      const numericDuration = extractExotelDurationSeconds(parsedBody, mappedStatus);

      const callStartTime = normalizeExotelTimestamp(
        getFieldCaseInsensitive(parsedBody, 'StartTime', 'DateCreated', 'start_time')
      );
      const callEndTime = normalizeExotelTimestamp(
        getFieldCaseInsensitive(parsedBody, 'EndTime', 'end_time')
      );
      const dateUpdated = normalizeExotelTimestamp(
        getFieldCaseInsensitive(parsedBody, 'DateUpdated', 'CurrentTime', 'updated_at')
      );
      const recordingUrl = validateSafeHttpUrl(
        getFieldCaseInsensitive(parsedBody, 'RecordingUrl', 'recording_url')
      );

      const result = applyExotelStatusCallback({
        callIdHint,
        callSid,
        phone,
        rawStatus: rawStatusStr || mappedStatus,
        mappedStatus,
        callStartTime,
        callEndTime,
        durationSeconds: numericDuration,
        recordingUrl,
        eventType: typeof rawEventVal === 'string' ? rawEventVal : null,
        dateUpdated,
        payloadJson: JSON.stringify(parsedBody).slice(0, 4000),
      });

      console.log(
        `[Exotel Callback] CallSid=${callSid} status=${mappedStatus} duration=${result.record.durationSeconds}s duplicate=${result.duplicate} auth=${authCheck.verifiedBy}`
      );

      res.json({
        received: true,
        duplicate: result.duplicate,
        createdNew: result.createdNew,
        record: result.record,
      });
    }
  );

  app.use('/api', express.json({ limit: '64kb' }));

  app.get('/api/health', (_req: Request, res: Response) => {
    const serverWebhook = process.env.N8N_WEBHOOK_URL?.trim() || '';
    let maskedHost: string | null = null;
    if (serverWebhook) {
      try {
        maskedHost = new URL(serverWebhook).host;
      } catch {
        maskedHost = 'configured';
      }
    }

    const callbackAuth = getExotelCallbackAuthConfig();
    const exotelApiSyncConfigured = Boolean(
      process.env.EXOTEL_ACCOUNT_SID?.trim() &&
        process.env.EXOTEL_API_KEY?.trim() &&
        process.env.EXOTEL_API_TOKEN?.trim()
    );

    res.json({
      status: 'ok',
      serverWebhookConfigured: Boolean(serverWebhook),
      serverWebhookHost: maskedHost,
      databaseReady: true,
      databaseFile: path.basename(getDatabasePath()),
      exotelCallbackAuthConfigured: callbackAuth.status === 'configured',
      exotelCallbackAuthStatus: callbackAuth.status,
      exotelCallbackAuthMethods: callbackAuth.configuredMethods,
      exotelApiSyncConfigured,
      timestamp: new Date().toISOString(),
    });
  });

  app.get('/api/calls', (req: Request, res: Response) => {
    const limit = typeof req.query.limit === 'string' ? Number(req.query.limit) : 250;
    const offset = typeof req.query.offset === 'string' ? Number(req.query.offset) : 0;
    const statusFilter = typeof req.query.status === 'string' ? req.query.status.trim() : '';
    const sourceFilter = typeof req.query.source === 'string' ? req.query.source.trim() : '';
    const searchQuery = typeof req.query.search === 'string' ? req.query.search.trim().toLowerCase() : '';

    let records = listCallRecords(Number.isFinite(limit) ? limit : 250, Number.isFinite(offset) ? offset : 0);

    if (statusFilter && statusFilter !== 'all') {
      records = records.filter((r) => r.status === statusFilter);
    }
    if (sourceFilter && sourceFilter !== 'all') {
      records = records.filter((r) => r.recordSource === sourceFilter);
    }
    if (searchQuery) {
      const digits = searchQuery.replace(/\D/g, '');
      records = records.filter((r) => {
        const matchPhone = digits ? r.phone.includes(digits) : r.phone.includes(searchQuery);
        const matchName = r.contactName?.toLowerCase().includes(searchQuery) ?? false;
        const matchSid = r.callSid?.toLowerCase().includes(searchQuery) ?? false;
        return matchPhone || matchName || matchSid;
      });
    }

    res.json({
      ok: true,
      records,
    });
  });

  app.post('/api/calls', (req: Request, res: Response) => {
    const body = req.body as Record<string, unknown> | undefined;
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      res.status(400).json({ ok: false, error: 'Request body must be a JSON object.' });
      return;
    }

    const phone = sanitizePhoneDigits(body.phone);
    if (phone.length < 8 || phone.length > 15) {
      res.status(400).json({ ok: false, error: 'Valid phone digits are required.' });
      return;
    }

    const language =
      typeof body.language === 'string' && ALLOWED_LANGUAGES.has(body.language)
        ? (body.language as 'English' | 'Tamil' | 'Hindi')
        : 'English';
    const voice =
      typeof body.voice === 'string' && ALLOWED_VOICES.has(body.voice)
        ? (body.voice as 'Male' | 'Female')
        : 'Female';

    const allowedStatuses = new Set<DbCallStatus>([
      'initiated',
      'ringing',
      'answered',
      'completed',
      'failed',
      'busy',
      'no-answer',
      'accepted',
      'pending',
      'unconfirmed',
    ]);
    const rawStatus = typeof body.status === 'string' ? (body.status as DbCallStatus) : 'pending';
    const status: DbCallStatus = allowedStatuses.has(rawStatus) ? rawStatus : 'pending';

    const allowedSources = new Set<DbRecordSource>(['Exotel', 'Website', 'API', 'Other']);
    const rawSource = typeof body.recordSource === 'string' ? (body.recordSource as DbRecordSource) : 'Website';
    const recordSource: DbRecordSource = allowedSources.has(rawSource) ? rawSource : 'Website';

    const record = createCallRecord({
      id: typeof body.id === 'string' ? body.id.trim().slice(0, 80) : undefined,
      callSid: typeof body.callSid === 'string' ? body.callSid.trim().slice(0, 120) : null,
      phone,
      contactName: typeof body.contactName === 'string' ? body.contactName.trim().slice(0, 120) : null,
      language,
      voice,
      messagePreview:
        typeof body.messagePreview === 'string' ? body.messagePreview.trim().slice(0, 1000) : '',
      status,
      backendStatus:
        typeof body.backendStatus === 'string' && body.backendStatus.trim()
          ? body.backendStatus.trim().slice(0, 80)
          : 'Request Accepted',
      callStartTime: normalizeExotelTimestamp(body.callStartTime) ?? new Date().toISOString(),
      durationSeconds: 0,
      recordSource,
      statusNote: typeof body.statusNote === 'string' ? body.statusNote.trim().slice(0, 300) : null,
      httpStatus: typeof body.httpStatus === 'number' ? body.httpStatus : null,
    });

    res.status(201).json({ ok: true, record });
  });

  app.post('/api/n8n/call', async (req: Request, res: Response) => {
    const startedAt = Date.now();
    const body = req.body as Record<string, unknown> | undefined;
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      res.status(400).json({ proxied: true, ok: false, error: 'Request body must be a JSON object.' });
      return;
    }

    const rawWebhookUrl =
      typeof body.webhookUrl === 'string' && body.webhookUrl.trim()
        ? body.webhookUrl.trim()
        : process.env.N8N_WEBHOOK_URL?.trim() || '';

    if (!rawWebhookUrl) {
      res.status(400).json({
        proxied: true,
        ok: false,
        error: 'N8N_WEBHOOK_URL is not configured. Add your n8n webhook URL in Settings or .env.',
      });
      return;
    }

    const validation = await validatePublicWebhookUrl(rawWebhookUrl);
    if (!validation.ok) {
      res.status(400).json({ proxied: true, ok: false, error: validation.error });
      return;
    }

    const phone = sanitizePhoneDigits(body.phone);
    if (phone.length < 8 || phone.length > 15) {
      res.status(400).json({
        proxied: true,
        ok: false,
        error: 'Phone number must contain 8 to 15 digits including country code.',
      });
      return;
    }

    const message = typeof body.message === 'string' ? body.message.trim().slice(0, 1000) : '';
    const language =
      typeof body.language === 'string' && ALLOWED_LANGUAGES.has(body.language)
        ? (body.language as 'English' | 'Tamil' | 'Hindi')
        : 'English';
    const voice =
      typeof body.voice === 'string' && ALLOWED_VOICES.has(body.voice)
        ? (body.voice as 'Male' | 'Female')
        : 'Female';

    const callId =
      typeof body.callId === 'string' && body.callId.trim()
        ? body.callId.trim().slice(0, 80)
        : `call-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`;
    const contactName =
      typeof body.contactName === 'string' && body.contactName.trim()
        ? body.contactName.trim().slice(0, 120)
        : null;
    const callOriginHeader = String(req.headers['x-call-origin'] || '').toLowerCase();
    const recordSource: DbRecordSource = callOriginHeader === 'website' ? 'Website' : 'API';
    const dispatchedAt = new Date().toISOString();

    try {
      const upstream = await forwardToWebhook(validation.url, {
        callId,
        phone,
        message,
        language,
        voice,
      });

      const outcome = extractRelayOutcomeForRecord(upstream);
      const callRecord = createCallRecord({
        id: callId,
        callSid: outcome.callSid,
        phone,
        contactName,
        language,
        voice,
        messagePreview: message,
        status: outcome.status,
        backendStatus: outcome.backendStatus,
        callStartTime: dispatchedAt,
        durationSeconds: 0,
        recordSource,
        statusNote: outcome.statusNote,
        httpStatus: upstream.httpStatus,
      });

      sendRelayOutcome(res, '/api/n8n/call', validation.url.host, startedAt, upstream, callRecord);
    } catch (err) {
      const isTimeout = err instanceof Error && err.name === 'AbortError';
      const errMsg = isTimeout
        ? 'n8n webhook request timed out after 15 seconds.'
        : err instanceof Error
          ? err.message
          : 'Failed to reach n8n webhook.';
      console.error(`[Relay] /api/n8n/call error host=${validation.url.host} timeout=${isTimeout}: ${errMsg}`);

      const callRecord = createCallRecord({
        id: callId,
        callSid: null,
        phone,
        contactName,
        language,
        voice,
        messagePreview: message,
        status: 'failed',
        backendStatus: isTimeout ? 'Request Timeout' : 'Relay Error',
        callStartTime: dispatchedAt,
        callEndTime: new Date().toISOString(),
        durationSeconds: 0,
        recordSource,
        statusNote: errMsg,
        httpStatus: isTimeout ? 408 : 424,
      });

      res.status(isTimeout ? 408 : 424).json({
        proxied: true,
        ok: false,
        error: errMsg,
        callRecord,
      });
    }
  });

  app.post('/api/n8n/test', async (req: Request, res: Response) => {
    const startedAt = Date.now();
    const body = req.body as Record<string, unknown> | undefined;
    const rawWebhookUrl =
      body && typeof body.webhookUrl === 'string' && body.webhookUrl.trim()
        ? body.webhookUrl.trim()
        : process.env.N8N_WEBHOOK_URL?.trim() || '';

    if (!rawWebhookUrl) {
      res.status(400).json({ proxied: true, ok: false, error: 'No webhook URL provided to test.' });
      return;
    }

    const validation = await validatePublicWebhookUrl(rawWebhookUrl);
    if (!validation.ok) {
      res.status(400).json({ proxied: true, ok: false, error: validation.error });
      return;
    }

    try {
      const upstream = await forwardToWebhook(validation.url, {
        event: 'voicecall_connection_test',
        dryRun: true,
        timestamp: new Date().toISOString(),
      });

      sendRelayOutcome(res, '/api/n8n/test', validation.url.host, startedAt, upstream);
    } catch (err) {
      const isTimeout = err instanceof Error && err.name === 'AbortError';
      const errMsg = isTimeout
        ? 'Connection test timed out after 15 seconds.'
        : err instanceof Error
          ? err.message
          : 'Unable to reach n8n webhook.';
      console.error(`[Relay] /api/n8n/test error host=${validation.url.host} timeout=${isTimeout}: ${errMsg}`);
      res.status(isTimeout ? 408 : 424).json({
        proxied: true,
        ok: false,
        error: errMsg,
      });
    }
  });

  // Optional direct Exotel Call Details sync for pending calls that already have a CallSid
  app.post('/api/exotel/sync', async (_req: Request, res: Response) => {
    const accountSid = process.env.EXOTEL_ACCOUNT_SID?.trim() || '';
    const apiKey = process.env.EXOTEL_API_KEY?.trim() || '';
    const apiToken = process.env.EXOTEL_API_TOKEN?.trim() || '';
    const rawSubdomain = (process.env.EXOTEL_SUBDOMAIN?.trim() || 'api.exotel.com').toLowerCase();

    if (!accountSid || !apiKey || !apiToken) {
      res.json({
        ok: true,
        configured: false,
        checked: 0,
        updated: 0,
        message: 'Exotel API polling credentials are not configured; waiting for Exotel StatusCallback updates.',
      });
      return;
    }

    if (!ALLOWED_EXOTEL_SUBDOMAINS.has(rawSubdomain)) {
      res.status(400).json({
        ok: false,
        configured: true,
        error: 'EXOTEL_SUBDOMAIN must be an official Exotel API domain (for example api.exotel.com or api.in.exotel.com).',
      });
      return;
    }

    const pendingCalls = listPendingCallsForSync();
    if (pendingCalls.length === 0) {
      res.json({ ok: true, configured: true, checked: 0, updated: 0 });
      return;
    }

    const authHeader = `Basic ${Buffer.from(`${apiKey}:${apiToken}`).toString('base64')}`;
    const knownSids = listKnownCallSids();
    let updated = 0;
    let activeSubdomain = rawSubdomain;
    let listHttpStatus: number | null = null;
    let callsFetched = 0;

    async function fetchExotelJson(pathSuffix: string): Promise<globalThis.Response> {
      const configuredExplicitly = Boolean(process.env.EXOTEL_SUBDOMAIN?.trim());
      const subdomainsToTry = configuredExplicitly
        ? [activeSubdomain]
        : activeSubdomain === 'api.in.exotel.com'
          ? ['api.in.exotel.com', 'api.exotel.com']
          : ['api.exotel.com', 'api.in.exotel.com'];

      let lastResp: globalThis.Response | null = null;
      for (const sub of subdomainsToTry) {
        const endpoint = `https://${sub}/v1/Accounts/${encodeURIComponent(accountSid)}${pathSuffix}`;
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 10000);
        try {
          const resp = await fetch(endpoint, {
            headers: {
              Authorization: authHeader,
              Accept: 'application/json',
            },
            signal: controller.signal,
          });
          lastResp = resp;
          if (resp.ok) {
            activeSubdomain = sub;
            return resp;
          }
          if (resp.status !== 401 && resp.status !== 403 && resp.status !== 404) {
            return resp;
          }
        } finally {
          clearTimeout(timer);
        }
      }
      if (!lastResp) {
        throw new Error('Unable to reach Exotel API.');
      }
      return lastResp;
    }

    const callsWithSid = pendingCalls.filter((c) => Boolean(c.callSid));
    const callsWithoutSid = pendingCalls.filter((c) => !c.callSid);

    for (const call of callsWithSid) {
      if (!call.callSid) continue;
      try {
        const resp = await fetchExotelJson(`/Calls/${encodeURIComponent(call.callSid)}.json`);
        if (!resp.ok) continue;
        const json = (await resp.json()) as { Call?: Record<string, unknown> };
        const exotelCall = json.Call;
        if (!exotelCall || typeof exotelCall !== 'object') continue;

        const rawStatus = typeof exotelCall.Status === 'string' ? exotelCall.Status : '';
        const mappedStatus = mapExotelStatus(rawStatus);
        const numericDuration = extractExotelDurationSeconds(exotelCall, mappedStatus);

        const outcome = applyExotelStatusCallback({
          callIdHint: call.id,
          callSid: call.callSid,
          phone: sanitizePhoneDigits(exotelCall.To ?? exotelCall.PhoneNumber) || call.phone,
          rawStatus: rawStatus || mappedStatus,
          mappedStatus,
          callStartTime: normalizeExotelTimestamp(exotelCall.StartTime ?? exotelCall.DateCreated),
          callEndTime: normalizeExotelTimestamp(exotelCall.EndTime),
          durationSeconds: numericDuration,
          recordingUrl: validateSafeHttpUrl(exotelCall.RecordingUrl),
          dateUpdated: normalizeExotelTimestamp(exotelCall.DateUpdated),
          payloadJson: JSON.stringify(exotelCall).slice(0, 4000),
        });

        if (!outcome.duplicate) {
          updated += 1;
        }
      } catch (err) {
        console.warn(`[Exotel Sync] Failed syncing ${call.callSid}:`, err instanceof Error ? err.message : err);
      }
    }

    if (callsWithoutSid.length > 0) {
      try {
        const resp = await fetchExotelJson('/Calls.json?PageSize=50');
        listHttpStatus = resp.status;

        if (resp.ok) {
          let clockSkewMs = 0;
          const serverDateHdr = resp.headers.get('date');
          const exotelNowMs = serverDateHdr ? Date.parse(serverDateHdr) : NaN;
          if (Number.isFinite(exotelNowMs)) {
            clockSkewMs = exotelNowMs - Date.now();
          }

          const json = (await resp.json()) as { Calls?: Array<Record<string, unknown>> } | Array<Record<string, unknown>>;
          const rawCalls = Array.isArray(json)
            ? json
            : Array.isArray(json?.Calls)
              ? json.Calls
              : [];
          callsFetched = rawCalls.length;

          for (const pendingCall of callsWithoutSid) {
            const expectedStartIso = pendingCall.callStartTime ?? pendingCall.createdAt;
            const localStartMs = Date.parse(expectedStartIso);
            const expectedExotelMs = Number.isFinite(localStartMs) ? localStartMs + clockSkewMs : Date.now() + clockSkewMs;

            let bestMatch: Record<string, unknown> | null = null;
            let bestDeltaMs = Number.POSITIVE_INFINITY;
            let phoneMatchCount = 0;

            for (const rawCandidate of rawCalls) {
              if (!rawCandidate || typeof rawCandidate !== 'object') continue;
              const candidate = (
                'Call' in rawCandidate &&
                rawCandidate.Call &&
                typeof rawCandidate.Call === 'object' &&
                !Array.isArray(rawCandidate.Call)
                  ? rawCandidate.Call
                  : rawCandidate
              ) as Record<string, unknown>;
              const sid = typeof candidate.Sid === 'string' ? candidate.Sid.trim() : '';
              if (!sid || knownSids.has(sid)) continue;

              const phoneFields = [
                candidate.To,
                candidate.PhoneNumber,
                candidate.Called,
                candidate.From,
              ].filter((v): v is string => typeof v === 'string' && v.trim().length > 0);

              if (!phoneFields.some((pf) => phonesMatch(pf, pendingCall.phone))) continue;
              phoneMatchCount += 1;

              const exotelStartIso = normalizeExotelTimestamp(candidate.StartTime ?? candidate.DateCreated);
              const exotelTimeMs = exotelStartIso ? Date.parse(exotelStartIso) : NaN;
              const deltaMs = Number.isFinite(exotelTimeMs)
                ? Math.abs(exotelTimeMs - expectedExotelMs)
                : Number.POSITIVE_INFINITY;

              // Allow matching within 30 minutes of adjusted call start time
              if (deltaMs <= 30 * 60 * 1000 && deltaMs < bestDeltaMs) {
                bestDeltaMs = deltaMs;
                bestMatch = candidate;
              }
            }

            console.log(
              `[Exotel Sync] Unlinked call=${pendingCall.id} phone=${pendingCall.phone} phoneMatches=${phoneMatchCount} clockSkewMin=${Math.round(clockSkewMs / 60000)} bestDeltaMin=${Number.isFinite(bestDeltaMs) ? Math.round(bestDeltaMs / 60000) : 'none'}`
            );

            if (bestMatch) {
              const matchedSid = String(bestMatch.Sid).trim();
              knownSids.add(matchedSid);
              const rawStatus = typeof bestMatch.Status === 'string' ? bestMatch.Status : '';
              const mappedStatus = mapExotelStatus(rawStatus);
              const numericDuration = extractExotelDurationSeconds(bestMatch, mappedStatus);

              const outcome = applyExotelStatusCallback({
                callIdHint: pendingCall.id,
                callSid: matchedSid,
                phone: pendingCall.phone,
                rawStatus: rawStatus || mappedStatus,
                mappedStatus,
                callStartTime: normalizeExotelTimestamp(bestMatch.StartTime ?? bestMatch.DateCreated),
                callEndTime: normalizeExotelTimestamp(bestMatch.EndTime),
                durationSeconds: numericDuration,
                recordingUrl: validateSafeHttpUrl(bestMatch.RecordingUrl),
                dateUpdated: normalizeExotelTimestamp(bestMatch.DateUpdated),
                payloadJson: JSON.stringify(bestMatch).slice(0, 4000),
              });

              if (!outcome.duplicate) {
                updated += 1;
              }
              console.log(
                `[Exotel Sync] Linked & synced unlinked call=${pendingCall.id} -> CallSid=${matchedSid} status=${mappedStatus} duration=${outcome.record.durationSeconds}s`
              );
            }
          }
        } else {
          console.warn(`[Exotel Sync] Calls.json on ${activeSubdomain} returned HTTP ${resp.status}`);
        }
      } catch (err) {
        console.warn('[Exotel Sync] Failed listing recent Exotel calls:', err instanceof Error ? err.message : err);
      }
    }

    res.json({
      ok: true,
      configured: true,
      subdomain: activeSubdomain,
      listHttpStatus,
      callsFetched,
      checked: pendingCalls.length,
      updated,
    });
  });

  // Backwards-compatible alias reading from persistent SQLite database
  app.get('/api/calls/confirmed', (_req: Request, res: Response) => {
    res.json({
      records: listCallRecords(200, 0),
    });
  });

  // Prevent unmatched /api/* paths or wrong HTTP methods from falling through to Vite/SPA HTML
  app.use('/api', (req: Request, res: Response) => {
    res.status(404).json({
      proxied: true,
      ok: false,
      error: `API route not found: ${req.method} ${req.originalUrl}`,
    });
  });

  // Always return JSON on Express body-parser or middleware errors under /api
  app.use('/api', (err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    const status =
      typeof err === 'object' &&
      err !== null &&
      'status' in err &&
      typeof (err as { status?: unknown }).status === 'number'
        ? (err as { status: number }).status
        : 500;
    const message = err instanceof Error ? err.message : 'Unexpected server relay error.';
    res.status(status).json({
      proxied: true,
      ok: false,
      error: message,
    });
  });

  const isProduction =
    process.env.NODE_ENV === 'production' ||
    process.env.npm_lifecycle_event === 'start';

  if (isProduction) {
    const distPath = path.resolve(__dirname, 'dist');
    if (fs.existsSync(distPath)) {
      app.use(express.static(distPath));
      app.get('*', (_req: Request, res: Response) => {
        res.sendFile(path.join(distPath, 'index.html'));
      });
    } else {
      app.get('*', (_req: Request, res: Response) => {
        res.status(503).send('Frontend build not found. Run "npm run build" before starting production server.');
      });
    }
  } else {
    const vitePromise = import('vite').then(({ createServer: createViteServer }) =>
      createViteServer({
        server: { middlewareMode: true },
        appType: 'spa',
      })
    );
    app.use(async (req: Request, res: Response, next: NextFunction) => {
      try {
        const vite = await vitePromise;
        vite.middlewares(req, res, next);
      } catch (err) {
        next(err);
      }
    });
  }

  const preferredPorts = getPreferredPorts();
  const httpServer = http.createServer(app);

  async function listenOnFirstAvailable(ports: number[]): Promise<number> {
    for (let i = 0; i < ports.length; i++) {
      const candidatePort = ports[i];
      try {
        await new Promise<void>((resolve, reject) => {
          const onError = (err: NodeJS.ErrnoException) => {
            httpServer.off('listening', onListening);
            reject(err);
          };
          const onListening = () => {
            httpServer.off('error', onError);
            resolve();
          };
          httpServer.once('error', onError);
          httpServer.once('listening', onListening);
          httpServer.listen(candidatePort, '0.0.0.0');
        });
        return candidatePort;
      } catch (err) {
        const code = (err as NodeJS.ErrnoException | undefined)?.code;
        if (code === 'EADDRINUSE' && i < ports.length - 1) {
          console.warn(`Port ${candidatePort} is already in use, falling back to port ${ports[i + 1]}...`);
          continue;
        }
        throw err;
      }
    }
    throw new Error('No available port to bind Express server.');
  }

  const boundPort = await listenOnFirstAvailable(preferredPorts);
  console.log(`VoiceCall Automation server running on http://localhost:${boundPort}`);
}

createServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
