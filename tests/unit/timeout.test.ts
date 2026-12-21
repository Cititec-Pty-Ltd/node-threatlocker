import { describe, it, expect } from 'vitest';
import { http, HttpResponse, delay } from 'msw';
import { server } from '../mocks/server.js';
import { ServiceError, ThreatLockerClient, TimeoutError } from '../../src/index.js';
import { DEFAULT_TIMEOUT_MS, HttpClient } from '../../src/http.js';
import { RateLimiter } from '../../src/rate-limiter.js';

const BASE_URL = 'https://portalapi.g.threatlocker.com/portalapi';

const makeHttp = (timeoutMs?: number, maxRetries = 3) =>
  new HttpClient({ baseUrl: BASE_URL, apiKey: 'k', maxRetries, rateLimiter: new RateLimiter(1000), timeoutMs });

/** Counts requests to /Thing; the first `slowCalls` of them answer too late. */
function slowThing(method: 'get' | 'post', slowCalls = Infinity) {
  const state = { count: 0 };
  server.use(
    http[method](`${BASE_URL}/Thing`, async () => {
      state.count++;
      if (state.count <= slowCalls) await delay(400);
      return HttpResponse.json({ ok: true });
    }),
  );
  return state;
}

describe('request timeout', () => {
  it('defaults to 30 s', () => {
    expect(DEFAULT_TIMEOUT_MS).toBe(30_000);
  });

  it('does not affect a request that answers in time', async () => {
    slowThing('get', 0);
    await expect(makeHttp(200).request('/Thing')).resolves.toEqual({ ok: true });
  });

  it('fails a write with a TimeoutError and never sends it again', async () => {
    const state = slowThing('post');

    const error = await makeHttp(50).request('/Thing', { method: 'POST', body: { a: 1 } }).catch((e: unknown) => e);

    expect(error).toBeInstanceOf(TimeoutError);
    expect(error).toBeInstanceOf(ServiceError);
    expect((error as TimeoutError).name).toBe('TimeoutError');
    expect((error as TimeoutError).timeoutMs).toBe(50);
    expect((error as TimeoutError).statusCode).toBe(408);
    expect((error as TimeoutError).message).toBe(
      'ThreatLocker did not answer within 0.1 s (request timed out) for /Thing. ' +
        'The request was not sent again; it may or may not have taken effect, so check before repeating it.',
    );
    await delay(100);
    expect(state.count).toBe(1);
  });

  it('retries a timed-out read once, then reports the timeout', async () => {
    const state = slowThing('get');

    const error = await makeHttp(50, 5).request('/Thing').catch((e: unknown) => e);

    expect(error).toBeInstanceOf(TimeoutError);
    expect((error as Error).message).toBe('ThreatLocker did not answer within 0.1 s (request timed out) for /Thing.');
    expect(state.count).toBe(2);
  });

  it('returns the retried read when the second attempt answers in time', async () => {
    const state = slowThing('get', 1);

    await expect(makeHttp(50).request('/Thing')).resolves.toEqual({ ok: true });
    expect(state.count).toBe(2);
  });

  it('does not retry a timed-out read when maxRetries is 0', async () => {
    const state = slowThing('get');

    await expect(makeHttp(50, 0).request('/Thing')).rejects.toBeInstanceOf(TimeoutError);
    expect(state.count).toBe(1);
  });

  it('retries a read-only POST search (idempotent: true) but not a plain POST', async () => {
    const state = slowThing('post', 1);

    await expect(makeHttp(50).request('/Thing', { method: 'POST', body: {}, idempotent: true })).resolves.toEqual({ ok: true });
    expect(state.count).toBe(2);
  });

  it('lets one request override the client timeout', async () => {
    slowThing('get');

    const error = await makeHttp(10_000, 0).request('/Thing', { timeoutMs: 50 }).catch((e: unknown) => e);

    expect(error).toBeInstanceOf(TimeoutError);
    expect((error as TimeoutError).timeoutMs).toBe(50);
  });

  it('falls back to the default for a timeout that is not a whole number Node timers handle', async () => {
    slowThing('get', 0);
    for (const bad of [0, -1, Number.NaN, Number.POSITIVE_INFINITY, 1500.5, 2_147_483_648, 4_294_967_296]) {
      await expect(makeHttp(bad).request('/Thing')).resolves.toEqual({ ok: true });
    }
  });

  it('takes timeoutMs from the client config', async () => {
    server.use(
      http.post(`${BASE_URL}/ApprovalRequest/ApprovalRequestUpdateForTakeOwnership`, async () => {
        await delay(400);
        return HttpResponse.json({});
      }),
    );
    const client = new ThreatLockerClient({ apiKey: 'k', timeoutMs: 50 });

    const error = await client.approvalRequests
      .takeOwnership({ approvalRequestId: 'a1b2c3d4-e5f6-7890-abcd-ef1234567890' })
      .catch((e: unknown) => e);

    expect(error).toBeInstanceOf(TimeoutError);
    expect((error as Error).message).toContain('request timed out');
  });
});
