import { describe, it, expect } from 'vitest';
import { http, HttpResponse } from 'msw';
import { server } from '../mocks/server.js';
import { ThreatLockerClient } from '../../src/index.js';

// Contracts from the official KB (threatlocker.kb.help/portalapiapprovalrequest
// and /processing-application-control-approval-requests-through-api) and the
// public portalapi swagger: requests in a child organization need the
// ManagedOrganizationId header, and the write endpoints are POSTs that must
// never be replayed.

const BASE_URL = 'https://portalapi.g.threatlocker.com/portalapi';
const ORG = '11111111-1111-1111-1111-111111111111';
const REQ = '22222222-2222-2222-2222-222222222222';

const client = new ThreatLockerClient({ apiKey: 'test-api-key' });

function capture(method: 'get' | 'post', path: string, status = 200) {
  const seen: { url?: URL; headers?: Headers; body?: any; count: number } = { count: 0 };
  server.use(
    http[method](`${BASE_URL}${path}`, async ({ request }) => {
      seen.count += 1;
      seen.url = new URL(request.url);
      seen.headers = request.headers;
      if (method === 'post') seen.body = await request.json();
      return status === 200 ? HttpResponse.json({ ok: true }) : new HttpResponse('fail', { status });
    }),
  );
  return seen;
}

describe('approvalRequests organizationId (child organizations)', () => {
  it('get() sends organizationId as the ManagedOrganizationId header', async () => {
    const seen = capture('get', '/ApprovalRequest/ApprovalRequestGetById');
    await client.approvalRequests.get(REQ, { organizationId: ORG });
    expect(seen.url?.searchParams.get('approvalRequestId')).toBe(REQ);
    expect(seen.headers?.get('managedorganizationid')).toBe(ORG);
  });

  it('getPermitApplication() sends organizationId as the ManagedOrganizationId header', async () => {
    const seen = capture('get', '/ApprovalRequest/ApprovalRequestGetPermitApplicationById');
    await client.approvalRequests.getPermitApplication(REQ, { organizationId: ORG });
    expect(seen.headers?.get('managedorganizationid')).toBe(ORG);
  });

  it('rejects a blank organizationId before any request', async () => {
    const seen = capture('get', '/ApprovalRequest/ApprovalRequestGetPermitApplicationById');
    await expect(client.approvalRequests.getPermitApplication(REQ, { organizationId: '  ' })).rejects.toThrow(/organizationId/);
    expect(seen.count).toBe(0);
  });
});

describe('approvalRequests.permitApplication', () => {
  const body = {
    approvalRequest: { approvalRequestId: REQ, json: '{}' },
    matchingApplications: { useNewApplication: true, newApplicationName: 'Test App' },
    policyConditions: { useExistingPolicy: false, manualOptions: [{ hash: 'ABC' }], ruleId: 0 },
    policyLevel: { toComputer: true },
    ringfenceActionId: 0,
  };

  it('POSTs the body unchanged with the ManagedOrganizationId header', async () => {
    const seen = capture('post', '/ApprovalRequest/ApprovalRequestPermitApplication');
    await client.approvalRequests.permitApplication(body, { organizationId: ORG });
    expect(seen.body).toEqual(body);
    expect(seen.headers?.get('managedorganizationid')).toBe(ORG);
  });

  it('is never replayed after a 503', async () => {
    const seen = capture('post', '/ApprovalRequest/ApprovalRequestPermitApplication', 503);
    await expect(client.approvalRequests.permitApplication(body, { organizationId: ORG })).rejects.toThrow();
    expect(seen.count).toBe(1);
  });

  it('needs approvalRequest.approvalRequestId', async () => {
    const seen = capture('post', '/ApprovalRequest/ApprovalRequestPermitApplication');
    await expect(client.approvalRequests.permitApplication({ approvalRequest: { approvalRequestId: '' } })).rejects.toThrow(/approvalRequestId/);
    expect(seen.count).toBe(0);
  });
});

describe('approvalRequests.reject', () => {
  it('sends approvalRequestDtos and the reason fields', async () => {
    const seen = capture('post', '/ApprovalRequest/ApprovalRequestUpdateForReject');
    await client.approvalRequests.reject(
      { approvalRequests: [{ approvalRequestId: REQ, statusId: 1 }], rejectReason: 'Not business software', notifyOnResponse: true, responseReason: 'Not approved' },
      { organizationId: ORG },
    );
    expect(seen.body.approvalRequestDtos).toEqual([{ approvalRequestId: REQ, statusId: 1 }]);
    expect(seen.body.rejectReason).toBe('Not business software');
    expect(seen.body.notifyOnResponse).toBe(true);
    expect(seen.body.responseReason).toBe('Not approved');
    expect(seen.body.isVDI).toBe(false);
    expect(seen.headers?.get('managedorganizationid')).toBe(ORG);
  });

  it('defaults to not notifying the requestor', async () => {
    const seen = capture('post', '/ApprovalRequest/ApprovalRequestUpdateForReject');
    await client.approvalRequests.reject({ approvalRequests: [{ approvalRequestId: REQ }] });
    expect(seen.body.notifyOnResponse).toBe(false);
  });

  it('needs at least one request', async () => {
    await expect(client.approvalRequests.reject({ approvalRequests: [] })).rejects.toThrow(/at least one/);
  });
});

describe('approvalRequests.takeOwnership', () => {
  it('POSTs the request object with the ManagedOrganizationId header', async () => {
    const seen = capture('post', '/ApprovalRequest/ApprovalRequestUpdateForTakeOwnership');
    await client.approvalRequests.takeOwnership({ approvalRequestId: REQ, statusId: 1 }, { organizationId: ORG });
    expect(seen.body).toEqual({ approvalRequestId: REQ, statusId: 1 });
    expect(seen.headers?.get('managedorganizationid')).toBe(ORG);
  });
});
