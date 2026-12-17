import { describe, it, expect } from 'vitest';
import { http, HttpResponse } from 'msw';
import { server } from '../mocks/server.js';
import { ThreatLockerClient } from '../../src/index.js';

// Request shapes from the public portalapi swagger
// (/swagger/public/swagger.json). Responses are undocumented, so the tests
// only pin the requests and the list unwrapping.

const BASE_URL = 'https://portalapi.g.threatlocker.com/portalapi';
const ORG = '11111111-1111-1111-1111-111111111111';
const ID = '33333333-3333-3333-3333-333333333333';
const client = new ThreatLockerClient({ apiKey: 'test-api-key' });

function capture(method: 'get' | 'post', path: string, reply: unknown = {}) {
  const seen: { url?: URL; headers?: Headers; body?: any; count: number } = { count: 0 };
  server.use(
    http[method](`${BASE_URL}${path}`, async ({ request }) => {
      seen.count += 1;
      seen.url = new URL(request.url);
      seen.headers = request.headers;
      if (method === 'post') seen.body = await request.json();
      return HttpResponse.json(reply as any);
    }),
  );
  return seen;
}

describe('get-by-id lookups send the id and ManagedOrganizationId', () => {
  const cases: Array<[string, string, string, () => Promise<unknown>]> = [
    ['policies.get', '/Policy/PolicyGetById', 'policyId', () => client.policies.get(ID, { organizationId: ORG })],
    ['applications.get', '/Application/ApplicationGetById', 'applicationId', () => client.applications.get(ID, { organizationId: ORG })],
    ['applications.getResearchDetails', '/Application/ApplicationGetResearchDetailsById', 'applicationId', () => client.applications.getResearchDetails(ID, { organizationId: ORG })],
    ['tags.get', '/Tag/TagGetById', 'tagId', () => client.tags.get(ID, { organizationId: ORG })],
  ];
  for (const [name, path, param, call] of cases) {
    it(name, async () => {
      const seen = capture('get', path);
      await call();
      expect(seen.url?.searchParams.get(param)).toBe(ID);
      expect(seen.headers?.get('managedorganizationid')).toBe(ORG);
    });
  }

  it('rejects a blank id before any request', async () => {
    const seen = capture('get', '/Policy/PolicyGetById');
    await expect(client.policies.get(' ')).rejects.toThrow(/policyId/);
    expect(seen.count).toBe(0);
  });
});

describe('ringfence', () => {
  it('get() puts the id in the path', async () => {
    const seen = capture('get', `/RingfencePolicy/${ID}`);
    await client.ringfence.get(ID, { organizationId: ORG });
    expect(seen.count).toBe(1);
    expect(seen.headers?.get('managedorganizationid')).toBe(ORG);
  });

  it('hasLegacyPolicy() sends both id lists', async () => {
    const seen = capture('post', '/RingfencePolicy/HasLegacyPolicy', true);
    await client.ringfence.hasLegacyPolicy({ applicationIds: [ID] });
    expect(seen.body).toEqual({ ringfencePolicyIds: [], applicationIds: [ID] });
  });

  it('hasLegacyPolicy() needs at least one id', async () => {
    await expect(client.ringfence.hasLegacyPolicy({})).rejects.toThrow(/ringfencePolicyIds or applicationIds/);
  });
});

describe('applications.search and getMatching', () => {
  it('search() sends the documented body and unwraps a bare array', async () => {
    const seen = capture('post', '/Application/ApplicationGetForApplicationOptions', [{ applicationId: ID, name: 'Chrome' }]);
    const result = await client.applications.search({ organizationId: ORG, searchText: 'chrome', includeBuiltIn: true });
    expect(seen.body).toMatchObject({ organizationId: ORG, osType: 1, includeBuiltIn: true, searchText: 'chrome', onlyPermitted: false });
    expect(result).toEqual([{ applicationId: ID, name: 'Chrome' }]);
  });

  it('getMatching() unwraps { matchingApplications } and keeps organizationId out of the body', async () => {
    const seen = capture('post', '/Application/ApplicationGetMatchingList', { matchingApplications: [{ applicationId: ID }] });
    const result = await client.applications.getMatching({ sha256: 'ABC', organizationId: ORG });
    expect(seen.body).toEqual({ osType: 1, sha256: 'ABC' });
    expect(seen.headers?.get('managedorganizationid')).toBe(ORG);
    expect(result).toEqual([{ applicationId: ID }]);
  });

  it('getMatching() needs an identifying field', async () => {
    await expect(client.applications.getMatching({})).rejects.toThrow(/at least one/);
  });
});

describe('systemAudit.search', () => {
  it('defaults to the last 7 days and sends the user as emailAddress and username', async () => {
    const seen = capture('post', '/SystemAudit/SystemAuditGetByParameters', []);
    await client.systemAudit.search({ username: 'adrian', action: 'Delete' }, new Date('2026-12-17T00:00:00Z'));
    expect(seen.body).toMatchObject({
      startDate: '2026-12-10T00:00:00.000Z',
      endDate: '2026-12-17T00:00:00.000Z',
      emailAddress: 'adrian',
      username: 'adrian',
      action: 'Delete',
      pageNumber: 1,
      pageSize: 25,
      viewChildOrganizations: false,
    });
  });
});

describe('computer lookups', () => {
  it('getAgentVersions() sends includeChildOrganizations', async () => {
    const seen = capture('get', '/Computer/ComputerGetThreatlockerVersions', []);
    await client.computers.getAgentVersions({ includeChildOrganizations: true });
    expect(seen.url?.searchParams.get('includeChildOrganizations')).toBe('true');
  });

  it('listOnline() pages', async () => {
    const seen = capture('get', '/OnlineDevices/OnlineDevicesGetByParameters', []);
    await client.computers.listOnline({ pageSize: 50 });
    expect(seen.url?.searchParams.get('pageSize')).toBe('50');
    expect(seen.url?.searchParams.get('orderBy')).toBe('HostName');
  });

  it('computerGroups.getForPermitApplication() sends osType and the organization', async () => {
    const seen = capture('get', '/ComputerGroup/ComputerGroupGetForPermitApplication', []);
    await client.computerGroups.getForPermitApplication({ organizationId: ORG });
    expect(seen.url?.searchParams.get('osType')).toBe('1');
    expect(seen.headers?.get('managedorganizationid')).toBe(ORG);
  });
});

describe('tags.list', () => {
  it('sends the defaults', async () => {
    const seen = capture('get', '/Tag/TagGetDowndownOptionsByOrganizationId', []);
    await client.tags.list();
    expect(seen.url?.searchParams.get('tagType')).toBe('1');
    expect(seen.url?.searchParams.get('includeBuiltIns')).toBe('false');
  });
});
