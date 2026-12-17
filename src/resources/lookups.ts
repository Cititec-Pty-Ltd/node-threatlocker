import type { HttpClient } from '../http.js';
import { nonEmptyString } from '../validation.js';
import { unwrapPaginatedResponse } from '../pagination.js';
import type { PaginatedResponse } from '../types/index.js';

/**
 * Read-only lookups added from the public portalapi swagger
 * (portalapi.<instance>.threatlocker.com/swagger/public/swagger.json).
 * The swagger documents requests but not responses, so results are returned
 * as the portal sends them. Every call takes an optional organizationId,
 * sent as the ManagedOrganizationId header: objects in a child organization
 * are not found without it.
 */
export type LookupRecord = Record<string, unknown>;

export interface OrganizationScope {
  /** GUID of the organization that owns the object; sent as ManagedOrganizationId. */
  organizationId?: string;
}

/** OS types used across portalapi: 0 all, 1 Windows, 2 macOS, 3 Linux, 5 Windows XP. */
export type OsType = 0 | 1 | 2 | 3 | 5;

function org(method: string, scope?: OrganizationScope): string | undefined {
  if (scope?.organizationId == null) return undefined;
  const id = nonEmptyString(scope.organizationId);
  if (!id) throw new Error(`${method} organizationId must be a non-empty string (organization GUID).`);
  return id;
}

function requireId(method: string, name: string, value: unknown): string {
  const id = nonEmptyString(value);
  if (!id) throw new Error(`${method} needs ${name} (GUID).`);
  return id;
}

function toList(data: unknown, key?: string): LookupRecord[] {
  if (Array.isArray(data)) return data as LookupRecord[];
  if (data && typeof data === 'object' && key && Array.isArray((data as LookupRecord)[key])) {
    return (data as LookupRecord)[key] as LookupRecord[];
  }
  return [];
}

export interface ApplicationSearchParams extends OrganizationScope {
  /** Name to search for. */
  searchText?: string;
  /** Include ThreatLocker-maintained (built-in) applications (default false). */
  includeBuiltIn?: boolean;
  osType?: OsType;
  /** Only applications permitted by a policy (default false). */
  onlyPermitted?: boolean;
}

export interface ApplicationMatchParams extends OrganizationScope {
  hash?: string;
  sha256?: string;
  path?: string;
  processPath?: string;
  certs?: Array<{ sha?: string; subject?: string; validCert?: boolean }>;
  createdBys?: string[];
  osType?: OsType;
  approvalRequestId?: string;
}

export class ApplicationsResource {
  constructor(private readonly http: HttpClient) {}

  /** GET ApplicationGetById: the application and its file rules. */
  async get(applicationId: string, scope?: OrganizationScope): Promise<LookupRecord> {
    const id = requireId('applications.get', 'applicationId', applicationId);
    return this.http.request<LookupRecord>('/Application/ApplicationGetById', {
      params: { applicationId: id },
      managedOrganizationId: org('applications.get', scope),
    });
  }

  /** GET ApplicationGetResearchDetailsById: ThreatLocker's research notes on an application. */
  async getResearchDetails(applicationId: string, scope?: OrganizationScope): Promise<LookupRecord> {
    const id = requireId('applications.getResearchDetails', 'applicationId', applicationId);
    return this.http.request<LookupRecord>('/Application/ApplicationGetResearchDetailsById', {
      params: { applicationId: id },
      managedOrganizationId: org('applications.getResearchDetails', scope),
    });
  }

  /** POST ApplicationGetForApplicationOptions: search applications in an organization by name. */
  async search(params: ApplicationSearchParams = {}): Promise<LookupRecord[]> {
    const body = {
      organizationId: nonEmptyString(params.organizationId) ?? '',
      osType: params.osType ?? 1,
      includeBuiltIn: params.includeBuiltIn ?? false,
      searchText: params.searchText ?? '',
      onlyPermitted: params.onlyPermitted ?? false,
      onlyPermittedForAppliesTo: false,
    };
    const data = await this.http.request<unknown>('/Application/ApplicationGetForApplicationOptions', {
      method: 'POST',
      idempotent: true, // read-only search
      body,
      managedOrganizationId: org('applications.search', params),
    });
    return toList(data, 'applications');
  }

  /**
   * POST ApplicationGetMatchingList: applications a file matches, from its
   * hash, SHA256, path and/or certificate. ThreatLocker recommends at least
   * one identifying field per call.
   */
  async getMatching(params: ApplicationMatchParams): Promise<LookupRecord[]> {
    const { organizationId, ...rest } = params ?? {};
    if (!nonEmptyString(rest.hash) && !nonEmptyString(rest.sha256) && !nonEmptyString(rest.path) && !(rest.certs && rest.certs.length)) {
      throw new Error('applications.getMatching needs at least one of hash, sha256, path or certs.');
    }
    const body = { osType: 1, ...rest };
    const data = await this.http.request<unknown>('/Application/ApplicationGetMatchingList', {
      method: 'POST',
      idempotent: true, // read-only search
      body,
      managedOrganizationId: org('applications.getMatching', { organizationId }),
    });
    return toList(data, 'matchingApplications');
  }
}

export class PoliciesResource {
  constructor(private readonly http: HttpClient) {}

  /** GET PolicyGetById: a policy (the policyId on audit rows and approval requests). */
  async get(policyId: string, scope?: OrganizationScope): Promise<LookupRecord> {
    const id = requireId('policies.get', 'policyId', policyId);
    return this.http.request<LookupRecord>('/Policy/PolicyGetById', {
      params: { policyId: id },
      managedOrganizationId: org('policies.get', scope),
    });
  }
}

export class RingfenceResource {
  constructor(private readonly http: HttpClient) {}

  /** GET RingfencePolicy/{ringfencePolicyId}: what a ringfenced application may reach. */
  async get(ringfencePolicyId: string, scope?: OrganizationScope): Promise<LookupRecord> {
    const id = requireId('ringfence.get', 'ringfencePolicyId', ringfencePolicyId);
    return this.http.request<LookupRecord>(`/RingfencePolicy/${encodeURIComponent(id)}`, {
      managedOrganizationId: org('ringfence.get', scope),
    });
  }

  /** POST RingfencePolicy/HasLegacyPolicy: whether ringfence policies or applications still use the legacy format. */
  async hasLegacyPolicy(params: { ringfencePolicyIds?: string[]; applicationIds?: string[] } & OrganizationScope): Promise<unknown> {
    const ringfencePolicyIds = params?.ringfencePolicyIds ?? [];
    const applicationIds = params?.applicationIds ?? [];
    if (ringfencePolicyIds.length === 0 && applicationIds.length === 0) {
      throw new Error('ringfence.hasLegacyPolicy needs ringfencePolicyIds or applicationIds.');
    }
    const organizationId = org('ringfence.hasLegacyPolicy', params);
    return this.http.request<unknown>('/RingfencePolicy/HasLegacyPolicy', {
      method: 'POST',
      idempotent: true, // read-only check
      body: { ringfencePolicyIds, applicationIds, ...(organizationId ? { organizationId } : {}) },
      managedOrganizationId: organizationId,
    });
  }

  /** GET RingfencePolicy/GetRingfenceAgentVersion: the agent version the current ringfencing needs. */
  async getAgentVersion(scope?: OrganizationScope): Promise<unknown> {
    return this.http.request<unknown>('/RingfencePolicy/GetRingfenceAgentVersion', {
      managedOrganizationId: org('ringfence.getAgentVersion', scope),
    });
  }
}

export interface SystemAuditSearchParams extends OrganizationScope {
  /** Portal user (email); wildcards with *, otherwise "contains". */
  username?: string;
  /** e.g. Read, Create, Update, Delete, Login. */
  action?: string;
  ipAddress?: string;
  /** e.g. Permitted, Denied. */
  effectiveAction?: string;
  /** Text in the details; wildcards with *, otherwise "contains". */
  details?: string;
  /** ISO dates; default the last 7 days. */
  startDate?: string;
  endDate?: string;
  viewChildOrganizations?: boolean;
  /** The object changed or viewed (GUID). */
  objectId?: string;
  pageNumber?: number;
  pageSize?: number;
}

export class SystemAuditResource {
  constructor(private readonly http: HttpClient) {}

  /**
   * POST SystemAuditGetByParameters: the portal's own audit of who did what
   * (logins, approvals, policy and computer changes).
   */
  async search(params: SystemAuditSearchParams = {}, now: Date = new Date()): Promise<PaginatedResponse<LookupRecord>> {
    const pageNumber = params.pageNumber ?? 1;
    const pageSize = params.pageSize ?? 25;
    const endDate = params.endDate ?? now.toISOString();
    const startDate = params.startDate ?? new Date(Date.parse(endDate) - 7 * 24 * 3600 * 1000).toISOString();
    if (Number.isNaN(Date.parse(startDate)) || Number.isNaN(Date.parse(endDate))) {
      throw new Error('systemAudit.search startDate and endDate must be ISO 8601 dates.');
    }
    const body: LookupRecord = {
      startDate,
      endDate,
      pageNumber,
      pageSize,
      viewChildOrganizations: params.viewChildOrganizations ?? false,
    };
    for (const k of ['action', 'ipAddress', 'effectiveAction', 'details', 'objectId'] as const) {
      const v = nonEmptyString(params[k]);
      if (v) body[k] = v;
    }
    // The swagger schema names the user field emailAddress; its own sample
    // request says username. Send both so either spelling filters.
    const user = nonEmptyString(params.username);
    if (user) {
      body.emailAddress = user;
      body.username = user;
    }
    const { data, pagination } = await this.http.requestWithMeta<any>('/SystemAudit/SystemAuditGetByParameters', {
      method: 'POST',
      idempotent: true, // read-only search
      body,
      managedOrganizationId: org('systemAudit.search', params),
    });
    return unwrapPaginatedResponse<LookupRecord>(data, pageNumber, pageSize, pagination);
  }
}

export class TagsResource {
  constructor(private readonly http: HttpClient) {}

  /** GET TagGetDowndownOptionsByOrganizationId (sic): the tags an organization can use. */
  async list(params: { includeBuiltIns?: boolean; tagType?: number } & OrganizationScope = {}): Promise<LookupRecord[]> {
    const data = await this.http.request<unknown>('/Tag/TagGetDowndownOptionsByOrganizationId', {
      params: { includeBuiltIns: params.includeBuiltIns ?? false, tagType: params.tagType ?? 1 },
      managedOrganizationId: org('tags.list', params),
    });
    return toList(data, 'tags');
  }

  /** GET TagGetById: a tag and its values. */
  async get(tagId: string, scope?: OrganizationScope): Promise<LookupRecord> {
    const id = requireId('tags.get', 'tagId', tagId);
    return this.http.request<LookupRecord>('/Tag/TagGetById', {
      params: { tagId: id },
      managedOrganizationId: org('tags.get', scope),
    });
  }
}

/** Extra computer lookups, mixed into ComputersResource. */
export async function getAgentVersions(http: HttpClient, params: { includeChildOrganizations?: boolean } & OrganizationScope = {}): Promise<LookupRecord[]> {
  const data = await http.request<unknown>('/Computer/ComputerGetThreatlockerVersions', {
    params: { includeChildOrganizations: params.includeChildOrganizations ?? false },
    managedOrganizationId: org('computers.getAgentVersions', params),
  });
  return toList(data, 'versions');
}

export async function listOnline(
  http: HttpClient,
  params: { pageNumber?: number; pageSize?: number } & OrganizationScope = {},
): Promise<PaginatedResponse<LookupRecord>> {
  const pageNumber = params.pageNumber ?? 1;
  const pageSize = params.pageSize ?? 25;
  const { data, pagination } = await http.requestWithMeta<any>('/OnlineDevices/OnlineDevicesGetByParameters', {
    params: { pageNumber, pageSize, orderBy: 'HostName', isAscending: true },
    managedOrganizationId: org('computers.listOnline', params),
  });
  return unwrapPaginatedResponse<LookupRecord>(data, pageNumber, pageSize, pagination);
}

export async function getGroupsForPermitApplication(
  http: HttpClient,
  params: { osType?: OsType } & OrganizationScope = {},
): Promise<LookupRecord[]> {
  const data = await http.request<unknown>('/ComputerGroup/ComputerGroupGetForPermitApplication', {
    params: { osType: params.osType ?? 1 },
    managedOrganizationId: org('computerGroups.getForPermitApplication', params),
  });
  return toList(data, 'groups');
}
