import type { HttpClient } from '../http.js';
import type {
  ApprovalRequest,
  ApprovalRequestListParams,
  ApprovalRequestOrganizationOptions,
  PermitApplication,
  PermitApplicationRequest,
  RejectApprovalRequestsParams,
  PaginatedResponse,
} from '../types/index.js';
import { nonEmptyString } from '../validation.js';
import { unwrapPaginatedResponse } from '../pagination.js';
import { AuthenticationError } from '../errors.js';

/**
 * Status name → statusId mapping, from the official endpoint reference
 * (threatlocker.kb.help/portalapiapprovalrequest). The endpoint hard-requires
 * statusId — omitting it is an HTTP 500 on every live instance.
 */
const STATUS_IDS: Record<string, number> = {
  pending: 1,
  approved: 4,
  notlearned: 6,
  rejected: 10,
  denied: 10, // common alias for Rejected
  addedtoapplication: 12,
  escalated: 13,
  selfapproved: 16,
};

function resolveStatusId(status: string | undefined): number {
  if (!status || status.toLowerCase() === 'all') return 1; // API has no "all"; Pending is the portal default view
  const key = status.toLowerCase().replace(/[\s_-]/g, '');
  const id = STATUS_IDS[key];
  if (id === undefined) {
    throw new Error(
      `Unknown approval request status "${status}". Valid statuses: Pending, Approved, Rejected, ` +
        'Not Learned, Added to Application, Escalated, Self-Approved.',
    );
  }
  return id;
}

const APPROVAL_AUTH_MESSAGE =
  'The API key was rejected for the Approval Center; ' +
  'check that the ThreatLocker API user/role has Approval Center (approval request) view permissions for this organization.';

/**
 * Resolves the optional organizationId into the ManagedOrganizationId header
 * value. Requests in child organizations need it: without it the portal looks
 * in the API key's own organization and answers 400 "Bad request".
 */
function managedOrganization(method: string, options?: ApprovalRequestOrganizationOptions): string | undefined {
  if (options?.organizationId == null) return undefined;
  const id = nonEmptyString(options.organizationId);
  if (!id) throw new Error(`approvalRequests.${method} organizationId must be a non-empty string (organization GUID).`);
  return id;
}

function requireRequestId(method: string, value: unknown): string {
  const id = nonEmptyString(typeof value === 'number' ? String(value) : value);
  if (!id) throw new Error(`approvalRequests.${method} needs an approvalRequestId (GUID).`);
  return id;
}

export class ApprovalRequestsResource {
  constructor(private readonly http: HttpClient) {}

  private async guardAuth<T>(call: () => Promise<T>): Promise<T> {
    try {
      return await call();
    } catch (err) {
      if (err instanceof AuthenticationError) {
        throw new AuthenticationError(`${err.message}. ${APPROVAL_AUTH_MESSAGE}`, err.response);
      }
      throw err;
    }
  }

  async list(params: ApprovalRequestListParams = {}): Promise<PaginatedResponse<ApprovalRequest>> {
    // Endpoint-specific body — this endpoint uses showChildOrganizations, not
    // the childOrganizations field the other search endpoints take.
    const body = {
      statusId: resolveStatusId(params.status),
      pageNumber: params.pageNumber ?? 1,
      pageSize: params.pageSize ?? 25,
      isAscending: params.isAscending ?? false,
      orderBy: params.orderBy ?? 'datetime',
      searchText: params.searchText ?? '',
      showChildOrganizations: params.childOrganizations ?? false,
    };
    const { data, pagination } = await this.guardAuth(() => this.http.requestWithMeta<any>('/ApprovalRequest/ApprovalRequestGetByParameters', {
      method: 'POST',
      idempotent: true, // read-only search
      body,
    }));
    return unwrapPaginatedResponse<ApprovalRequest>(data, body.pageNumber, body.pageSize, pagination);
  }

  /**
   * Gets one approval request. For a request in a child organization pass
   * `organizationId` (the organizationId on its list row); it is sent as the
   * ManagedOrganizationId header.
   */
  async get(id: number | string, options?: ApprovalRequestOrganizationOptions): Promise<ApprovalRequest> {
    const managedOrganizationId = managedOrganization('get', options);
    return this.guardAuth(() => this.http.request<ApprovalRequest>('/ApprovalRequest/ApprovalRequestGetById', {
      params: { approvalRequestId: id },
      managedOrganizationId,
    }));
  }

  async getPendingCount(params: { includeChildOrganizations?: boolean } = {}): Promise<number> {
    // The endpoint returns a bare integer (live-verified), not an object.
    const response = await this.guardAuth(() => this.http.request<number | { count?: number }>('/ApprovalRequest/ApprovalRequestGetCount', {
      params: params.includeChildOrganizations !== undefined
        ? { includeChildOrganizations: params.includeChildOrganizations }
        : undefined,
    }));
    if (typeof response === 'number') return response;
    return response?.count ?? 0;
  }

  /**
   * Gets everything the portal's Approve dialog shows for a request: IDs,
   * file details, matching applications, policy level and the `json` field
   * that `permitApplication()` needs back. For a request in a child
   * organization pass `organizationId`.
   */
  async getPermitApplication(id: number | string, options?: ApprovalRequestOrganizationOptions): Promise<PermitApplication> {
    const managedOrganizationId = managedOrganization('getPermitApplication', options);
    return this.guardAuth(() => this.http.request<PermitApplication>('/ApprovalRequest/ApprovalRequestGetPermitApplicationById', {
      params: { approvalRequestId: id },
      managedOrganizationId,
    }));
  }

  /**
   * Approves an Application Control request (the portal's Approve button):
   * POST ApprovalRequestPermitApplication. `body` is normally the
   * `getPermitApplication()` response with the caller's choices applied
   * (matchingApplications, policyConditions, policyLevel, ringfencing,
   * adminNotes, policyExpirationDate). This writes, so it is never retried.
   * Pass `organizationId` for a request in a child organization.
   */
  async permitApplication(body: PermitApplicationRequest, options?: ApprovalRequestOrganizationOptions): Promise<unknown> {
    requireRequestId('permitApplication', body?.approvalRequest?.approvalRequestId);
    const managedOrganizationId = managedOrganization('permitApplication', options);
    return this.guardAuth(() => this.http.request<unknown>('/ApprovalRequest/ApprovalRequestPermitApplication', {
      method: 'POST',
      body,
      managedOrganizationId,
    }));
  }

  /**
   * Rejects one or more approval requests: POST ApprovalRequestUpdateForReject.
   * Each entry in `approvalRequests` is the request object as `get()` or
   * `list()` returns it. This writes, so it is never retried.
   */
  async reject(params: RejectApprovalRequestsParams, options?: ApprovalRequestOrganizationOptions): Promise<unknown> {
    const requests = params?.approvalRequests;
    if (!Array.isArray(requests) || requests.length === 0) {
      throw new Error('approvalRequests.reject needs at least one approval request.');
    }
    for (const request of requests) requireRequestId('reject', request?.approvalRequestId);
    const managedOrganizationId = managedOrganization('reject', options);
    const body = {
      approvalRequestDtos: requests,
      rejectReason: params.rejectReason ?? '',
      responseSubject: params.responseSubject ?? '',
      responseReason: params.responseReason ?? '',
      notifyOnResponse: params.notifyOnResponse ?? false,
      notifyOnIgnore: false,
      isVDI: false,
      usingCustomApprovals: false,
    };
    return this.guardAuth(() => this.http.request<unknown>('/ApprovalRequest/ApprovalRequestUpdateForReject', {
      method: 'POST',
      body,
      managedOrganizationId,
    }));
  }

  /**
   * Assigns an approval request to the API user (the portal's Take Ownership):
   * POST ApprovalRequestUpdateForTakeOwnership with the request object as
   * `get()` returns it. This writes, so it is never retried.
   */
  async takeOwnership(approvalRequest: { approvalRequestId: string } & Record<string, unknown>, options?: ApprovalRequestOrganizationOptions): Promise<unknown> {
    requireRequestId('takeOwnership', approvalRequest?.approvalRequestId);
    const managedOrganizationId = managedOrganization('takeOwnership', options);
    return this.guardAuth(() => this.http.request<unknown>('/ApprovalRequest/ApprovalRequestUpdateForTakeOwnership', {
      method: 'POST',
      body: approvalRequest,
      managedOrganizationId,
    }));
  }
}
