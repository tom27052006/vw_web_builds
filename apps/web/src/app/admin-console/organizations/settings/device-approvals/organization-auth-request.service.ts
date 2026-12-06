import { Injectable } from "@angular/core";
import { firstValueFrom, map, switchMap } from "rxjs";

import {
  OrganizationUserApiService,
  OrganizationUserResetPasswordDetailsResponse,
} from "@bitwarden/admin-console/common";
import { ApiService } from "@bitwarden/common/abstractions/api.service";
import { AccountService } from "@bitwarden/common/auth/abstractions/account.service";
import { getUserId } from "@bitwarden/common/auth/services/account.service";
import { BaseResponse } from "@bitwarden/common/models/response/base.response";
import { ListResponse } from "@bitwarden/common/models/response/list.response";
import { Utils } from "@bitwarden/common/platform/misc/utils";
import { OrganizationId } from "@bitwarden/common/types/guid";
import { KeyService } from "@bitwarden/key-management";
// eslint-disable-next-line no-restricted-imports
import { EncryptService, EncString, LegacyCompatKeyService } from "@bitwarden/legacy-crypto";

/** A member waiting for a device of theirs to be let in. */
export class PendingAuthRequest extends BaseResponse {
  id: string;
  userId: string;
  organizationUserId: string;
  email: string;
  publicKey: string;
  requestDeviceIdentifier: string;
  requestDeviceType: string;
  requestIpAddress: string;
  creationDate: Date;

  /**
   * The phrase the asking device shows its owner. It comes from their address and the public key of
   * the request, so comparing it over another channel tells an administrator that they let in the
   * person they think they do. Empty when that key can't be read.
   */
  fingerprintPhrase = "";

  constructor(response: any) {
    super(response);
    this.id = this.getResponseProperty("Id");
    this.userId = this.getResponseProperty("UserId");
    this.organizationUserId = this.getResponseProperty("OrganizationUserId");
    this.email = this.getResponseProperty("Email");
    this.publicKey = this.getResponseProperty("PublicKey");
    this.requestDeviceIdentifier = this.getResponseProperty("RequestDeviceIdentifier");
    this.requestDeviceType = this.getResponseProperty("RequestDeviceType");
    this.requestIpAddress = this.getResponseProperty("RequestIpAddress");
    this.creationDate = new Date(this.getResponseProperty("CreationDate"));
  }
}

/**
 * Answering a device approval hands a member their own user key, encrypted for the key pair of the
 * device that asks. The server can't do it: it keeps the organization's private key encrypted with
 * the organization key, which only ever exists as an envelope for each administrator.
 *
 * The unwrap below is the one account recovery performs, only the last step differs: instead of
 * wrapping the user key for a new master password, it is encrypted for the device.
 */
@Injectable({
  providedIn: "root",
})
export class OrganizationAuthRequestService {
  constructor(
    private apiService: ApiService,
    private keyService: KeyService,
    private legacyCompatKeyService: LegacyCompatKeyService,
    private encryptService: EncryptService,
    private organizationUserApiService: OrganizationUserApiService,
    private accountService: AccountService,
  ) {}

  async listPendingRequests(organizationId: OrganizationId): Promise<PendingAuthRequest[]> {
    const response = await this.apiService.send(
      "GET",
      `/organizations/${organizationId}/auth-requests`,
      null,
      true,
      true,
    );
    const requests = new ListResponse(response, PendingAuthRequest).data;

    return Promise.all(
      requests.map(async (request) => {
        try {
          // As the asking device computes it
          const fingerprint = await this.legacyCompatKeyService.getFingerprint(
            request.email.toLowerCase(),
            Utils.fromB64ToArray(request.publicKey),
          );
          request.fingerprintPhrase = fingerprint.join("-");
        } catch {
          // The key is whatever the member sent. One that can't be read must not hide the requests of
          // everyone else, and without a phrase it can still be denied.
        }
        return request;
      }),
    );
  }

  async approvePendingRequest(
    organizationId: OrganizationId,
    request: PendingAuthRequest,
  ): Promise<void> {
    const details = await this.organizationUserApiService.getOrganizationUserResetPasswordDetails(
      organizationId,
      request.organizationUserId,
    );
    const organizationPrivateKey = await this.organizationPrivateKey(organizationId, details);
    const encryptedUserKey = await this.encryptUserKey(organizationPrivateKey, details, request);

    await this.apiService.send(
      "POST",
      `/organizations/${organizationId}/auth-requests/${request.id}`,
      { requestApproved: true, encryptedUserKey: encryptedUserKey.encryptedString },
      true,
      false,
    );
  }

  /**
   * Approves all the requests at once, with the account recovery details of all their members. The
   * public keys are whatever the members sent, so one that can't be used fails only after the others
   * are approved.
   */
  async approvePendingRequests(
    organizationId: OrganizationId,
    requests: PendingAuthRequest[],
  ): Promise<void> {
    if (requests.length === 0) {
      return;
    }

    const memberIds = [...new Set(requests.map((request) => request.organizationUserId))];
    const details = (
      await this.organizationUserApiService.getManyOrganizationUserAccountRecoveryDetails(
        organizationId,
        memberIds,
      )
    ).data;
    if (details.length === 0) {
      throw new Error("No account recovery details for these members.");
    }
    // Every member's details carry the same encrypted private key of the organization
    const organizationPrivateKey = await this.organizationPrivateKey(organizationId, details[0]);

    const results = await Promise.allSettled(
      requests.map(async (request) => {
        const memberDetails = details.find(
          (detail) => detail.organizationUserId === request.organizationUserId,
        );
        if (memberDetails == null) {
          throw new Error("No account recovery details for a member.");
        }
        const encryptedUserKey = await this.encryptUserKey(
          organizationPrivateKey,
          memberDetails,
          request,
        );
        return { id: request.id, approved: true, key: encryptedUserKey.encryptedString };
      }),
    );
    const answers = results.flatMap((r) => (r.status === "fulfilled" ? [r.value] : []));

    if (answers.length > 0) {
      await this.apiService.send(
        "POST",
        `/organizations/${organizationId}/auth-requests`,
        answers,
        true,
        false,
      );
    }
    const failed = results.find((r) => r.status === "rejected");
    if (failed != null) {
      throw failed.reason;
    }
  }

  async denyPendingRequests(organizationId: OrganizationId, ...requestIds: string[]) {
    await this.apiService.send(
      "POST",
      `/organizations/${organizationId}/auth-requests/deny`,
      { ids: requestIds },
      true,
      false,
    );
  }

  /** The organization's private key, decrypted with the organization key the caller holds. */
  private async organizationPrivateKey(
    organizationId: OrganizationId,
    details: OrganizationUserResetPasswordDetailsResponse,
  ): Promise<Uint8Array> {
    const organizationKey = await firstValueFrom(
      this.accountService.activeAccount$.pipe(
        getUserId,
        switchMap((userId) => this.keyService.orgKeys$(userId)),
        map((organizationKeys) => organizationKeys?.[organizationId] ?? null),
      ),
    );
    if (organizationKey == null) {
      throw new Error("No key for this organization.");
    }

    return await this.encryptService.unwrapDecapsulationKey(
      new EncString(details.encryptedPrivateKey),
      organizationKey,
    );
  }

  /** The member's user key from their enrollment, encrypted for the public key of the request. */
  private async encryptUserKey(
    organizationPrivateKey: Uint8Array,
    details: OrganizationUserResetPasswordDetailsResponse,
    request: PendingAuthRequest,
  ): Promise<EncString> {
    if (details.resetPasswordKey == null) {
      throw new Error(
        "The member must be enrolled in account recovery before a device of theirs can be approved.",
      );
    }

    const memberUserKey = await this.encryptService.decapsulateKeyUnsigned(
      new EncString(details.resetPasswordKey),
      organizationPrivateKey,
    );
    return await this.encryptService.encapsulateKeyUnsigned(
      memberUserKey,
      Utils.fromB64ToArray(request.publicKey),
    );
  }
}
