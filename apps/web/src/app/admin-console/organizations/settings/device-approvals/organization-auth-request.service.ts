import { Injectable } from "@angular/core";
import { firstValueFrom, map, switchMap } from "rxjs";

import { OrganizationUserApiService } from "@bitwarden/admin-console/common";
import { ApiService } from "@bitwarden/common/abstractions/api.service";
import { AccountService } from "@bitwarden/common/auth/abstractions/account.service";
import { getUserId } from "@bitwarden/common/auth/services/account.service";
import { EncryptService } from "@bitwarden/common/key-management/crypto/abstractions/encrypt.service";
import { EncString } from "@bitwarden/common/key-management/crypto/models/enc-string";
import { ListResponse } from "@bitwarden/common/models/response/list.response";
import { Utils } from "@bitwarden/common/platform/misc/utils";
import { OrganizationId } from "@bitwarden/common/types/guid";
import { KeyService } from "@bitwarden/key-management";

/** One member waiting for a device of theirs to be let in. */
export class PendingAuthRequest {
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
   * The same phrase the asking device shows its owner. It is derived from their address and the
   * public key of the request, so comparing it over a channel that is not this one is what tells an
   * administrator that they are letting in the person they think they are.
   */
  fingerprintPhrase = "";

  constructor(response: any) {
    this.id = response.id;
    this.userId = response.userId;
    this.organizationUserId = response.organizationUserId;
    this.email = response.email;
    this.publicKey = response.publicKey;
    this.requestDeviceIdentifier = response.requestDeviceIdentifier;
    this.requestDeviceType = response.requestDeviceType;
    this.requestIpAddress = response.requestIpAddress;
    this.creationDate = new Date(response.creationDate);
  }
}

/**
 * Answering a device approval hands a member their own user key, encrypted for the key pair of the
 * device that is asking. The server cannot do it: it keeps the organization's private key encrypted
 * with the organization key, which only ever exists as an envelope addressed to each administrator.
 *
 * The unwrap below is the same one account recovery already performs, only the last step differs:
 * instead of re-wrapping the user key for a new master password, it is wrapped for the device.
 */
@Injectable({
  providedIn: "root",
})
export class OrganizationAuthRequestService {
  constructor(
    private apiService: ApiService,
    private keyService: KeyService,
    private encryptService: EncryptService,
    private organizationUserApiService: OrganizationUserApiService,
    private accountService: AccountService,
  ) {}

  async listPendingRequests(organizationId: OrganizationId): Promise<PendingAuthRequest[]> {
    const response: ListResponse<any> = await this.apiService.send(
      "GET",
      `/organizations/${organizationId}/auth-requests`,
      null,
      await this.userId(),
      true,
    );

    return Promise.all(
      (response?.data ?? []).map(async (r: any) => {
        const request = new PendingAuthRequest(r);
        request.fingerprintPhrase = (
          await this.keyService.getFingerprint(
            request.email,
            Utils.fromB64ToArray(request.publicKey),
          )
        )?.join("-");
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

    if (details?.resetPasswordKey == null) {
      throw new Error(
        "The member must be enrolled in account recovery before a device of theirs can be approved.",
      );
    }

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

    const organizationPrivateKey = await this.encryptService.unwrapDecapsulationKey(
      new EncString(details.encryptedPrivateKey),
      organizationKey,
    );
    const memberUserKey = await this.encryptService.decapsulateKeyUnsigned(
      new EncString(details.resetPasswordKey),
      organizationPrivateKey,
    );
    const encryptedUserKey = await this.encryptService.encapsulateKeyUnsigned(
      memberUserKey,
      Utils.fromB64ToArray(request.publicKey),
    );

    await this.apiService.send(
      "POST",
      `/organizations/${organizationId}/auth-requests/${request.id}`,
      { requestApproved: true, encryptedUserKey: encryptedUserKey.encryptedString },
      await this.userId(),
      false,
    );
  }

  async denyPendingRequest(organizationId: OrganizationId, requestId: string): Promise<void> {
    await this.apiService.send(
      "POST",
      `/organizations/${organizationId}/auth-requests/${requestId}`,
      { requestApproved: false },
      await this.userId(),
      false,
    );
  }

  private async userId() {
    return await firstValueFrom(this.accountService.activeAccount$.pipe(getUserId));
  }
}
