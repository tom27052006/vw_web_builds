import { mock } from "jest-mock-extended";
import { of } from "rxjs";

import {
  OrganizationUserApiService,
  OrganizationUserResetPasswordDetailsResponse,
} from "@bitwarden/admin-console/common";
import { ApiService } from "@bitwarden/common/abstractions/api.service";
import { ListResponse } from "@bitwarden/common/models/response/list.response";
import { Utils } from "@bitwarden/common/platform/misc/utils";
import { mockAccountServiceWith } from "@bitwarden/common/spec";
import { OrganizationId, UserId } from "@bitwarden/common/types/guid";
import { OrgKey } from "@bitwarden/common/types/key";
import { KeyService } from "@bitwarden/key-management";
// eslint-disable-next-line no-restricted-imports
import {
  EncryptService,
  EncString,
  LegacyCompatKeyService,
  SymmetricCryptoKey,
} from "@bitwarden/legacy-crypto";

import {
  OrganizationAuthRequestService,
  PendingAuthRequest,
} from "./organization-auth-request.service";

describe("OrganizationAuthRequestService", () => {
  const organizationId = "organization-id" as OrganizationId;
  const publicKey = Utils.fromBufferToB64(new Uint8Array([4, 5, 6]));
  const pending = (id: string) =>
    new PendingAuthRequest({ id, organizationUserId: "member", email: "a@example.com", publicKey });

  const apiService = mock<ApiService>();
  const keyService = mock<KeyService>();
  const legacyCompatKeyService = mock<LegacyCompatKeyService>();
  const encryptService = mock<EncryptService>();
  const organizationUserApiService = mock<OrganizationUserApiService>();
  const service = new OrganizationAuthRequestService(
    apiService,
    keyService,
    legacyCompatKeyService,
    encryptService,
    organizationUserApiService,
    mockAccountServiceWith("admin-id" as UserId),
  );

  it("lists every request, also when the public key of one can't be read", async () => {
    apiService.send.mockResolvedValue({ data: [pending("unreadable"), pending("request")] });
    legacyCompatKeyService.getFingerprint
      .mockRejectedValueOnce(new Error("String contains an invalid character"))
      .mockResolvedValue(["alpha", "bravo"]);

    const requests = await service.listPendingRequests(organizationId);

    expect(requests.map((request) => request.fingerprintPhrase)).toEqual(["", "alpha-bravo"]);
  });

  it("approves with the member's user key, encrypted for the device that asks", async () => {
    const organizationPrivateKey = new Uint8Array([1, 2, 3]);
    const memberUserKey = new SymmetricCryptoKey(new Uint8Array(64));
    keyService.orgKeys$.mockReturnValue(of({ [organizationId]: memberUserKey as OrgKey }));
    organizationUserApiService.getOrganizationUserResetPasswordDetails.mockResolvedValue(
      new OrganizationUserResetPasswordDetailsResponse({ resetPasswordKey: "4.member-key" }),
    );
    encryptService.unwrapDecapsulationKey.mockResolvedValue(organizationPrivateKey);
    encryptService.decapsulateKeyUnsigned.mockResolvedValue(memberUserKey);
    encryptService.encapsulateKeyUnsigned.mockResolvedValue(new EncString("4.device-key"));

    await service.approvePendingRequest(organizationId, pending("request"));

    expect(encryptService.decapsulateKeyUnsigned).toHaveBeenCalledWith(
      expect.objectContaining({ encryptedString: "4.member-key" }),
      organizationPrivateKey,
    );
    expect(encryptService.encapsulateKeyUnsigned).toHaveBeenCalledWith(
      memberUserKey,
      Utils.fromB64ToArray(publicKey),
    );
    expect(apiService.send).toHaveBeenLastCalledWith(
      "POST",
      `/organizations/${organizationId}/auth-requests/request`,
      { requestApproved: true, encryptedUserKey: "4.device-key" },
      true,
      false,
    );
  });

  it("approves the others when the public key of one can't be used", async () => {
    keyService.orgKeys$.mockReturnValue(of({ [organizationId]: {} as OrgKey }));
    organizationUserApiService.getManyOrganizationUserAccountRecoveryDetails.mockResolvedValue(
      new ListResponse(
        { data: [{ organizationUserId: "member", resetPasswordKey: "4.member-key" }] },
        OrganizationUserResetPasswordDetailsResponse,
      ),
    );
    encryptService.encapsulateKeyUnsigned
      .mockRejectedValueOnce(new Error("invalid key"))
      .mockResolvedValue(new EncString("4.device-key"));

    const requests = [pending("unusable"), pending("request")];
    await expect(service.approvePendingRequests(organizationId, requests)).rejects.toThrow(
      "invalid key",
    );

    expect(apiService.send).toHaveBeenLastCalledWith(
      "POST",
      `/organizations/${organizationId}/auth-requests`,
      [{ id: "request", approved: true, key: "4.device-key" }],
      true,
      false,
    );
  });
});
