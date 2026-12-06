import { mock, MockProxy } from "jest-mock-extended";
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
  const organizationKey = new SymmetricCryptoKey(new Uint8Array(64)) as OrgKey;
  const organizationPrivateKey = new Uint8Array([1, 2, 3]);
  const memberUserKey = new SymmetricCryptoKey(new Uint8Array(64));
  const requestPublicKey = Utils.fromBufferToB64(new Uint8Array([4, 5, 6]));

  let apiService: MockProxy<ApiService>;
  let keyService: MockProxy<KeyService>;
  let legacyCompatKeyService: MockProxy<LegacyCompatKeyService>;
  let encryptService: MockProxy<EncryptService>;
  let organizationUserApiService: MockProxy<OrganizationUserApiService>;
  let service: OrganizationAuthRequestService;

  const pending = (id: string, organizationUserId: string) =>
    new PendingAuthRequest({
      id,
      userId: `user-of-${organizationUserId}`,
      organizationUserId,
      email: "Member@Example.com",
      publicKey: requestPublicKey,
      requestDeviceIdentifier: "device",
      requestDeviceType: "Firefox Browser",
      requestIpAddress: "192.0.2.1",
      creationDate: "2026-12-06T10:00:00Z",
    });

  const details = (organizationUserId: string, resetPasswordKey: string | null) =>
    new OrganizationUserResetPasswordDetailsResponse({
      organizationUserId,
      resetPasswordKey,
      encryptedPrivateKey: "2.org-private-key",
    });

  beforeEach(() => {
    apiService = mock<ApiService>();
    keyService = mock<KeyService>();
    legacyCompatKeyService = mock<LegacyCompatKeyService>();
    encryptService = mock<EncryptService>();
    organizationUserApiService = mock<OrganizationUserApiService>();

    keyService.orgKeys$.mockReturnValue(of({ [organizationId]: organizationKey }));
    encryptService.unwrapDecapsulationKey.mockResolvedValue(organizationPrivateKey);
    encryptService.decapsulateKeyUnsigned.mockResolvedValue(memberUserKey);
    encryptService.encapsulateKeyUnsigned.mockImplementation(
      async () => new EncString("4.user-key-for-the-device"),
    );

    service = new OrganizationAuthRequestService(
      apiService,
      keyService,
      legacyCompatKeyService,
      encryptService,
      organizationUserApiService,
      mockAccountServiceWith("admin-id" as UserId),
    );
  });

  it("lists the pending requests with the phrase the asking device shows", async () => {
    apiService.send.mockResolvedValue({ data: [pending("request", "member")] });
    legacyCompatKeyService.getFingerprint.mockResolvedValue(["alpha", "bravo"]);

    const [request] = await service.listPendingRequests(organizationId);

    expect(apiService.send).toHaveBeenCalledWith(
      "GET",
      `/organizations/${organizationId}/auth-requests`,
      null,
      true,
      true,
    );
    expect(legacyCompatKeyService.getFingerprint).toHaveBeenCalledWith(
      "member@example.com",
      Utils.fromB64ToArray(requestPublicKey),
    );
    expect(request.fingerprintPhrase).toBe("alpha-bravo");
    expect(request.organizationUserId).toBe("member");
    expect(request.creationDate).toEqual(new Date("2026-12-06T10:00:00Z"));
  });

  it("approves with the member's user key, encrypted for the device that asks", async () => {
    organizationUserApiService.getOrganizationUserResetPasswordDetails.mockResolvedValue(
      details("member", "4.reset-password-key"),
    );

    await service.approvePendingRequest(organizationId, pending("request", "member"));

    expect(organizationUserApiService.getOrganizationUserResetPasswordDetails).toHaveBeenCalledWith(
      organizationId,
      "member",
    );
    expect(encryptService.unwrapDecapsulationKey).toHaveBeenCalledWith(
      expect.objectContaining({ encryptedString: "2.org-private-key" }),
      organizationKey,
    );
    expect(encryptService.decapsulateKeyUnsigned).toHaveBeenCalledWith(
      expect.objectContaining({ encryptedString: "4.reset-password-key" }),
      organizationPrivateKey,
    );
    expect(encryptService.encapsulateKeyUnsigned).toHaveBeenCalledWith(
      memberUserKey,
      Utils.fromB64ToArray(requestPublicKey),
    );
    expect(apiService.send).toHaveBeenCalledWith(
      "POST",
      `/organizations/${organizationId}/auth-requests/request`,
      { requestApproved: true, encryptedUserKey: "4.user-key-for-the-device" },
      true,
      false,
    );
  });

  it("sends nothing for a member who isn't enrolled in account recovery", async () => {
    organizationUserApiService.getOrganizationUserResetPasswordDetails.mockResolvedValue(
      details("member", null),
    );

    await expect(
      service.approvePendingRequest(organizationId, pending("request", "member")),
    ).rejects.toThrow("enrolled in account recovery");
    expect(apiService.send).not.toHaveBeenCalled();
  });

  it("sends nothing without the organization key", async () => {
    keyService.orgKeys$.mockReturnValue(of({}));
    organizationUserApiService.getOrganizationUserResetPasswordDetails.mockResolvedValue(
      details("member", "4.reset-password-key"),
    );

    await expect(
      service.approvePendingRequest(organizationId, pending("request", "member")),
    ).rejects.toThrow("No key for this organization.");
    expect(apiService.send).not.toHaveBeenCalled();
  });

  it("approves all requests with the details of their members, read at once", async () => {
    organizationUserApiService.getManyOrganizationUserAccountRecoveryDetails.mockResolvedValue(
      new ListResponse(
        {
          data: [details("first", "4.first-key"), details("second", "4.second-key")],
        },
        OrganizationUserResetPasswordDetailsResponse,
      ),
    );
    const requests = [pending("a", "first"), pending("b", "second"), pending("c", "first")];

    await service.approvePendingRequests(organizationId, requests);

    expect(
      organizationUserApiService.getManyOrganizationUserAccountRecoveryDetails,
    ).toHaveBeenCalledWith(organizationId, ["first", "second"]);
    expect(encryptService.unwrapDecapsulationKey).toHaveBeenCalledTimes(1);
    const resetPasswordKeys = encryptService.decapsulateKeyUnsigned.mock.calls.map(
      ([key]) => key.encryptedString,
    );
    expect(resetPasswordKeys).toEqual(["4.first-key", "4.second-key", "4.first-key"]);
    expect(apiService.send).toHaveBeenCalledWith(
      "POST",
      `/organizations/${organizationId}/auth-requests`,
      ["a", "b", "c"].map((id) => ({ id, approved: true, key: "4.user-key-for-the-device" })),
      true,
      false,
    );
  });

  it("approves none when a member's details are missing", async () => {
    organizationUserApiService.getManyOrganizationUserAccountRecoveryDetails.mockResolvedValue(
      new ListResponse(
        { data: [details("first", "4.first-key")] },
        OrganizationUserResetPasswordDetailsResponse,
      ),
    );

    await expect(
      service.approvePendingRequests(organizationId, [
        pending("a", "first"),
        pending("b", "second"),
      ]),
    ).rejects.toThrow("No account recovery details for a member.");
    expect(apiService.send).not.toHaveBeenCalled();
  });

  it("denies the requests in one call", async () => {
    await service.denyPendingRequests(organizationId, "a", "b");

    expect(apiService.send).toHaveBeenCalledWith(
      "POST",
      `/organizations/${organizationId}/auth-requests/deny`,
      { ids: ["a", "b"] },
      true,
      false,
    );
  });
});
