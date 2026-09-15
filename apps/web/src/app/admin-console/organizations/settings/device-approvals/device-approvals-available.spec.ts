import { EnvironmentInjector, runInInjectionContext } from "@angular/core";
import { TestBed } from "@angular/core/testing";
import { mock } from "jest-mock-extended";
import { firstValueFrom, of } from "rxjs";

import { PolicyService } from "@bitwarden/common/admin-console/abstractions/policy/policy.service.abstraction";
import { PolicyType } from "@bitwarden/common/admin-console/enums";
import { Organization } from "@bitwarden/common/admin-console/models/domain/organization";
import { Policy } from "@bitwarden/common/admin-console/models/domain/policy";
import { AccountService } from "@bitwarden/common/auth/abstractions/account.service";
import { MemberDecryptionType } from "@bitwarden/common/auth/enums/sso";
import { OrganizationId, UserId } from "@bitwarden/common/types/guid";

import {
  deviceApprovalsAvailable$,
  deviceApprovalsPermissions,
} from "./device-approvals-available";

const ORG_ID = "org-id" as OrganizationId;
const USER_ID = "user-id" as UserId;

function organization(overrides: Partial<Organization> = {}) {
  return {
    id: ORG_ID,
    canManageUsersPassword: true,
    useResetPassword: true,
    ssoEnabled: true,
    ssoMemberDecryptionType: MemberDecryptionType.TrustedDeviceEncryption,
    ...overrides,
  } as Organization;
}

function policy(type: PolicyType, enabled = true, organizationId = ORG_ID) {
  return { type, enabled, organizationId } as Policy;
}

const accountRecovery = [policy(PolicyType.ResetPassword)];

function policyService(policies: Policy[]) {
  const service = mock<PolicyService>();
  service.policies$.mockReturnValue(of(policies));
  return service;
}

describe("deviceApprovalsAvailable$", () => {
  it("is available with SSO, trusted devices and the account recovery policy", async () => {
    const available = await firstValueFrom(
      deviceApprovalsAvailable$(organization(), USER_ID, policyService(accountRecovery)),
    );

    expect(available).toBe(true);
  });

  // Upstream couples trusted devices to the single organization policy because turning the first on
  // turns the second on. Nothing here does, and the server asks for it nowhere along this path, so
  // requiring it would only hide a page whose endpoints keep working.
  it("stays available while the single organization policy is switched off", async () => {
    const available = await firstValueFrom(
      deviceApprovalsAvailable$(
        organization(),
        USER_ID,
        policyService([...accountRecovery, policy(PolicyType.SingleOrg, false)]),
      ),
    );

    expect(available).toBe(true);
  });

  it("reads the policies of the organization rather than the ones applying to the caller", async () => {
    const service = policyService(accountRecovery);

    await firstValueFrom(deviceApprovalsAvailable$(organization(), USER_ID, service));

    // `policiesByType$` filters out everything an administrator is exempt from, which is every
    // policy, so it must not be what this asks.
    expect(service.policies$).toHaveBeenCalledWith(USER_ID);
    expect(service.policiesByType$).not.toHaveBeenCalled();
  });

  it.each([
    ["the caller may not use account recovery", { canManageUsersPassword: false }],
    ["account recovery is off on the server", { useResetPassword: false }],
    ["SSO is off", { ssoEnabled: false }],
    [
      "members do not unlock with a trusted device",
      { ssoMemberDecryptionType: MemberDecryptionType.MasterPassword },
    ],
  ])("is unavailable when %s", async (_name, overrides) => {
    const available = await firstValueFrom(
      deviceApprovalsAvailable$(organization(overrides), USER_ID, policyService(accountRecovery)),
    );

    expect(available).toBe(false);
  });

  it.each([
    ["the account recovery policy is missing", [policy(PolicyType.SingleOrg)]],
    ["it is switched off", [policy(PolicyType.ResetPassword, false)]],
    [
      "it belongs to another organization",
      [policy(PolicyType.ResetPassword, true, "other" as OrganizationId)],
    ],
  ])("is unavailable when %s", async (_name, policies) => {
    const available = await firstValueFrom(
      deviceApprovalsAvailable$(organization(), USER_ID, policyService(policies)),
    );

    expect(available).toBe(false);
  });
});

describe("deviceApprovalsPermissions", () => {
  it("resolves its dependencies inside the injection context it is called in", async () => {
    const accountService = mock<AccountService>();
    accountService.activeAccount$ = of({ id: USER_ID } as any);

    TestBed.configureTestingModule({
      providers: [
        { provide: AccountService, useValue: accountService },
        { provide: PolicyService, useValue: policyService(accountRecovery) },
      ],
    });

    // Exactly what the route guard does: the callback itself runs in an injection context, but
    // whatever the returned observable does later does not.
    const injector = TestBed.inject(EnvironmentInjector);
    const result = runInInjectionContext(injector, () =>
      deviceApprovalsPermissions(organization()),
    );

    await expect(firstValueFrom(result)).resolves.toBe(true);
  });
});
