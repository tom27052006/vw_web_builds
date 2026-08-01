import { combineLatest, map, Observable, of } from "rxjs";

import { PolicyService } from "@bitwarden/common/admin-console/abstractions/policy/policy.service.abstraction";
import { PolicyType } from "@bitwarden/common/admin-console/enums";
import { Organization } from "@bitwarden/common/admin-console/models/domain/organization";
import { MemberDecryptionType } from "@bitwarden/common/auth/enums/sso";
import { UserId } from "@bitwarden/common/types/guid";

/**
 * Whether device approvals can lead anywhere in this organization.
 *
 * Answering one hands a member their own user key, which is only possible while three things hold
 * at once, so the page is offered only then rather than ending in a refusal:
 *
 *  - the member signs in with SSO and unlocks with a trusted device, which is what produces a
 *    request in the first place,
 *  - account recovery is on and the caller may use it, which is where the member's key comes from,
 *  - and the member belongs to this organization alone, so that key really is the one this
 *    organization holds.
 *
 * The last two are the policies Bitwarden requires for trusted devices. Upstream reads the first
 * from the organization's own SSO configuration; Vaultwarden configures SSO for the whole server
 * and reports it per organization through `ssoEnabled` and `ssoMemberDecryptionType`.
 */
export function deviceApprovalsAvailable$(
  organization: Organization,
  userId: UserId,
  policyService: PolicyService,
): Observable<boolean> {
  if (
    !organization.canManageUsersPassword ||
    !organization.useResetPassword ||
    !organization.ssoEnabled ||
    organization.ssoMemberDecryptionType !== MemberDecryptionType.TrustedDeviceEncryption
  ) {
    return of(false);
  }

  const enabledFor = (policyType: PolicyType) =>
    policyService
      .policiesByType$(policyType, userId)
      .pipe(
        map((policies) =>
          policies.some((policy) => policy.organizationId === organization.id && policy.enabled),
        ),
      );

  return combineLatest([
    enabledFor(PolicyType.ResetPassword),
    enabledFor(PolicyType.SingleOrg),
  ]).pipe(map(([accountRecovery, singleOrganization]) => accountRecovery && singleOrganization));
}
