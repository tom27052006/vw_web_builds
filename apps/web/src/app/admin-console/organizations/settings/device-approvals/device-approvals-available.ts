import { inject } from "@angular/core";
import { map, Observable, of, switchMap } from "rxjs";

import { PolicyService } from "@bitwarden/common/admin-console/abstractions/policy/policy.service.abstraction";
import { PolicyType } from "@bitwarden/common/admin-console/enums";
import { Organization } from "@bitwarden/common/admin-console/models/domain/organization";
import { AccountService } from "@bitwarden/common/auth/abstractions/account.service";
import { MemberDecryptionType } from "@bitwarden/common/auth/enums/sso";
import { getUserId } from "@bitwarden/common/auth/services/account.service";
import { UserId } from "@bitwarden/common/types/guid";

/**
 * Whether device approvals can lead anywhere in this organization.
 *
 * Answering one hands a member their own user key, which is only possible while three things hold
 * at once, so the page is offered only then rather than ending in a refusal:
 *
 *  - the member signs in with SSO and unlocks with a trusted device, which is what produces a
 *    request in the first place,
 *  - the caller may act on account recovery, which is the permission the endpoints are behind,
 *  - and account recovery is switched on here, which is where the member's key comes from: without
 *    the policy nobody can enrol, and without an enrolment there is nothing to approve with.
 *
 * Upstream asks for the single organization policy on top, because selecting trusted devices in an
 * organization's SSO configuration turns that policy on and then refuses to let it go. Vaultwarden
 * configures SSO for the whole server, so there is no such moment and no such coupling: the key an
 * approval hands out comes from the enrolment and not from that policy, the server asks for it
 * nowhere along this path, and requiring it here would only hide the page while leaving the
 * endpoints behind it open. The first item is read from `ssoEnabled` and `ssoMemberDecryptionType`,
 * which report a property of the server rather than of the organization.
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

  // `policies$` and not `policiesByType$`: the latter answers whether a policy applies to the
  // caller, and an administrator is exempt from every one of them, so it would come back empty for
  // exactly the people this page is for. What matters here is whether the organization has the
  // policy switched on at all.
  return policyService
    .policies$(userId)
    .pipe(
      map((policies) =>
        policies.some(
          (policy) =>
            policy.organizationId === organization.id &&
            policy.type === PolicyType.ResetPassword &&
            policy.enabled,
        ),
      ),
    );
}

/**
 * The same question, as the permissions callback of the route guard.
 *
 * Both dependencies are resolved right here on purpose: the guard runs this function inside an
 * injection context, but only this function. Anything reached from the returned observable runs
 * once that context is gone, and an `inject` there throws.
 */
export function deviceApprovalsPermissions(organization: Organization): Observable<boolean> {
  const accountService = inject(AccountService);
  const policyService = inject(PolicyService);

  return accountService.activeAccount$.pipe(
    getUserId,
    switchMap((userId) => deviceApprovalsAvailable$(organization, userId, policyService)),
  );
}
