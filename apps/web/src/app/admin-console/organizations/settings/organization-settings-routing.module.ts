import { inject, NgModule } from "@angular/core";
import { RouterModule, Routes } from "@angular/router";
import { switchMap } from "rxjs";

import { canAccessSettingsTab } from "@bitwarden/common/admin-console/abstractions/organization/organization.service.abstraction";
import { PolicyService } from "@bitwarden/common/admin-console/abstractions/policy/policy.service.abstraction";
import { Organization } from "@bitwarden/common/admin-console/models/domain/organization";
import { AccountService } from "@bitwarden/common/auth/abstractions/account.service";
import { getUserId } from "@bitwarden/common/auth/services/account.service";

import { organizationPermissionsGuard } from "../../organizations/guards/org-permissions.guard";
import { organizationRedirectGuard } from "../../organizations/guards/org-redirect.guard";
import { PoliciesComponent, PoliciesDeactivateGuard } from "../../organizations/policies";

import { AccountComponent } from "./account.component";
import { deviceApprovalsAvailable$ } from "./device-approvals/device-approvals-available";
import { TwoFactorSetupComponent } from "./two-factor-setup.component";

const routes: Routes = [
  {
    path: "",
    canActivate: [organizationPermissionsGuard(canAccessSettingsTab)],
    children: [
      {
        path: "",
        pathMatch: "full",
        canActivate: [organizationRedirectGuard(getSettingsRoute)],
        children: [], // This is required to make the auto redirect work,
      },
      {
        path: "account",
        component: AccountComponent,
        canActivate: [organizationPermissionsGuard((o) => o.isOwner)],
        data: {
          titleId: "organizationInfo",
        },
      },
      {
        path: "two-factor",
        component: TwoFactorSetupComponent,
        canActivate: [organizationPermissionsGuard((o) => o.use2fa && o.isOwner)],
        data: {
          titleId: "twoStepLogin",
        },
      },
      {
        path: "policies",
        component: PoliciesComponent,
        canActivate: [organizationPermissionsGuard((org) => org.canManagePolicies)],
        canDeactivate: [PoliciesDeactivateGuard],
        data: {
          titleId: "policies",
        },
      },
      {
        path: "device-approvals",
        loadComponent: () =>
          import("./device-approvals/device-approvals.component").then(
            (mod) => mod.DeviceApprovalsComponent,
          ),
        canActivate: [
          organizationPermissionsGuard((org) =>
            inject(AccountService).activeAccount$.pipe(
              getUserId,
              switchMap((userId) => deviceApprovalsAvailable$(org, userId, inject(PolicyService))),
            ),
          ),
        ],
        data: {
          titleId: "deviceApprovals",
        },
      },
      {
        path: "tools",
        children: [
          {
            path: "import",
            loadComponent: () =>
              import("../../../tools/import/org-import.component").then(
                (mod) => mod.OrgImportComponent,
              ),
            canActivate: [organizationPermissionsGuard((org) => org.canAccessImport)],
            data: {
              titleId: "importNoun",
            },
          },
          {
            path: "export",
            loadComponent: () =>
              import("../../../tools/vault-export/org-vault-export.component").then(
                (mod) => mod.OrganizationVaultExportComponent,
              ),
            canActivate: [organizationPermissionsGuard((org) => org.canAccessExport)],
            data: {
              titleId: "exportNoun",
            },
          },
        ],
      },
    ],
  },
];

function getSettingsRoute(organization: Organization) {
  if (organization.isOwner) {
    return "account";
  }
  if (organization.canManagePolicies) {
    return "policies";
  }
  if (organization.canAccessImport) {
    return ["tools", "import"];
  }
  if (organization.canManageSso) {
    return "sso";
  }
  if (organization.canManageScim) {
    return "scim";
  }

  return "/";
}

@NgModule({
  imports: [RouterModule.forChild(routes)],
  exports: [RouterModule],
})
export class OrganizationSettingsRoutingModule {}
