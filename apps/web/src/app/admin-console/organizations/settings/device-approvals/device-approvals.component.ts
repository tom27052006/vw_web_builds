import { Component } from "@angular/core";
import { takeUntilDestroyed } from "@angular/core/rxjs-interop";
import { ActivatedRoute } from "@angular/router";

import { I18nService } from "@bitwarden/common/platform/abstractions/i18n.service";
import { LogService } from "@bitwarden/common/platform/abstractions/log.service";
import { ValidationService } from "@bitwarden/common/platform/abstractions/validation.service";
import { OrganizationId } from "@bitwarden/common/types/guid";
import { TableDataSource, ToastService } from "@bitwarden/components";

import { HeaderModule } from "../../../../layouts/header/header.module";
import { SharedModule } from "../../../../shared/shared.module";

import {
  OrganizationAuthRequestService,
  PendingAuthRequest,
} from "./organization-auth-request.service";

/**
 * Stands in for the page of the same name in the upstream admin console, which is not part of an
 * AGPL build. The endpoints behind it are Vaultwarden's.
 */
// eslint-disable-next-line @angular-eslint/prefer-on-push-component-change-detection
@Component({
  selector: "app-org-device-approvals",
  templateUrl: "./device-approvals.component.html",
  imports: [SharedModule, HeaderModule],
})
export class DeviceApprovalsComponent {
  protected dataSource = new TableDataSource<PendingAuthRequest>();
  protected organizationId: OrganizationId;
  protected loading = true;
  protected busy = false;

  constructor(
    private route: ActivatedRoute,
    private organizationAuthRequestService: OrganizationAuthRequestService,
    private toastService: ToastService,
    private validationService: ValidationService,
    private i18nService: I18nService,
    private logService: LogService,
  ) {
    // `takeUntilDestroyed` needs an injection context, so this belongs here rather than in
    // `ngOnInit`. The organization id is inherited from the parent route.
    this.route.params.pipe(takeUntilDestroyed()).subscribe((params) => {
      this.organizationId = params.organizationId as OrganizationId;
      void this.load();
    });
  }

  protected async load() {
    this.loading = true;
    try {
      this.dataSource.data = await this.organizationAuthRequestService.listPendingRequests(
        this.organizationId,
      );
    } catch (e) {
      this.validationService.showError(e);
      this.logService.error(e);
    } finally {
      this.loading = false;
    }
  }

  protected async approve(request: PendingAuthRequest) {
    await this.answer(async () => {
      await this.organizationAuthRequestService.approvePendingRequest(this.organizationId, request);
      this.toastService.showToast({
        variant: "success",
        title: null,
        message: this.i18nService.t("loginRequestApproved"),
      });
    });
  }

  protected async deny(request: PendingAuthRequest) {
    await this.answer(async () => {
      await this.organizationAuthRequestService.denyPendingRequest(this.organizationId, request.id);
      this.toastService.showToast({
        variant: "info",
        title: null,
        message: this.i18nService.t("loginRequestDenied"),
      });
    });
  }

  private async answer(action: () => Promise<void>) {
    if (this.busy) {
      return;
    }
    this.busy = true;
    try {
      await action();
      await this.load();
    } catch (e) {
      this.validationService.showError(e);
      this.logService.error(e);
    } finally {
      this.busy = false;
    }
  }
}
