import { ChangeDetectionStrategy, Component, computed, inject, signal } from "@angular/core";
import { takeUntilDestroyed, toSignal } from "@angular/core/rxjs-interop";
import { ActivatedRoute } from "@angular/router";
import { BehaviorSubject, catchError, combineLatest, from, map, of, switchMap, tap } from "rxjs";

import { DevicesIcon } from "@bitwarden/assets/svg";
import { I18nService } from "@bitwarden/common/platform/abstractions/i18n.service";
import { LogService } from "@bitwarden/common/platform/abstractions/log.service";
import { ValidationService } from "@bitwarden/common/platform/abstractions/validation.service";
import { OrganizationId } from "@bitwarden/common/types/guid";
import { StatusLockupComponent, TableDataSource, ToastService } from "@bitwarden/components";

import { HeaderModule } from "../../../../layouts/header/header.module";
import { SharedModule } from "../../../../shared";

import {
  OrganizationAuthRequestService,
  PendingAuthRequest,
} from "./organization-auth-request.service";

/**
 * The device approvals members of this organization wait for. An administrator who may act on
 * account recovery answers them with the user key the member's enrollment left the organization.
 */
@Component({
  selector: "app-org-device-approvals",
  templateUrl: "./device-approvals.component.html",
  imports: [SharedModule, HeaderModule, StatusLockupComponent],
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class DeviceApprovalsComponent {
  private readonly authRequests = inject(OrganizationAuthRequestService);
  private readonly i18nService = inject(I18nService);
  private readonly logService = inject(LogService);
  private readonly validationService = inject(ValidationService);
  private readonly toastService = inject(ToastService);

  protected readonly devicesIcon = DevicesIcon;
  protected readonly dataSource = new TableDataSource<PendingAuthRequest>();
  protected readonly loading = signal(true);
  protected readonly answering = signal(false);
  protected readonly pendingCount = signal(0);
  protected readonly busy = computed(() => this.loading() || this.answering());

  private readonly organizationId$ = inject(ActivatedRoute).params.pipe(
    map((params) => params.organizationId as OrganizationId),
  );
  private readonly organizationId = toSignal(this.organizationId$);
  private readonly reload$ = new BehaviorSubject<void>(undefined);

  constructor() {
    combineLatest([this.organizationId$, this.reload$])
      .pipe(
        tap(() => this.loading.set(true)),
        switchMap(([organizationId]) =>
          from(this.authRequests.listPendingRequests(organizationId)).pipe(
            catchError((error: unknown) => {
              this.showError(error);
              return of<PendingAuthRequest[]>([]);
            }),
          ),
        ),
        takeUntilDestroyed(),
      )
      .subscribe((requests) => {
        this.dataSource.data = requests;
        this.pendingCount.set(requests.length);
        this.loading.set(false);
      });
  }

  protected approve(request: PendingAuthRequest) {
    return this.answer("loginRequestApproved", "success", (organizationId) =>
      this.authRequests.approvePendingRequest(organizationId, request),
    );
  }

  protected deny(request: PendingAuthRequest) {
    return this.answer("loginRequestDenied", "error", (organizationId) =>
      this.authRequests.denyPendingRequests(organizationId, request.id),
    );
  }

  protected approveAll() {
    const requests = this.dataSource.data;
    if (requests.length === 0) {
      return;
    }
    return this.answer("allLoginRequestsApproved", "success", (organizationId) =>
      this.authRequests.approvePendingRequests(organizationId, requests),
    );
  }

  protected denyAll() {
    const requests = this.dataSource.data;
    if (requests.length === 0) {
      return;
    }
    return this.answer("allLoginRequestsDenied", "error", (organizationId) =>
      this.authRequests.denyPendingRequests(organizationId, ...requests.map((r) => r.id)),
    );
  }

  /**
   * Sends one answer at a time and then reads the list again, also after a failure, which may well
   * be a request that ran out or was answered elsewhere meanwhile.
   */
  private async answer(
    doneMessage: string,
    variant: "success" | "error",
    send: (organizationId: OrganizationId) => Promise<void>,
  ) {
    const organizationId = this.organizationId();
    if (organizationId == null || this.answering()) {
      return;
    }

    this.answering.set(true);
    try {
      await send(organizationId);
      this.toastService.showToast({ variant, message: this.i18nService.t(doneMessage) });
    } catch (error: unknown) {
      this.showError(error);
    } finally {
      this.answering.set(false);
      this.reload$.next();
    }
  }

  private showError(error: unknown) {
    this.logService.error(String(error));
    this.validationService.showError(error);
  }
}
