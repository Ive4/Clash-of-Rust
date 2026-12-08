import { common } from '@kit.AbilityKit';
import { systemDateTime } from '@kit.BasicServicesKit';
import { fileIo, picker } from '@kit.CoreFileKit';
import { hilog } from '@kit.PerformanceAnalysisKit';
import profile from 'libcor_harmony.so';
import { SystemApplicationDirectory } from '../vpn/ApplicationDirectory';
import { Scope, ScopeMode, sameScope, sourceScope } from '../vpn/ApplicationScope';
import { ScopeIssue, checkApplicationScope } from '../vpn/ScopeStore';
import { VpnPhase, VpnReceipt, canRequestVpn, createVpnGeneration, readVpnReceipt, requestVpnStart,
  requestVpnStop } from '../vpn/VpnRequest';
import { ApplicationScopeEditor, scopeModeLabel } from './ApplicationScopeEditor';

const FIRST_RECEIPT_TIMEOUT_MS = 15000;

function uptimeMs(): number {
  return systemDateTime.getUptime(systemDateTime.TimeType.STARTUP);
}

@Entry
@Component
struct Index {
  @State private status: Resource = $r('app.string.profile_checking');
  @State private importError: boolean = false;
  @State private busy: boolean = true;
  @State private importing: boolean = false;
  @State private saved: boolean = false;
  @State private vpnSupported: boolean = false;
  @State private vpnPhase: VpnPhase = VpnPhase.Stopped;
  @State private vpnStatusKnown: boolean = false;
  @State private vpnReadError: boolean = false;
  @State private vpnStopError: boolean = false;
  @State private vpnActionPending: boolean = false;
  @State private savedScope: Scope = { mode: ScopeMode.All, app_ids: [] };
  @State private appliedReceipt: VpnReceipt | undefined = undefined;
  @State private scopeLoaded: boolean = false;
  @State private scopeReadError: boolean = false;
  @State private scopeSaveError: boolean = false;
  @State private scopeSaving: boolean = false;
  @State private scopeIssue: ScopeIssue = ScopeIssue.None;
  private readonly directory: SystemApplicationDirectory = new SystemApplicationDirectory();
  private generation: string | undefined;
  private firstReceiptDeadline: number | undefined;
  private retiredGeneration: string | undefined;
  private stopAccepted: boolean = false;
  private pollPending: boolean = false;
  private pollTimer: number = -1;
  private pollRevision: number = 0;

  aboutToAppear(): void {
    this.loadProfile();
    this.loadScope();
  }

  onPageShow(): void {
    this.vpnSupported = canRequestVpn();
    if (this.vpnSupported && this.pollTimer < 0) {
      this.vpnStatusKnown = false;
      this.pollTimer = setInterval(() => { this.refreshVpn(); }, 500);
      this.refreshVpn();
    }
  }

  onPageHide(): void {
    ++this.pollRevision;
    if (this.pollTimer >= 0) {
      clearInterval(this.pollTimer);
      this.pollTimer = -1;
    }
  }

  private getContext(): common.Context {
    const context = this.getUIContext().getHostContext();
    if (!context) {
      throw new Error('The application context is unavailable');
    }
    return context;
  }

  private async loadProfile(): Promise<void> {
    try {
      this.saved = await profile.savedProfile(this.getContext().filesDir);
      this.status = this.saved ? $r('app.string.profile_saved') : $r('app.string.profile_empty');
    } catch {
      this.status = $r('app.string.profile_read_error');
    } finally {
      this.busy = false;
    }
  }

  private async loadScope(): Promise<void> {
    try {
      const saved: Scope = JSON.parse(await profile.scopeRead(this.getContext().filesDir));
      this.savedScope = saved;
      this.scopeLoaded = true;
      this.scopeReadError = false;
    } catch {
      this.scopeReadError = true;
    }
  }

  private async saveScope(scope: Scope): Promise<boolean> {
    if (this.scopeSaving || this.vpnActionPending) {
      return false;
    }
    this.scopeSaving = true;
    this.scopeSaveError = false;
    try {
      const checked = await checkApplicationScope(scope, this.directory);
      await profile.scopeSave(this.getContext().filesDir, JSON.stringify(scope));
      this.savedScope = scope;
      this.scopeIssue = checked.issue;
      return true;
    } catch {
      this.scopeSaveError = true;
      return false;
    } finally {
      this.scopeSaving = false;
    }
  }

  private emptyOnly(): boolean {
    return this.savedScope.mode === ScopeMode.Only && this.savedScope.app_ids.length === 0;
  }

  private scopeProblem(): Resource {
    if (this.emptyOnly() || this.scopeIssue === ScopeIssue.NeedApplication) {
      return $r('app.string.scope_need_app');
    }
    if (this.scopeIssue === ScopeIssue.IdentityUnknown) {
      return $r('app.string.scope_identity_unknown');
    }
    return $r('app.string.scope_invalid');
  }

  private scopePending(applied: VpnReceipt): boolean {
    const source = sourceScope(applied);
    return this.savedScope.mode === ScopeMode.All ? source.mode !== ScopeMode.All :
      !sameScope(this.savedScope, source);
  }

  private async importProfile(): Promise<void> {
    if (this.busy) {
      return;
    }
    this.busy = true;
    this.importError = false;
    try {
      const context = this.getContext();
      const options = new picker.DocumentSelectOptions();
      options.maxSelectNumber = 1;
      options.fileSuffixFilters = [
        await context.resourceManager.getStringValue($r('app.string.yaml_file_filter').id)
      ];
      const selection = await new picker.DocumentViewPicker(context).select(options);
      if (selection.length === 0) {
        return;
      }
      this.importing = true;
      const file = await fileIo.open(selection[0], fileIo.OpenMode.READ_ONLY);
      try {
        await profile.importProfile(context.filesDir, file.fd);
      } finally {
        try {
          await fileIo.close(file);
        } catch {
          hilog.warn(0x434F, 'ClashOfRust', 'Could not close the selected file');
        }
      }
      this.saved = true;
      this.status = $r('app.string.profile_saved');
    } catch {
      this.importError = true;
    } finally {
      this.busy = false;
      this.importing = false;
    }
  }

  private clearGeneration(phase: VpnPhase): void {
    this.generation = undefined;
    this.firstReceiptDeadline = undefined;
    this.stopAccepted = false;
    this.vpnStopError = false;
    this.vpnPhase = phase;
    this.appliedReceipt = undefined;
  }

  private async retireGeneration(generation: string): Promise<boolean> {
    if (this.retiredGeneration !== generation) {
      try {
        // Retiring under the native lease also rejects a delayed onCreate.
        await profile.vpnRetire(this.getContext().filesDir, generation, true);
      } catch {
        return false;
      }
      this.retiredGeneration = generation;
    }
    this.firstReceiptDeadline = undefined;
    return true;
  }

  private async finishFailedGeneration(generation: string): Promise<boolean> {
    if (!await this.retireGeneration(generation)) {
      return false;
    }
    this.vpnPhase = VpnPhase.Failed;
    try {
      if (!this.stopAccepted) {
        await requestVpnStop();
        this.stopAccepted = true;
      }
      await profile.vpnRetire(this.getContext().filesDir, generation, false);
      this.clearGeneration(VpnPhase.Failed);
      return true;
    } catch {
      this.vpnStopError = true;
      return false;
    }
  }

  private async refreshVpn(): Promise<void> {
    if (this.pollTimer < 0 || this.pollPending || this.vpnActionPending) {
      return;
    }
    this.pollPending = true;
    const revision = this.pollRevision;
    try {
      const receipt = await readVpnReceipt(this.getContext().filesDir);
      if (revision !== this.pollRevision) {
        return;
      }
      this.vpnStatusKnown = true;
      this.vpnReadError = false;
      if (this.generation !== undefined && this.generation === this.retiredGeneration) {
        return;
      }
      if (receipt !== undefined && receipt.generation !== this.retiredGeneration &&
        (receipt.generation === this.generation || this.generation === undefined)) {
        if (receipt.phase === VpnPhase.Stopped) {
          if (receipt.generation === this.generation) {
            this.clearGeneration(VpnPhase.Stopped);
          }
          return;
        }
        this.generation = receipt.generation;
        if (receipt.phase === VpnPhase.Requested) {
          this.firstReceiptDeadline ??= uptimeMs() + FIRST_RECEIPT_TIMEOUT_MS;
          this.vpnPhase = this.stopAccepted ? VpnPhase.Stopping : VpnPhase.Starting;
        } else {
          this.firstReceiptDeadline = undefined;
          this.vpnPhase = this.stopAccepted ? VpnPhase.Stopping : receipt.phase;
          if (this.vpnPhase !== VpnPhase.Ready) {
            this.appliedReceipt = undefined;
          } else if (this.appliedReceipt?.generation !== receipt.generation) {
            this.appliedReceipt = receipt;
          }
          if (receipt.phase === VpnPhase.Failed) {
            this.vpnActionPending = true;
            try {
              await this.finishFailedGeneration(receipt.generation);
            } finally {
              this.vpnActionPending = false;
            }
          }
          return;
        }
      }
      if (this.generation !== undefined && this.firstReceiptDeadline !== undefined &&
        uptimeMs() >= this.firstReceiptDeadline) {
        this.vpnActionPending = true;
        try {
          await this.finishFailedGeneration(this.generation);
        } finally {
          this.vpnActionPending = false;
        }
      } else if (this.generation !== undefined && this.firstReceiptDeadline === undefined) {
        this.clearGeneration(VpnPhase.Stopped);
      }
    } catch {
      if (revision === this.pollRevision) {
        this.vpnReadError = true;
      }
    } finally {
      this.pollPending = false;
    }
  }

  private async connectVpn(): Promise<void> {
    const previous = this.generation;
    if (this.vpnActionPending || (previous !== undefined && previous !== this.retiredGeneration) ||
      !this.saved || this.busy ||
      !this.vpnStatusKnown || this.vpnReadError || !this.scopeLoaded || this.scopeSaving || this.emptyOnly()) {
      return;
    }
    ++this.pollRevision;
    this.vpnActionPending = true;
    let reserved: string | undefined;
    try {
      const checked = await checkApplicationScope(this.savedScope, this.directory);
      this.scopeIssue = checked.issue;
      if (checked.candidate === undefined) {
        return;
      }
      if (previous !== undefined && !await this.finishFailedGeneration(previous)) {
        return;
      }
      const generation = createVpnGeneration();
      await profile.vpnReserve(this.getContext().filesDir, generation, JSON.stringify(checked.candidate));
      reserved = generation;
      this.generation = generation;
      this.vpnPhase = VpnPhase.Starting;
      await requestVpnStart(generation);
      this.firstReceiptDeadline = uptimeMs() + FIRST_RECEIPT_TIMEOUT_MS;
    } catch {
      if (reserved !== undefined) {
        if (!await this.finishFailedGeneration(reserved) && this.retiredGeneration !== reserved) {
          // If the Extension won admission before rejection, wait for its lease to stop.
          try {
            await requestVpnStop();
            this.stopAccepted = true;
            this.vpnPhase = VpnPhase.Stopping;
          } catch {
            this.vpnStopError = true;
          }
        }
      } else {
        this.clearGeneration(VpnPhase.Failed);
      }
    } finally {
      this.vpnActionPending = false;
      this.refreshVpn();
    }
  }

  private async disconnectVpn(): Promise<void> {
    const generation = this.generation;
    if (this.vpnActionPending || generation === undefined || this.stopAccepted) {
      return;
    }
    ++this.pollRevision;
    this.vpnActionPending = true;
    this.vpnStopError = false;
    try {
      if (this.firstReceiptDeadline !== undefined && await this.retireGeneration(generation)) {
        this.vpnPhase = VpnPhase.Stopping;
      }
      await requestVpnStop();
      this.stopAccepted = true;
      if (generation === this.retiredGeneration) {
        await profile.vpnRetire(this.getContext().filesDir, generation, false);
        this.clearGeneration(VpnPhase.Stopped);
      } else {
        this.vpnPhase = VpnPhase.Stopping;
      }
    } catch {
      if (generation === this.retiredGeneration) {
        this.vpnPhase = VpnPhase.Failed;
      }
      this.vpnStopError = true;
    } finally {
      this.vpnActionPending = false;
      this.refreshVpn();
    }
  }

  private vpnStatus(): Resource {
    if (this.vpnReadError) {
      return $r('app.string.vpn_read_error');
    }
    if (!this.vpnStatusKnown) {
      return $r('app.string.vpn_checking');
    }
    switch (this.vpnPhase) {
      case VpnPhase.Starting: return $r('app.string.vpn_starting');
      case VpnPhase.Ready: return $r('app.string.vpn_connected');
      case VpnPhase.Stopping: return $r('app.string.vpn_stopping');
      case VpnPhase.Failed: return $r('app.string.vpn_failed');
      default: return $r('app.string.vpn_stopped');
    }
  }

  build() {
    Scroll() {
      Column({ space: 18 }) {
        Text($r('app.string.app_name'))
          .fontSize(32)
          .fontWeight(FontWeight.Bold)
          .accessibilityGroup(true)
        Column({ space: 12 }) {
          Text($r('app.string.profile_heading')).fontSize(22).fontWeight(FontWeight.Medium)
          Text(this.status).fontSize(16)
          Button(this.importing ? $r('app.string.profile_importing') : $r('app.string.profile_import'))
            .enabled(!this.busy)
            .onClick(() => { this.importProfile(); })
          if (this.importError) {
            Text($r('app.string.profile_import_error')).fontSize(16)
          }
        }
        .width('100%')
        .alignItems(HorizontalAlign.Start)
        if (this.vpnSupported) {
          Column({ space: 12 }) {
            Text($r('app.string.vpn_heading')).fontSize(22).fontWeight(FontWeight.Medium)
            Text(this.vpnStatus()).fontSize(16)
            if (this.vpnPhase === VpnPhase.Stopped || this.vpnPhase === VpnPhase.Failed) {
              Button($r('app.string.vpn_connect'))
                .enabled(this.saved && !this.busy && this.vpnStatusKnown && !this.vpnReadError &&
                  !this.vpnActionPending && this.scopeLoaded && !this.scopeSaving && !this.emptyOnly())
                .onClick(() => { this.connectVpn(); })
            } else {
              Button($r('app.string.vpn_disconnect'))
                .enabled(this.vpnPhase !== VpnPhase.Stopping && !this.vpnActionPending)
                .onClick(() => { this.disconnectVpn(); })
            }
            if (this.vpnStopError) {
              Text($r('app.string.vpn_stop_error')).fontSize(16)
            }
            if (this.vpnStatusKnown && !this.vpnReadError && this.vpnPhase === VpnPhase.Ready &&
              this.appliedReceipt !== undefined) {
              Text($r('app.string.scope_applied')).fontSize(14)
              Text(scopeModeLabel(this.appliedReceipt.scope.app_ids.length === 0 ?
                ScopeMode.All : this.appliedReceipt.scope.mode)).fontSize(16)
              if (this.appliedReceipt.scope.app_ids.length > 0) {
                Text(this.appliedReceipt.scope.app_ids.join('\n')).fontSize(14).wordBreak(WordBreak.BREAK_ALL)
              }
              if (this.scopeLoaded && this.scopePending(this.appliedReceipt)) {
                Text($r('app.string.scope_pending')).fontSize(14)
              }
            }
          }
          .width('100%')
          .alignItems(HorizontalAlign.Start)
          if (this.scopeLoaded) {
            ApplicationScopeEditor({
              savedScope: this.savedScope, saving: this.scopeSaving || this.vpnActionPending,
              onSave: (scope: Scope): Promise<boolean> => this.saveScope(scope)
            })
          } else if (this.scopeReadError) {
            Text($r('app.string.scope_read_error')).fontSize(14)
            Button($r('app.string.scope_retry')).onClick(() => { this.loadScope(); })
          }
          if (this.scopeSaveError) {
            Text($r('app.string.scope_save_error')).fontSize(14)
          }
          if (this.emptyOnly() || this.scopeIssue !== ScopeIssue.None) {
            Text(this.scopeProblem()).fontSize(14)
          }
        }
      }
      .alignItems(HorizontalAlign.Start)
      .width('100%')
      .constraintSize({ maxWidth: 480 })
      .padding({ top: 40, bottom: 24, left: 22, right: 22 })
    }
    .width('100%')
    .height('100%')
    .align(Alignment.Top)
  }
}
