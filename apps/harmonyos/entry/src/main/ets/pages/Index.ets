import { common } from '@kit.AbilityKit';
import { systemDateTime } from '@kit.BasicServicesKit';
import { fileIo, picker } from '@kit.CoreFileKit';
import { hilog } from '@kit.PerformanceAnalysisKit';
import profile from 'libcor_harmony.so';
import { VpnPhase, canRequestVpn, createVpnGeneration, readVpnReceipt, requestVpnStart,
  requestVpnStop } from '../vpn/VpnRequest';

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
  private generation: string | undefined;
  private firstReceiptDeadline: number | undefined;
  private retiredGeneration: string | undefined;
  private stopAccepted: boolean = false;
  private pollPending: boolean = false;
  private pollTimer: number = -1;
  private pollRevision: number = 0;

  aboutToAppear(): void {
    this.loadProfile();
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
      !this.vpnStatusKnown || this.vpnReadError) {
      return;
    }
    ++this.pollRevision;
    this.vpnActionPending = true;
    let reserved: string | undefined;
    try {
      if (previous !== undefined && !await this.finishFailedGeneration(previous)) {
        return;
      }
      const generation = createVpnGeneration();
      await profile.vpnReserve(this.getContext().filesDir, generation);
      reserved = generation;
      this.generation = generation;
      this.vpnPhase = VpnPhase.Starting;
      await requestVpnStart(generation);
      this.firstReceiptDeadline = uptimeMs() + FIRST_RECEIPT_TIMEOUT_MS;
    } catch {
      if (reserved !== undefined) {
        try {
          await profile.vpnRetire(this.getContext().filesDir, reserved, false);
          this.retiredGeneration = reserved;
        } catch {
          // The Extension may already have entered its lease. Inspect the receipt next.
        }
      }
      this.clearGeneration(VpnPhase.Failed);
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
                  !this.vpnActionPending)
                .onClick(() => { this.connectVpn(); })
            } else {
              Button($r('app.string.vpn_disconnect'))
                .enabled(this.vpnPhase !== VpnPhase.Stopping && !this.vpnActionPending)
                .onClick(() => { this.disconnectVpn(); })
            }
            if (this.vpnStopError) {
              Text($r('app.string.vpn_stop_error')).fontSize(16)
            }
          }
          .width('100%')
          .alignItems(HorizontalAlign.Start)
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
