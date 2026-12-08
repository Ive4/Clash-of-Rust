import { common } from '@kit.AbilityKit';
import { fileIo, picker } from '@kit.CoreFileKit';
import { hilog } from '@kit.PerformanceAnalysisKit';
import profile from 'libcor_harmony.so';
import { VpnPhase, canRequestVpn, createVpnGeneration, readVpnReceipt, requestVpnStart,
  requestVpnStop } from '../vpn/VpnRequest';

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
  private observedReceipt: boolean = false;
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
    this.observedReceipt = false;
    this.stopAccepted = false;
    this.vpnStopError = false;
    this.vpnPhase = phase;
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
      if (receipt !== undefined) {
        const active = receipt.phase === VpnPhase.Starting || receipt.phase === VpnPhase.Ready ||
          receipt.phase === VpnPhase.Stopping;
        if (receipt.generation === this.generation || (this.generation === undefined && active)) {
          if (active) {
            this.generation = receipt.generation;
            this.observedReceipt = true;
            this.vpnPhase = this.stopAccepted ? VpnPhase.Stopping : receipt.phase;
          } else {
            this.clearGeneration(receipt.phase);
          }
          return;
        }
      }
      if (this.observedReceipt || this.stopAccepted) {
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
    if (this.vpnActionPending || this.generation !== undefined || !this.saved || this.busy ||
      !this.vpnStatusKnown || this.vpnReadError) {
      return;
    }
    ++this.pollRevision;
    this.vpnActionPending = true;
    try {
      const generation = createVpnGeneration();
      this.generation = generation;
      this.vpnPhase = VpnPhase.Starting;
      await requestVpnStart(generation);
    } catch {
      this.clearGeneration(VpnPhase.Failed);
    } finally {
      this.vpnActionPending = false;
      this.refreshVpn();
    }
  }

  private async disconnectVpn(): Promise<void> {
    if (this.vpnActionPending || this.generation === undefined || this.stopAccepted) {
      return;
    }
    ++this.pollRevision;
    this.vpnActionPending = true;
    this.vpnStopError = false;
    try {
      await requestVpnStop();
      this.stopAccepted = true;
      this.vpnPhase = VpnPhase.Stopping;
    } catch {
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
