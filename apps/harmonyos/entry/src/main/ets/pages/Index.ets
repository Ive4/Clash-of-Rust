import { common } from '@kit.AbilityKit';
import { fileIo, picker } from '@kit.CoreFileKit';
import { hilog } from '@kit.PerformanceAnalysisKit';
import profile from 'libcor_harmony.so';

@Entry
@Component
struct Index {
  @State private status: Resource = $r('app.string.profile_checking');
  @State private importError: boolean = false;
  @State private busy: boolean = true;
  @State private importing: boolean = false;

  aboutToAppear(): void {
    this.loadProfile();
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
      const saved: boolean = await profile.savedProfile(this.getContext().filesDir);
      this.status = saved ? $r('app.string.profile_saved') : $r('app.string.profile_empty');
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
      this.status = $r('app.string.profile_saved');
    } catch {
      this.importError = true;
    } finally {
      this.busy = false;
      this.importing = false;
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
