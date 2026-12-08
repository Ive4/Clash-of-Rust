import { LengthMetrics } from '@kit.ArkUI';
import { ApplicationRow, SystemApplicationDirectory } from '../vpn/ApplicationDirectory';
import { ApplicationIdentity, Scope, ScopeMode, matchesApplicationSearch, sameScope } from '../vpn/ApplicationScope';

export function scopeModeLabel(mode: ScopeMode): Resource {
  switch (mode) {
    case ScopeMode.Only: return $r('app.string.scope_only');
    case ScopeMode.Exclude: return $r('app.string.scope_exclude');
    default: return $r('app.string.scope_all');
  }
}

@Component
export struct ApplicationScopeEditor {
  @Prop savedScope: Scope = { mode: ScopeMode.All, app_ids: [] };
  @Prop savedRevision: string = '0';
  @Prop saving: boolean = false;
  onSave: (scope: Scope, revision: string) => Promise<boolean> = async (): Promise<boolean> => false;
  @State private edit: Scope = { mode: ScopeMode.All, app_ids: [] };
  @State private editRevision: string = '0';
  @State private editing: boolean = false;
  @State private discovering: boolean = false;
  @State private finding: boolean = false;
  @State private search: string = '';
  @State private rows: ApplicationRow[] = [];
  private directory: SystemApplicationDirectory = new SystemApplicationDirectory();
  private directoryRevision: number = 0;

  private async open(): Promise<void> {
    this.edit = { mode: this.savedScope.mode, app_ids: this.savedScope.app_ids.slice() };
    this.editRevision = this.savedRevision;
    this.directory = new SystemApplicationDirectory(this.getUIContext().getHostContext()?.resourceManager);
    this.search = '';
    this.editing = true;
    this.finding = false;
    this.discovering = true;
    const revision = ++this.directoryRevision;
    const selected = this.edit.app_ids.slice();
    this.rows = selected.map((bundleName): ApplicationRow => {
      return { bundleName: bundleName, label: '', identity: ApplicationIdentity.Unknown };
    });
    const visible = await this.directory.visibleApplications();
    const rows = new Map<string, ApplicationRow>();
    for (const row of visible) {
      rows.set(row.bundleName, row);
    }
    for (const bundleName of selected) {
      rows.set(bundleName, await this.directory.find(bundleName));
      if (revision !== this.directoryRevision) {
        return;
      }
    }
    if (revision === this.directoryRevision) {
      this.rows = Array.from(rows.values());
      this.discovering = false;
    }
  }

  private close(): void {
    this.directoryRevision++;
    this.editing = false;
    this.rows = [];
  }

  private async find(): Promise<void> {
    const bundleName = this.search.trim();
    const revision = this.directoryRevision;
    this.finding = true;
    try {
      const row = await this.directory.find(bundleName);
      if (revision === this.directoryRevision) {
        this.rows = [...this.rows.filter((item) => item.bundleName !== bundleName), row];
      }
    } finally {
      if (revision === this.directoryRevision) {
        this.finding = false;
      }
    }
  }

  private toggle(bundleName: string, selected: boolean): void {
    const ids = new Set(this.edit.app_ids);
    if (selected) {
      if (ids.size >= 256) {
        return;
      }
      ids.add(bundleName);
    } else {
      ids.delete(bundleName);
    }
    this.edit = { mode: this.edit.mode, app_ids: Array.from(ids).sort() };
  }

  private visibleRows(): ApplicationRow[] {
    return this.rows.filter((row) => this.edit.app_ids.includes(row.bundleName) ||
      matchesApplicationSearch(row.label, row.bundleName, this.search));
  }

  private async save(): Promise<void> {
    if (await this.onSave(this.edit, this.editRevision)) {
      this.close();
    }
  }

  @Builder
  private modeButton(mode: ScopeMode) {
    Button(scopeModeLabel(mode))
      .type(ButtonType.Normal)
      .buttonStyle(this.edit.mode === mode ? ButtonStyleMode.EMPHASIZED : ButtonStyleMode.NORMAL)
      .enabled(!this.saving)
      .onClick(() => { this.edit = { mode: mode, app_ids: this.edit.app_ids.slice() }; })
  }

  @Builder
  private appRow(row: ApplicationRow) {
    Row({ space: 8 }) {
      Checkbox({ name: row.bundleName })
        .select(this.edit.app_ids.includes(row.bundleName))
        .enabled(!this.saving && (this.edit.app_ids.includes(row.bundleName) ||
          (row.identity !== ApplicationIdentity.Absent && this.edit.app_ids.length < 256)))
        .accessibilityText(row.label ? row.label + ' ' + row.bundleName : row.bundleName)
        .onChange((selected: boolean) => { this.toggle(row.bundleName, selected); })
      Column({ space: 3 }) {
        if (row.label !== '' && row.label !== row.bundleName) {
          Text(row.label).fontSize(16)
        }
        Text(row.bundleName).fontSize(14).wordBreak(WordBreak.BREAK_ALL)
        if (row.identity === ApplicationIdentity.Unknown) {
          Text($r('app.string.scope_app_unknown')).fontSize(13)
        } else if (row.identity === ApplicationIdentity.Absent) {
          Text($r('app.string.scope_app_absent')).fontSize(13)
        }
      }
      .layoutWeight(1)
      .alignItems(HorizontalAlign.Start)
    }
    .width('100%')
  }

  build() {
    Column({ space: 12 }) {
      Text($r('app.string.scope_heading')).fontSize(22).fontWeight(FontWeight.Medium)
      if (!this.editing) {
        Text(scopeModeLabel(this.savedScope.mode)).fontSize(16)
        Button($r('app.string.scope_edit')).onClick(() => { this.open(); })
      } else {
        Flex({ wrap: FlexWrap.Wrap, space: { main: LengthMetrics.vp(8), cross: LengthMetrics.vp(8) } }) {
          this.modeButton(ScopeMode.All)
          this.modeButton(ScopeMode.Only)
          this.modeButton(ScopeMode.Exclude)
        }
        if (this.edit.mode !== ScopeMode.All) {
          Text($r('app.string.scope_directory_limited')).fontSize(14)
          TextInput({ placeholder: $r('app.string.scope_search'), text: this.search })
            .maxLength(128)
            .onChange((value: string) => { this.search = value; })
          Button($r('app.string.scope_lookup'))
            .enabled(!this.discovering && !this.finding && !this.saving &&
              this.search.trim().length >= 7 &&
              /^[a-zA-Z](?:[a-zA-Z0-9_]*[a-zA-Z0-9])?(\.[a-zA-Z0-9](?:[a-zA-Z0-9_]*[a-zA-Z0-9])?){2,}$/
                .test(this.search.trim()))
            .onClick(() => { this.find(); })
          if (this.discovering || this.finding) {
            Text($r('app.string.scope_checking')).fontSize(14)
          }
          ForEach(this.visibleRows(), (row: ApplicationRow) => {
            this.appRow(row)
          }, (row: ApplicationRow) => row.bundleName + ':' + row.identity + ':' + row.label)
        }
        if (this.edit.mode === ScopeMode.Only && this.edit.app_ids.length === 0) {
          Text($r('app.string.scope_need_app')).fontSize(14)
        }
        if (this.editRevision !== this.savedRevision) {
          Text($r('app.string.scope_edit_conflict')).fontSize(14)
          Button($r('app.string.scope_keep_edits'))
            .buttonStyle(ButtonStyleMode.NORMAL)
            .enabled(!this.saving)
            .onClick(() => { this.editRevision = this.savedRevision; })
        }
        Row({ space: 8 }) {
          Button($r('app.string.scope_save'))
            .enabled(!this.saving && this.editRevision === this.savedRevision &&
              !sameScope(this.edit, this.savedScope))
            .onClick(() => { this.save(); })
          Button($r('app.string.scope_undo'))
            .buttonStyle(ButtonStyleMode.NORMAL)
            .enabled(!this.saving)
            .onClick(() => { this.close(); })
        }
      }
    }
    .alignItems(HorizontalAlign.Start)
    .width('100%')
  }
}
