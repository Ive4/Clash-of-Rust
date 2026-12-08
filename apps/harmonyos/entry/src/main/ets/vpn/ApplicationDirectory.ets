import { abilityAccessCtrl, bundleManager } from '@kit.AbilityKit';
import { BusinessError } from '@kit.BasicServicesKit';
import { resourceManager } from '@kit.LocalizationKit';
import { ApplicationDirectory, ApplicationIdentity } from './ApplicationScope';

const BUNDLE_NOT_FOUND = 17700001;
const BUNDLE_FLAGS = bundleManager.BundleFlag.GET_BUNDLE_INFO_WITH_APPLICATION;

export interface ApplicationRow {
  bundleName: string;
  label: string;
  identity: ApplicationIdentity;
}

interface ApplicationMatch {
  identity: ApplicationIdentity;
  bundle?: bundleManager.BundleInfo;
}

export class SystemApplicationDirectory implements ApplicationDirectory {
  private selfBundle: bundleManager.BundleInfo | undefined;
  private readonly resources?: resourceManager.ResourceManager;

  constructor(resources?: resourceManager.ResourceManager) {
    this.resources = resources;
  }

  async visibleApplications(): Promise<ApplicationRow[]> {
    // The public phone SDK exposes self and exact-name queries. The full installed
    // list is restricted to enterprise/PC, and the launcher query also requires a known name.
    const self = await this.readSelf();
    return self?.appInfo.enabled ? [await this.row(self)] : [];
  }

  async lookup(bundleName: string): Promise<ApplicationIdentity> {
    return (await this.inspect(bundleName)).identity;
  }

  async find(bundleName: string): Promise<ApplicationRow> {
    const result = await this.inspect(bundleName);
    if (result.bundle !== undefined) {
      return this.row(result.bundle);
    }
    return { bundleName: bundleName, label: bundleName, identity: result.identity };
  }

  private async inspect(bundleName: string): Promise<ApplicationMatch> {
    const self = await this.readSelf();
    if (self?.name === bundleName && self.appInfo.enabled) {
      return { identity: ApplicationIdentity.Verified, bundle: self };
    }
    const canConfirmAbsence = this.hasPrivilegedVisibility(self);
    let identity = ApplicationIdentity.Unknown;
    try {
      const bundle = await bundleManager.getBundleInfo(bundleName, BUNDLE_FLAGS);
      if (bundle.name === bundleName && bundle.appInfo.name === bundleName && bundle.appInfo.enabled) {
        return { identity: ApplicationIdentity.Verified, bundle: bundle };
      }
    } catch (error) {
      if ((error as BusinessError).code === BUNDLE_NOT_FOUND && canConfirmAbsence &&
        this.hasPrivilegedVisibility(self)) {
        identity = ApplicationIdentity.Absent;
      }
    }
    return { identity: identity };
  }

  private async row(bundle: bundleManager.BundleInfo): Promise<ApplicationRow> {
    const app = bundle.appInfo;
    let label = app.label?.trim() ?? '';
    try {
      if (this.resources !== undefined && app.labelId > 0 && bundle.name === this.selfBundle?.name) {
        label = await this.resources.getStringValue(app.labelId);
      } else if (this.resources !== undefined && app.labelResource?.bundleName === bundle.name &&
        app.labelResource.id > 0) {
        label = await this.resources.getStringValue(app.labelResource);
      }
    } catch {
      // Permission and resource errors leave any genuine literal name available.
    }
    label = label.trim();
    if (!label || label.startsWith('$') || label.startsWith('@')) {
      label = bundle.name;
    }
    return { bundleName: bundle.name, label: label, identity: ApplicationIdentity.Verified };
  }

  private async readSelf(): Promise<bundleManager.BundleInfo | undefined> {
    try {
      this.selfBundle ??= await bundleManager.getBundleInfoForSelf(BUNDLE_FLAGS);
      return this.selfBundle;
    } catch {
      return undefined;
    }
  }

  private hasPrivilegedVisibility(self: bundleManager.BundleInfo | undefined): boolean {
    if (self === undefined) {
      return false;
    }
    try {
      return abilityAccessCtrl.createAtManager().checkAccessTokenSync(
        self.appInfo.accessTokenId, 'ohos.permission.GET_BUNDLE_INFO_PRIVILEGED'
      ) === abilityAccessCtrl.GrantStatus.PERMISSION_GRANTED;
    } catch {
      return false;
    }
  }
}
