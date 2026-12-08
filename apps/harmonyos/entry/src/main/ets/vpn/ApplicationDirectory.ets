import { abilityAccessCtrl, bundleManager } from '@kit.AbilityKit';
import { BusinessError } from '@kit.BasicServicesKit';
import { ApplicationDirectory, ApplicationIdentity } from './ApplicationScope';

const BUNDLE_NOT_FOUND = 17700001;
const BUNDLE_FLAGS = bundleManager.BundleFlag.GET_BUNDLE_INFO_WITH_APPLICATION;

export interface ApplicationRow {
  bundleName: string;
  label: string;
  identity: ApplicationIdentity;
}

export class SystemApplicationDirectory implements ApplicationDirectory {
  private selfBundle: bundleManager.BundleInfo | undefined;

  async visibleApplications(): Promise<ApplicationRow[]> {
    // The public phone SDK exposes self and exact-name queries. The full installed
    // list is restricted to enterprise/PC, and the launcher query also requires a known name.
    const self = await this.readSelf();
    return self?.appInfo.enabled ? [this.row(self)] : [];
  }

  async lookup(bundleName: string): Promise<ApplicationIdentity> {
    return (await this.find(bundleName)).identity;
  }

  async find(bundleName: string): Promise<ApplicationRow> {
    const self = await this.readSelf();
    if (self?.name === bundleName && self.appInfo.enabled) {
      return this.row(self);
    }
    const canConfirmAbsence = this.hasPrivilegedVisibility(self);
    let identity = ApplicationIdentity.Unknown;
    try {
      const bundle = await bundleManager.getBundleInfo(bundleName, BUNDLE_FLAGS);
      if (bundle.name === bundleName && bundle.appInfo.name === bundleName && bundle.appInfo.enabled) {
        return this.row(bundle);
      }
    } catch (error) {
      if ((error as BusinessError).code === BUNDLE_NOT_FOUND && canConfirmAbsence &&
        this.hasPrivilegedVisibility(self)) {
        identity = ApplicationIdentity.Absent;
      }
    }
    return { bundleName: bundleName, label: '', identity: identity };
  }

  private row(bundle: bundleManager.BundleInfo): ApplicationRow {
    return { bundleName: bundle.name, label: bundle.appInfo.label, identity: ApplicationIdentity.Verified };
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
