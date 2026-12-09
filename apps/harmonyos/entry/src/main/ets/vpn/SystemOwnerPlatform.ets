import { abilityAccessCtrl, bundleManager } from '@kit.AbilityKit';
import { deviceInfo } from '@kit.BasicServicesKit';
import { connection } from '@kit.NetworkKit';
import { OwnerCapability, OwnerPlatform, OwnerTuple, UidAssociation, VerifiedUidDirectory,
  ownerCapability } from './OwnerResolution';

export class SystemOwnerPlatform implements OwnerPlatform {
  private readonly directory: VerifiedUidDirectory;

  constructor(directory: VerifiedUidDirectory) {
    this.directory = directory;
  }

  async tcpUid(tuple: OwnerTuple): Promise<number> {
    if (!deviceInfo.apiAvailable(23)) {
      return -1;
    }
    return connection.getConnectOwnerUid(connection.ProtocolType.PROTO_TYPE_TCP, tuple.local, tuple.remote);
  }

  async reverseLookup(uid: number): Promise<string> {
    return bundleManager.getBundleNameByUid(uid);
  }

  revision(): Promise<string | undefined> {
    return this.directory.revision();
  }

  association(uid: number): Promise<UidAssociation | undefined> {
    return this.directory.association(uid);
  }
}

export async function qualifiedOwnerCapability(core: boolean,
  directory: VerifiedUidDirectory | undefined): Promise<OwnerCapability | undefined> {
  const api = deviceInfo.sdkApiVersion;
  if (api < 23 || !core || directory === undefined) {
    return undefined;
  }
  try {
    const own = await bundleManager.getBundleInfoForSelf(bundleManager.BundleFlag.GET_BUNDLE_INFO_WITH_APPLICATION);
    const auth = abilityAccessCtrl.createAtManager();
    const token = own.appInfo.accessTokenId;
    const network = auth.checkAccessTokenSync(token, 'ohos.permission.GET_NETWORK_INFO') ===
      abilityAccessCtrl.GrantStatus.PERMISSION_GRANTED;
    const bundles = auth.checkAccessTokenSync(token, 'ohos.permission.GET_BUNDLE_INFO_PRIVILEGED') ===
      abilityAccessCtrl.GrantStatus.PERMISSION_GRANTED;
    const complete = await directory.revision() !== undefined;
    if (ownerCapability(api, network, bundles, complete, core)) {
      return { api: api, networkPermission: network, bundlePermission: bundles, completeMapping: complete };
    }
  } catch {
    return undefined;
  }
  return undefined;
}

// The phone SDK reverse lookup returns one name. A trusted, generation-bound directory
// with complete membership and an install revision must be provided by a qualified build.
export function qualifiedUidDirectory(_generation: string): VerifiedUidDirectory | undefined {
  return undefined;
}
