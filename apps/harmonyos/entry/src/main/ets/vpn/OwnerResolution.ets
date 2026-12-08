export interface OwnerRequest {
  id: number;
  protocol: string;
  local: string;
  remote: string;
}

export interface OwnerAddress {
  address: string;
  family: number;
  port: number;
}

export interface OwnerTuple {
  local: OwnerAddress;
  remote: OwnerAddress;
}

export interface ResolvedOwner {
  uid: number;
  bundle: string;
}

export interface OwnerAnswer extends OwnerRequest {
  uid?: number;
  bundle?: string;
}

export interface UidAssociation {
  uid: number;
  generation: string;
  revision: string;
  complete: boolean;
  bundles: string[];
}

export interface VerifiedUidDirectory {
  // The authority must advance this revision on membership, uninstall or reinstall.
  revision(): Promise<string | undefined>;
  association(uid: number): Promise<UidAssociation | undefined>;
}

export interface OwnerPlatform extends VerifiedUidDirectory {
  tcpUid(tuple: OwnerTuple): Promise<number>;
  reverseLookup(uid: number): Promise<string>;
}

export interface OwnerCapability {
  api: number;
  networkPermission: boolean;
  bundlePermission: boolean;
  completeMapping: boolean;
}

export interface OwnerPreparation {
  ipv6: boolean;
  ownerPolicies: Record<string, string>;
}

const OWNER_QUERY_BUDGET = 320;
const MAX_LOOKUPS = 16;

export function ownerCapability(api: number, network: boolean, bundles: boolean, complete: boolean,
  core: boolean): boolean {
  return api >= 23 && network && bundles && complete && core;
}

function parseAddress(value: string): OwnerAddress | undefined {
  const ipv6 = /^\[([a-fA-F0-9:.]+)\]:(\d{1,5})$/.exec(value);
  const ipv4 = /^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}):(\d{1,5})$/.exec(value);
  const match = ipv6 ?? ipv4;
  if (match === null) {
    return undefined;
  }
  const port = Number(match[2]);
  if (port <= 0 || port > 65535) {
    return undefined;
  }
  return { address: match[1], family: ipv6 === null ? 1 : 2, port: port };
}

export function tupleForOwner(request: OwnerRequest): OwnerTuple | undefined {
  // The public UDP API can silently match only the local endpoint.
  if (request.protocol !== 'tcp') {
    return undefined;
  }
  const local = parseAddress(request.local);
  const remote = parseAddress(request.remote);
  return local !== undefined && remote !== undefined && local.family === remote.family ?
    { local: local, remote: remote } : undefined;
}

export function verifiedBundle(bundles: string[], complete: boolean, reverse: string,
  policies: Map<string, string>): string | undefined {
  const selected = policies.get(reverse);
  if (!complete || selected === undefined || !bundles.includes(reverse) ||
    !bundles.every((bundle: string): boolean => policies.get(bundle) === selected)) {
    return undefined;
  }
  return reverse;
}

export class OwnerResolver {
  private inFlight: number = 0;
  private readonly generation: string;
  private readonly platform: OwnerPlatform;
  private readonly policies: Map<string, string>;
  private readonly active: () => boolean;
  private readonly clock: () => number;

  constructor(generation: string, platform: OwnerPlatform, policies: Map<string, string>, active: () => boolean,
    clock: () => number) {
    this.generation = generation;
    this.platform = platform;
    this.policies = policies;
    this.active = active;
    this.clock = clock;
  }

  async resolveOwner(request: OwnerRequest): Promise<ResolvedOwner | undefined> {
    const tuple = tupleForOwner(request);
    if (!this.active() || tuple === undefined || this.inFlight >= MAX_LOOKUPS) {
      return undefined;
    }
    this.inFlight++;
    const deadline = this.clock() + OWNER_QUERY_BUDGET;
    const pending = this.lookup(tuple, deadline)
      .catch((): undefined => undefined)
      .finally((): void => { this.inFlight--; });
    let timer = -1;
    const timeout = new Promise<ResolvedOwner | undefined>((resolve) => {
      timer = setTimeout(() => { resolve(undefined); }, OWNER_QUERY_BUDGET);
    });
    const owner = await Promise.race([pending, timeout]);
    clearTimeout(timer);
    return this.active() && this.clock() < deadline ? owner : undefined;
  }

  private async lookup(tuple: OwnerTuple, deadline: number): Promise<ResolvedOwner | undefined> {
    const live = (): boolean => this.active() && this.clock() < deadline;
    const revision = await this.platform.revision();
    if (revision === undefined || !live()) {
      return undefined;
    }
    const uid = await this.platform.tcpUid(tuple);
    if (!Number.isInteger(uid) || uid < 0 || uid > 2147483647 || !live()) {
      return undefined;
    }
    const observed = await this.platform.association(uid);
    if (observed === undefined || observed.uid !== uid || observed.generation !== this.generation ||
      observed.revision !== revision || !observed.complete || !live()) {
      return undefined;
    }
    const reverse = await this.platform.reverseLookup(uid);
    const bundle = verifiedBundle(observed.bundles, observed.complete, reverse, this.policies);
    if (bundle === undefined || !live() || await this.platform.tcpUid(tuple) !== uid ||
      !live() || await this.platform.revision() !== revision) {
      return undefined;
    }
    return { uid: uid, bundle: bundle };
  }
}
