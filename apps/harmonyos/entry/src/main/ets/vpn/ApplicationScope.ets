export enum ScopeMode {
  All = 'all',
  Only = 'only',
  Exclude = 'exclude'
}

// JSON representation of client_core::application_scope::Scope.
export interface Scope {
  mode: ScopeMode;
  app_ids: string[];
}

export interface VpnApplicationLists {
  trustedApplications?: string[];
  blockedApplications?: string[];
}

export interface ScopeCandidate {
  scope: Scope;
  confirmedAbsent?: string[];
}

export enum ApplicationIdentity {
  Verified,
  Absent,
  Unknown
}

export interface ApplicationDirectory {
  lookup(bundleName: string): Promise<ApplicationIdentity>;
}

export interface ScopeEvidence {
  verified: string[];
  confirmed_absent: string[];
  unknown: string[];
}

export function toVpnApplicationLists(scope: Scope): VpnApplicationLists {
  switch (scope.mode) {
    case ScopeMode.All:
      return {};
    case ScopeMode.Only:
      if (scope.app_ids.length === 0) {
        throw new Error('Select at least one verified application');
      }
      return { trustedApplications: scope.app_ids.slice() };
    case ScopeMode.Exclude:
      return scope.app_ids.length > 0 ? { blockedApplications: scope.app_ids.slice() } : {};
  }
  throw new Error('Invalid VPN scope');
}

export async function collectScopeEvidence(scope: Scope, directory: ApplicationDirectory): Promise<ScopeEvidence> {
  const evidence: ScopeEvidence = { verified: [], confirmed_absent: [], unknown: [] };
  if (scope.mode === ScopeMode.All) {
    return evidence;
  }
  for (const bundleName of new Set(scope.app_ids)) {
    let identity = ApplicationIdentity.Unknown;
    try {
      identity = await directory.lookup(bundleName);
    } catch {
      // Failure to query the directory is not evidence of uninstall.
    }
    switch (identity) {
      case ApplicationIdentity.Verified:
        evidence.verified.push(bundleName);
        break;
      case ApplicationIdentity.Absent:
        evidence.confirmed_absent.push(bundleName);
        break;
      default:
        evidence.unknown.push(bundleName);
    }
  }
  return evidence;
}

export function sameScope(left: Scope, right: Scope): boolean {
  const leftIds = new Set(left.app_ids);
  const rightIds = new Set(right.app_ids);
  return left.mode === right.mode && leftIds.size === rightIds.size &&
    left.app_ids.every((id) => rightIds.has(id));
}

export function sourceScope(candidate: ScopeCandidate): Scope {
  return {
    mode: candidate.scope.mode,
    app_ids: candidate.scope.app_ids.concat(candidate.confirmedAbsent ?? [])
  };
}

export function matchesApplicationSearch(label: string, bundleName: string, query: string): boolean {
  const term = query.trim().toLowerCase();
  return label.toLowerCase().includes(term) || bundleName.toLowerCase().includes(term);
}
