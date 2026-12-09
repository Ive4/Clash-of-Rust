export interface RulesVersion {
  profileId: string;
  sourceDigest: string;
  rulesRevision: string;
}

export interface RuleTarget {
  kind: string;
  name: string;
  provider: string;
  fingerprint: string;
}

export interface RuleLabel {
  id: string;
  name: string;
}

export interface ApplicationRule {
  package: string;
  target: RuleTarget;
  reject_missing: boolean;
  group?: RuleLabel;
}

export interface RulesSnapshot extends RulesVersion {
  targets: RuleTarget[];
  rules: ApplicationRule[];
  readOnly: boolean;
}

export interface RuleEdit {
  profileId: string;
  expectedSourceDigest: string;
  expectedRulesRevision: string;
  rules: ApplicationRule[];
}

export function sameTarget(left: RuleTarget, right: RuleTarget): boolean {
  return left.kind === right.kind && left.name === right.name && left.provider === right.provider &&
    left.fingerprint === right.fingerprint;
}

export function sameRulesVersion(left: RulesVersion, right: RulesVersion): boolean {
  return left.profileId === right.profileId && left.sourceDigest === right.sourceDigest &&
    left.rulesRevision === right.rulesRevision;
}
