import { describe, expect, it } from '@ohos/hypium';
import {
  ApplicationDirectory, ApplicationIdentity, Scope, ScopeMode, ScopeEvidence, collectScopeEvidence,
  matchesApplicationSearch, sameScope, sourceScope, toVpnApplicationLists
} from '../main/ets/vpn/ApplicationScope';

class TestDirectory implements ApplicationDirectory {
  calls: number = 0;
  reinstalled: boolean = false;

  lookup(bundleName: string): Promise<ApplicationIdentity> {
    this.calls++;
    if (bundleName === 'org.example.visible') {
      return Promise.resolve(ApplicationIdentity.Verified);
    }
    if (bundleName === 'org.example.removed') {
      return Promise.resolve(this.reinstalled ? ApplicationIdentity.Verified : ApplicationIdentity.Absent);
    }
    if (bundleName === 'org.example.denied') {
      return Promise.reject(new Error('Permission denied'));
    }
    return Promise.resolve(ApplicationIdentity.Unknown);
  }
}

export default function applicationScope(): void {
  describe('applicationScope', () => {
    it('scopeSearchMatchesLocalizedNameAndBundle', 0, () => {
      const label = '浏览器';
      const bundle = 'org.example.browser';
      expect(matchesApplicationSearch(label, bundle, '浏览')).assertTrue();
      expect(matchesApplicationSearch(label, bundle, '  EXAMPLE.BROWSER ')).assertTrue();
      expect(matchesApplicationSearch(bundle, bundle, 'example')).assertTrue();
      expect(matchesApplicationSearch(label, bundle, '$string:app_name')).assertFalse();
    });

    it('scopeConfigEmitsOnlyOneList', 0, () => {
      const appIds: string[] = [];
      for (let index = 0; index < 256; index++) {
        appIds.push('org.example.app_' + index);
      }
      const all = toVpnApplicationLists({ mode: ScopeMode.All, app_ids: appIds });
      const emptyExclude = toVpnApplicationLists({ mode: ScopeMode.Exclude, app_ids: [] });
      expect(Object.keys(all).length).assertEqual(0);
      expect(Object.keys(emptyExclude).length).assertEqual(0);
      const only = toVpnApplicationLists({ mode: ScopeMode.Only, app_ids: appIds.slice(0, 64) });
      expect(Object.keys(only).join()).assertEqual('trustedApplications');
      expect(only.trustedApplications?.length).assertEqual(64);
      const exclude = toVpnApplicationLists({ mode: ScopeMode.Exclude, app_ids: appIds });
      expect(Object.keys(exclude).join()).assertEqual('blockedApplications');
      expect(exclude.blockedApplications?.length).assertEqual(256);
      let emptyOnlyRejected = false;
      try {
        toVpnApplicationLists({ mode: ScopeMode.Only, app_ids: [] });
      } catch {
        emptyOnlyRejected = true;
      }
      expect(emptyOnlyRejected).assertTrue();
    });

    it('scopeReconnectKeepsLastAppliedOnFailure', 0, async () => {
      const directory = new TestDirectory();
      const scope: Scope = {
        mode: ScopeMode.Only, app_ids: ['org.example.visible', 'org.example.removed', 'org.example.denied']
      };
      const evidence: ScopeEvidence = await collectScopeEvidence(scope, directory);
      expect(evidence.verified.join()).assertEqual('org.example.visible');
      expect(evidence.confirmed_absent.join()).assertEqual('org.example.removed');
      expect(evidence.unknown.join()).assertEqual('org.example.denied');
      expect(scope.app_ids.length).assertEqual(3);
      expect(sameScope(scope, { mode: ScopeMode.Only, app_ids: evidence.verified })).assertFalse();
      const all: Scope = { mode: ScopeMode.All, app_ids: scope.app_ids };
      const allEvidence: ScopeEvidence = await collectScopeEvidence(all, directory);
      expect(allEvidence.unknown.length).assertEqual(0);
      expect(directory.calls).assertEqual(3);

      const checked: Scope = { mode: ScopeMode.Exclude, app_ids: evidence.verified };
      const pinned = sourceScope({ scope: checked, confirmedAbsent: evidence.confirmed_absent });
      const sameApps = await collectScopeEvidence(pinned, directory);
      expect(sameScope(checked, { mode: ScopeMode.Exclude, app_ids: sameApps.verified })).assertTrue();
      directory.reinstalled = true;
      const reinstalled = await collectScopeEvidence(pinned, directory);
      expect(sameScope(checked, { mode: ScopeMode.Exclude, app_ids: reinstalled.verified })).assertFalse();
    });
  });
}
