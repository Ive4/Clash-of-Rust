import { describe, expect, it } from '@ohos/hypium';
import { OwnerPlatform, OwnerRequest, OwnerResolver, OwnerTuple, UidAssociation,
  tupleForOwner, verifiedBundle, ownerCapability } from '../main/ets/vpn/OwnerResolution';

class TestOwnerPlatform implements OwnerPlatform {
  epoch: string = 'first-install';
  resolvedEpoch: string = 'first-install';
  generation: string = 'current';
  complete: boolean = true;
  uid: number = 42;
  reverse: string = 'test.one';
  checks: number = 0;
  changeOnReverse: () => void = (): void => {};

  async revision(): Promise<string> {
    return this.epoch;
  }

  async tcpUid(_tuple: OwnerTuple): Promise<number> {
    ++this.checks;
    return this.uid;
  }

  async association(uid: number): Promise<UidAssociation> {
    return { uid: uid, generation: this.generation, revision: this.resolvedEpoch,
      complete: this.complete, bundles: ['test.one', 'test.two'] };
  }

  async reverseLookup(_uid: number): Promise<string> {
    this.changeOnReverse();
    return this.reverse;
  }
}


export default function harmonyOwners(): void {
  describe('HarmonyOwnerResolution', () => {
    it('harmony_owner_capability_requires_api_and_permission', 0, () => {
      expect(ownerCapability(22, true, true, true, true)).assertFalse();
      expect(ownerCapability(23, false, true, true, true)).assertFalse();
      expect(ownerCapability(23, true, false, true, true)).assertFalse();
      expect(ownerCapability(23, true, true, false, true)).assertFalse();
      expect(ownerCapability(23, true, true, true, false)).assertFalse();
      expect(ownerCapability(23, true, true, true, true)).assertTrue();
    });
    it('harmony_owner_rejects_stale_identity', 0, () => {
      expect(verifiedBundle(['test.one'], false, 'test.one', new Map<string, string>())).assertUndefined();
      expect(verifiedBundle(['test.one'], true, 'test.old', new Map<string, string>())).assertUndefined();
      const rules = new Map<string, string>();
      rules.set('test.one', 'DIRECT');
      rules.set('test.two', 'REJECT');
      expect(verifiedBundle(['test.one', 'test.two'], true, 'test.one', rules)).assertUndefined();
      rules.set('test.two', 'DIRECT');
      expect(verifiedBundle(['test.one', 'test.two'], true, 'test.one', rules)).assertEqual('test.one');
    });
    it('revalidates_an_authoritative_generation_across_async_callbacks', 0, async () => {
      const platform = new TestOwnerPlatform();
      const rules = new Map<string, string>();
      rules.set('test.one', 'DIRECT');
      rules.set('test.two', 'DIRECT');
      const query: OwnerRequest = { id: 1, protocol: 'tcp', local: '192.0.2.1:444', remote: '198.18.0.4:443' };
      let active = true;
      let time = 0;
      const resolver = new OwnerResolver('current', platform, rules, (): boolean => active, (): number => time);
      expect((await resolver.resolveOwner(query))?.bundle).assertEqual('test.one');
      expect(platform.checks).assertEqual(2);
      platform.generation = 'old';
      expect(await resolver.resolveOwner(query)).assertUndefined();
      platform.generation = 'current';
      platform.changeOnReverse = (): void => { platform.epoch = 'reinstalled'; };
      expect(await resolver.resolveOwner(query)).assertUndefined();
      platform.epoch = 'first-install';
      platform.changeOnReverse = (): void => { active = false; };
      expect(await resolver.resolveOwner(query)).assertUndefined();
      active = true;
      platform.changeOnReverse = (): void => { time = 500; };
      expect(await resolver.resolveOwner(query)).assertUndefined();
      time = 0;
      platform.changeOnReverse = (): void => {};
      platform.uid = -1;
      expect(await resolver.resolveOwner(query)).assertUndefined();
    });
    it('keeps_original_dual_stack_endpoints_and_skips_udp', 0, () => {
      const request: OwnerRequest = { id: 1, protocol: 'tcp', local: '[fd00::2]:9000', remote: '[198::2]:443' };
      const pair = tupleForOwner(request);
      expect(pair?.remote.address).assertEqual('198::2');
      expect(pair?.local.family).assertEqual(2);
      expect(pair?.local.port).assertEqual(9000);
      request.local = '192.0.2.1:444';
      request.remote = '198.18.0.4:53';
      expect(tupleForOwner(request)?.remote.address).assertEqual('198.18.0.4');
      request.protocol = 'udp';
      expect(tupleForOwner(request)).assertUndefined();
    });
  });
}
