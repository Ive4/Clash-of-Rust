import { Want } from '@kit.AbilityKit';
import { VpnExtensionAbility, connection, vpnExtension } from '@kit.NetworkKit';
import { cryptoFramework } from '@kit.CryptoArchitectureKit';
import { hilog } from '@kit.PerformanceAnalysisKit';
import native from 'libcor_harmony.so';
import { vpnGeneration } from './VpnRequest';

function defaultRoute(address: string, family: number): connection.RouteInfo {
  return {
    interface: 'vpn-tun',
    destination: { address: { address: address, family: family }, prefixLength: 0 },
    gateway: { address: address, family: family },
    hasGateway: false,
    isDefaultRoute: true
  };
}

function tunnelConfig(ipv6: boolean): vpnExtension.VpnConfig {
  const addresses: connection.LinkAddress[] = [{ address: { address: '198.18.0.1', family: 1 }, prefixLength: 30 }];
  const routes: connection.RouteInfo[] = [defaultRoute('0.0.0.0', 1)];
  const dnsAddresses: string[] = ['198.18.0.2'];
  if (ipv6) {
    addresses.push({ address: { address: 'fdfe:dcba:9876::1', family: 2 }, prefixLength: 126 });
    routes.push(defaultRoute('::', 2));
    dnsAddresses.push('fdfe:dcba:9876::2');
  }
  return { addresses: addresses, routes: routes, dnsAddresses: dnsAddresses,
    mtu: 1500, isIPv4Accepted: true, isIPv6Accepted: ipv6 };
}

async function authenticationToken(): Promise<string> {
  const randomness = await cryptoFramework.createRandom().generateRandom(32);
  let token = '';
  for (let i = 0; i < randomness.data.length; i++) {
    token += randomness.data[i].toString(16).padStart(2, '0');
  }
  return token;
}

export default class ClashVpnExtension extends VpnExtensionAbility {
  private generation: string | undefined;
  private destroyed: boolean = false;

  onCreate(want: Want): void {
    const generation = vpnGeneration(want);
    if (!this.destroyed && this.generation === undefined && generation !== undefined) {
      this.generation = generation;
      this.run(generation);
    }
  }

  onDestroy(): void {
    this.destroyed = true;
    if (this.generation !== undefined) {
      native.vpnCancel(this.generation);
      this.stopNative(this.generation);
    }
  }

  private async stopNative(generation: string): Promise<void> {
    try {
      await native.vpnStop(generation);
    } catch {
      // The run path also stops a generation that registers after onDestroy.
    }
  }

  private async run(generation: string): Promise<void> {
    let begun = false;
    let failed = false;
    let vpn: vpnExtension.VpnConnection | undefined;
    let createRequested = false;
    try {
      await native.vpnBegin(this.context.filesDir, generation);
      begun = true;
      if (this.destroyed) {
        return;
      }
      if (!native.vpnAvailable()) {
        throw new Error('VPN core unavailable');
      }
      vpn = vpnExtension.createVpnConnection(this.context);
      await vpn.protectProcessNet();
      if (this.destroyed) {
        return;
      }
      const token = await authenticationToken();
      if (this.destroyed) {
        return;
      }
      const ipv6 = await native.vpnPrepare(generation, token);
      if (this.destroyed) {
        return;
      }
      createRequested = true;
      const fd = await vpn.create(tunnelConfig(ipv6));
      // The native bridge takes the original even if creation completed after cancellation.
      await native.vpnAttach(generation, fd);
      while (!this.destroyed) {
        await new Promise<void>((resolve) => { setTimeout(resolve, 500); });
        if (!this.destroyed && !await native.vpnRunning(generation)) {
          throw new Error('VPN packet session stopped');
        }
      }
    } catch {
      failed = !this.destroyed;
    } finally {
      if (begun) {
        try {
          native.vpnCancel(generation);
          await native.vpnStop(generation);
        } catch {
          failed = true;
        }
        if (createRequested && vpn !== undefined) {
          try {
            await vpn.destroy();
          } catch {
            failed = true;
          }
        }
        try {
          await native.vpnFinish(generation, failed);
        } catch {
          hilog.warn(0x434F, 'ClashOfRust', 'Could not publish the final VPN receipt');
        }
      }
    }
  }
}
