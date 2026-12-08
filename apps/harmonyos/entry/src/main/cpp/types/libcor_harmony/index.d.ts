export function importProfile(filesDir: string, fd: number): Promise<boolean>;
export function savedProfile(filesDir: string): Promise<boolean>;
export function vpnAvailable(): boolean;
export function scopeRead(filesDir: string): Promise<string>;
export function scopeSave(filesDir: string, draft: string): Promise<void>;
export function scopeResolve(evidence: string): Promise<string>;
export function vpnReserve(filesDir: string, generation: string, candidate: string): Promise<void>;
export function vpnRetire(filesDir: string, generation: string, failed: boolean): Promise<void>;
/** Returns the exact scope bound to the reserved generation as JSON. */
export function vpnBegin(filesDir: string, generation: string): Promise<string>;
export function vpnPrepare(generation: string, token: string): Promise<boolean>;
/** Transfers the VpnConnection descriptor to the native Extension code. */
export function vpnAttach(generation: string, fd: number): Promise<void>;
export function vpnCancel(generation: string): boolean;
export function vpnStop(generation: string): Promise<void>;
export function vpnFinish(generation: string, failed: boolean): Promise<void>;
export function vpnRunning(generation: string): Promise<boolean>;
/** JSON null or an Extension receipt containing generation, phase and scope. */
export function vpnReceipt(filesDir: string): Promise<string>;
