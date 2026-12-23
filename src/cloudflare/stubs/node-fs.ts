// Stub used only when bundling the Cloudflare Worker (no local POSIX filesystem in Workers).
export const constants = {
  R_OK: 4,
  W_OK: 2,
  X_OK: 1,
  F_OK: 0,
};

export function existsSync(_path: string): boolean {
  return false;
}

export function mkdirSync(_path: string, _options?: unknown): void {
  // No-op on Workers runtime.
}

export function accessSync(_path: string, _mode?: number): void {
  // No-op on Workers runtime.
}

export function realpathSync(p: string): string {
  return p;
}

export function lstatSync(_path: string): never {
  throw new Error('ENOENT: filesystem not available on Cloudflare Workers');
}

export function writeFileSync(_path: string, _data: unknown, _options?: unknown): void {
  throw new Error('Local filesystem writes are not available on Cloudflare Workers.');
}

export function renameSync(_oldPath: string, _newPath: string): void {
  throw new Error('Local filesystem rename is not available on Cloudflare Workers.');
}

export function unlinkSync(_path: string): void {
  throw new Error('Local filesystem unlink is not available on Cloudflare Workers.');
}

export function chmodSync(_path: string, _mode: number): void {
  // No-op on Workers runtime.
}

export default {
  constants,
  existsSync,
  mkdirSync,
  accessSync,
  realpathSync,
  lstatSync,
  writeFileSync,
  renameSync,
  unlinkSync,
  chmodSync,
};
