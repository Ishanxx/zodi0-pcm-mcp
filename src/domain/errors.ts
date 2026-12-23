export const PCM_ERROR_CODES = [
  'INVALID_INPUT',
  'NOT_FOUND',
  'CONFLICT',
  'VERSION_CONFLICT',
  'UNAUTHORIZED',
  'FORBIDDEN',
  'PERMISSION_DENIED',
  'RATE_LIMITED',
  'NAMESPACE_MISMATCH',
  'INVALID_STATE_TRANSITION',
  'DUPLICATE_IDEMPOTENCY_KEY',
  'STORAGE_UNAVAILABLE',
  'MIGRATION_FAILED',
  'PATH_NOT_ALLOWED',
  'CONFIRMATION_REQUIRED',
  'INTEGRITY_ERROR',
  'INTERNAL_ERROR',
] as const;

export type PcmErrorCode = (typeof PCM_ERROR_CODES)[number];

export interface PcmErrorShape {
  code: PcmErrorCode;
  message: string;
  details?: Record<string, unknown>;
}

export class PcmError extends Error {
  public readonly code: PcmErrorCode;
  public readonly details?: Record<string, unknown>;

  constructor(code: PcmErrorCode, message: string, details?: Record<string, unknown>) {
    super(message);
    this.name = 'PcmError';
    this.code = code;
    this.details = details;
    Object.setPrototypeOf(this, PcmError.prototype);
  }

  toJSON(): PcmErrorShape {
    return {
      code: this.code,
      message: this.message,
      ...(this.details ? { details: this.details } : {}),
    };
  }
}

export function isPcmError(err: unknown): err is PcmError {
  return (
    err instanceof PcmError ||
    (typeof err === 'object' &&
      err !== null &&
      'code' in err &&
      typeof (err as { code?: unknown }).code === 'string' &&
      (PCM_ERROR_CODES as readonly string[]).includes((err as { code: string }).code))
  );
}

export function normalizeError(err: unknown): PcmError {
  if (err instanceof PcmError) {
    return err;
  }
  if (isPcmError(err)) {
    const shaped = err as PcmErrorShape;
    return new PcmError(shaped.code, shaped.message, shaped.details);
  }
  if (err instanceof Error) {
    const msg = err.message ?? '';
    if (msg.includes('FOREIGN KEY constraint failed') || msg.includes('SQLITE_CONSTRAINT_FOREIGNKEY')) {
      return new PcmError('INTEGRITY_ERROR', 'Foreign key constraint failed');
    }
    if (msg.includes('UNIQUE constraint failed') || msg.includes('PRIMARY KEY constraint failed')) {
      return new PcmError('CONFLICT', 'Resource identifier or unique key is already in use');
    }
    if (msg.includes('CHECK constraint failed')) {
      return new PcmError('INVALID_INPUT', 'Database check constraint rejected input');
    }
    if (msg.includes('SQLITE_BUSY') || msg.includes('database is locked')) {
      return new PcmError('STORAGE_UNAVAILABLE', 'Database is temporarily busy; retry shortly');
    }
    if (msg.includes('STORAGE_UNAVAILABLE')) {
      return new PcmError('STORAGE_UNAVAILABLE', msg);
    }
    return new PcmError('INTERNAL_ERROR', msg);
  }
  return new PcmError('INTERNAL_ERROR', String(err));
}
