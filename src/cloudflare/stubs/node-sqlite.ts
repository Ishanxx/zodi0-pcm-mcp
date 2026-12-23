// Stub used only when bundling the Cloudflare Worker; Durable Object storage uses DoSqliteDriver.
export class DatabaseSync {
  constructor(_path: string) {
    throw new Error('node:sqlite DatabaseSync is not available on Cloudflare Workers; use DoSqliteDriver.');
  }
}

export async function backup(_db: unknown, _dest: string): Promise<void> {
  throw new Error('node:sqlite backup is not available on Cloudflare Workers.');
}
