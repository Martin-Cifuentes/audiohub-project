import pg from 'pg';

export interface QueryResult<T extends pg.QueryResultRow = pg.QueryResultRow> {
  rows: T[];
  rowCount: number | null;
}

export interface DbQueryable {
  query<T extends pg.QueryResultRow = pg.QueryResultRow>(
    text: string,
    params?: unknown[]
  ): Promise<QueryResult<T>>;
}

export interface DbClient extends DbQueryable {
  release(): void;
}

export interface DbPool extends DbQueryable {
  connect(): Promise<DbClient>;
  end(): Promise<void>;
}

export function createPool(databaseUrl: string, useSsl: boolean): DbPool {
  return new pg.Pool({
    connectionString: databaseUrl,
    ssl: useSsl ? { rejectUnauthorized: false } : undefined,
    max: 20,
    idleTimeoutMillis: 30000,
    connectionTimeoutMillis: 10000,
  });
}

export async function withTransaction<T>(
  pool: DbPool,
  fn: (client: DbQueryable) => Promise<T>
): Promise<T> {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const result = await fn(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
}
