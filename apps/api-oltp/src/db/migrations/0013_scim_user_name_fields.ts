import { sql, type Kysely } from 'kysely';

export async function up(db: Kysely<unknown>): Promise<void> {
  await sql`
    ALTER TABLE users
      ADD COLUMN IF NOT EXISTS given_name TEXT NULL,
      ADD COLUMN IF NOT EXISTS family_name TEXT NULL
  `.execute(db);
}

export async function down(db: Kysely<unknown>): Promise<void> {
  await sql`
    ALTER TABLE users
      DROP COLUMN IF EXISTS family_name,
      DROP COLUMN IF EXISTS given_name
  `.execute(db);
}
