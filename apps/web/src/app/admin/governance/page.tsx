import { connection } from 'next/server';
import { AdminGovernancePageClient } from '@/components/admin/AdminGovernancePageClient';

export default async function AdminGovernancePage() {
  // Keep the CSP nonce and the rendered script tags in the same request.
  await connection();
  return <AdminGovernancePageClient />;
}
