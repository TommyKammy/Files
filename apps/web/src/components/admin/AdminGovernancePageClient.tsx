'use client';

import { ArrowLeft, Loader2, ShieldAlert } from 'lucide-react';
import Link from 'next/link';
import { useEffect, useRef, useState } from 'react';
import { AppShellRail } from '@/components/AppShellRail';
import { AdminExternalShareExpirySection } from '@/components/admin/AdminExternalShareExpirySection';
import { AdminGovernanceApprovalsSection } from '@/components/admin/AdminGovernanceApprovalsSection';
import {
  ApiClientError,
  fetchCurrentUser,
  registerAuthPurgeHook,
} from '@/lib/files-api';
import type { AuthUser } from '@/types/files';

export function AdminGovernancePageClient() {
  const [user, setUser] = useState<AuthUser | null>(null);
  const [authChecked, setAuthChecked] = useState(false);
  const [accessRevoked, setAccessRevoked] = useState(false);
  const recheckInFlightRef = useRef(false);
  const userRef = useRef<AuthUser | null>(null);
  userRef.current = user;

  useEffect(() => {
    return registerAuthPurgeHook(() => {
      setUser(null);
      setAccessRevoked(false);
    });
  }, []);

  useEffect(() => {
    let cancelled = false;
    fetchCurrentUser()
      .then((res) => {
        if (!cancelled) setUser(res.user);
      })
      .catch((err) => {
        if (cancelled) return;
        if (err instanceof ApiClientError && err.status === 401) {
          setUser(null);
        } else {
          setUser(null);
        }
      })
      .finally(() => {
        if (!cancelled) setAuthChecked(true);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  // Re-verify session and admin role passively when tab regains focus/visibility.
  useEffect(() => {
    if (!user) return;
    let cancelled = false;
    const recheck = () => {
      if (
        cancelled ||
        !userRef.current ||
        recheckInFlightRef.current ||
        document.visibilityState === 'hidden'
      ) {
        return;
      }
      recheckInFlightRef.current = true;
      fetchCurrentUser()
        .then((res) => {
          if (cancelled) return;
          const next = res.user;
          if (
            next.userType === 'guest' ||
            (next.role !== 'sys_admin' && next.role !== 'sec_admin')
          ) {
            setUser(next);
            setAccessRevoked(true);
            return;
          }
          setAccessRevoked(false);
          setUser((prev) =>
            prev &&
            prev.id === next.id &&
            prev.tenantId === next.tenantId &&
            prev.role === next.role &&
            prev.userType === next.userType
              ? prev
              : next
          );
        })
        .catch((err) => {
          if (cancelled) return;
          if (err instanceof ApiClientError && err.status === 401) {
            setUser(null);
            setAccessRevoked(false);
          } else if (err instanceof ApiClientError && err.status === 403) {
            setAccessRevoked(true);
          }
        })
        .finally(() => {
          recheckInFlightRef.current = false;
        });
    };
    window.addEventListener('focus', recheck);
    document.addEventListener('visibilitychange', recheck);
    return () => {
      cancelled = true;
      window.removeEventListener('focus', recheck);
      document.removeEventListener('visibilitychange', recheck);
    };
  }, [user]);

  if (!authChecked) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#efeff1] text-sm text-[#55565a]">
        <Loader2 className="mr-2 h-4 w-4 animate-spin text-[#5e6ad2]" />
        認証状態を確認中...
      </div>
    );
  }

  if (!user) {
    return (
      <div className="flex min-h-screen flex-col items-center justify-center gap-4 bg-[#efeff1] p-6 text-center">
        <ShieldAlert className="h-9 w-9 text-[#5e6ad2]" aria-hidden="true" />
        <div className="space-y-1">
          <h1 className="text-base font-semibold text-[#111214]">
            サインインが必要です
          </h1>
          <p className="text-xs text-[#55565a]">
            ガバナンス承認キューを表示するには管理者アカウントでサインインしてください。
          </p>
        </div>
        <Link
          href="/workspace"
          className="inline-flex h-9 items-center gap-1.5 rounded-lg bg-[#5e6ad2] px-4 text-xs font-medium text-white hover:bg-[#4f5ac2]"
        >
          ワークスペースへ移動
        </Link>
      </div>
    );
  }

  const isGovernanceAdmin =
    !accessRevoked &&
    user.userType !== 'guest' &&
    (user.role === 'sys_admin' || user.role === 'sec_admin');

  if (!isGovernanceAdmin) {
    return (
      <div
        data-testid="governance-access-denied"
        className="flex min-h-screen flex-col items-center justify-center gap-4 bg-[#efeff1] p-6 text-center"
      >
        <ShieldAlert className="h-9 w-9 text-amber-600" aria-hidden="true" />
        <div className="space-y-1">
          <h1 className="text-base font-semibold text-[#111214]">
            この画面を表示する権限がありません
          </h1>
          <p className="max-w-md text-xs text-[#55565a]">
            Draflow ガバナンス承認キューおよびルール・ワークフロー管理は
            sys_admin または sec_admin 専用です。
          </p>
        </div>
        <Link
          href="/workspace"
          className="inline-flex h-9 items-center gap-1.5 rounded-lg border border-[#d7d7dc] bg-white px-4 text-xs font-medium text-[#111214] hover:bg-[#f2f2f4]"
        >
          <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
          ワークスペースへ戻る
        </Link>
      </div>
    );
  }

  return (
    <div className="flex min-h-screen bg-[#efeff1] text-slate-900">
      <AppShellRail user={user} activeView="admin" />
      <main className="mb-2 mr-2 mt-2 min-w-0 flex-1 space-y-4 rounded-2xl border border-[#e7e7ea] bg-[#f9f9fa] px-5 py-4 lg:px-7">
        <header className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h1 className="text-[1rem] font-semibold tracking-[-0.01em] text-[#111214]">
              ガバナンス承認・ワークフロー
            </h1>
            <p className="text-[0.6875rem] text-[#55565a]">
              Enterprise OLTP（PostgreSQL FORCE RLS）上の承認キュー・ルール・ワークフローを管理します。
            </p>
          </div>
          <Link
            href="/workspace"
            className="inline-flex h-8 items-center gap-1.5 rounded-md border border-[#d7d7dc] bg-white px-3 text-xs font-medium text-[#111214] hover:bg-[#f2f2f4]"
          >
            <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
            ワークスペースへ戻る
          </Link>
        </header>

        <AdminGovernanceApprovalsSection
          user={user}
          onAuthRevoked={(reason) => {
            if (reason === 'unauthenticated') {
              setUser(null);
            } else {
              setAccessRevoked(true);
            }
          }}
        />

        <AdminExternalShareExpirySection
          key={`${user.tenantId}:${user.id}:${user.role}:${user.userType}`}
          user={user}
          onAuthRevoked={(reason) => {
            if (reason === 'unauthenticated') {
              setUser(null);
            } else {
              setAccessRevoked(true);
            }
          }}
        />
      </main>
    </div>
  );
}
