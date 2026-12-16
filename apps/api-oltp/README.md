# `@files/api-oltp` — Enterprise OLTP Control Plane Foundation (Phase 2 Issue 2.1)

[ADR-0001](../../docs/adr/0001-enterprise-oltp-control-plane.md) および Composable Architecture Standard v0.1 に基づく、**Node.js LTS + TypeScript ESM + Hono + PostgreSQL + Kysely + `pg-boss` / Outbox + Closure Table 8-role 認可** の OLTP 基盤パッケージです。

既存のエッジ実装（`apps/api` / Cloudflare Workers + D1）とは共存しつつ独立稼働し、実 PostgreSQL 上で DB 境界・RLS・トランザクション原子性・Outbox 配送保証・認可同値性を実証します。

## 主な責務と境界（`ARC-01` / `DAT-01`〜`DAT-04` / `SEC-06`）

- **ロール分離（`DAT-02` / `AC-21`）**:
  - スキーマ owner / マイグレータ（`runOltpMigrations` + `pg_advisory_lock` + `pgboss` スキーマ構築）と、アプリ実行用非スーパーユーザーロール（`provisionAppRuntimeRole`: `NOSUPERUSER NOBYPASSRLS`、テーブル非所有、DML のみ）を分離。
  - 全テナントテーブルに `ENABLE ROW LEVEL SECURITY` ＋ **`FORCE ROW LEVEL SECURITY`** を適用し、`withTenantTransaction` が発行するトランザクションローカルな `set_config('app.tenant_id', $1, true)` なしでは参照も書き込みも拒否（コネクションプール再利用時の文脈漏洩を構造的に防止）。
- **Closure Table + 非全順序 8 ロール認可（`AC-09`）**:
  - `src/domain/capabilities.ts` の `ROLE_CAPABILITIES` を唯一の正本とし、単体判定 `resolveTargetAccess` と一覧/検索/Keyset/`COUNT`/`LIMIT`（`listAuthorizedFolders` / `listAndSearchAuthorizedFiles`）が同一述語を共有。
- **原子的 Outbox & `pg-boss`（`AC-22` / `AC-24`）**:
  - 業務データ・`folder_closures`・`audit_logs`・`outbox_events`・`operation_idempotency`・`pgboss` ジョブ投入を同一 PostgreSQL トランザクション内で確定（`kyselyTxAsBossDb`）。
  - `claimOutboxEvent`（`FOR UPDATE SKIP LOCKED`）+ フェンシング `lease_token` による stale worker 拒否、期限切れリース回収、DLQ (`dead_letter`) と監査付き Redrive を提供。

## 検証コマンド

```bash
# 型検査・ビルド・純 TS 単体テスト
pnpm --filter @files/api-oltp typecheck
pnpm --filter @files/api-oltp build
pnpm --filter @files/api-oltp test

# Colima / Docker 上の隔離 postgres:18-alpine コンテナを用いた実 DB 統合試験
pnpm --filter @files/api-oltp test:pg:docker

# 既存の接続先 URL を明示して実行する場合
OLTP_PG_ADMIN_URL="postgres://postgres:postgres@127.0.0.1:5432/files_oltp_test" \
  pnpm --filter @files/api-oltp test:pg
```

## 環境変数（本番 / ローカルサーバ起動時）

| 変数名 | 既定値 | 説明 |
|---|---|---|
| `OLTP_DATABASE_URL` | **必須** | 非スーパーユーザー・`NOBYPASSRLS` ロールの PostgreSQL 接続文字列 |
| `OLTP_HOST` | `127.0.0.1` | バインドアドレス |
| `OLTP_PORT` | `8791` | 待受ポート |
| `OLTP_ALLOW_NON_LOOPBACK` | `false` | `true` 指定時のみ非ループバックアドレスを許可 |
| `OLTP_OUTBOX_WORKER_ENABLED` | `true` | `false` で組み込み `pg-boss` Outbox ワーカーを停止 |

## 直接依存ライブラリ記録（`ENG-02` / `AC-39`）

| パッケージ | バージョン | ライセンス | 用途 |
|---|---|---|---|
| `hono` | `^4.13.18` | `MIT` | HTTP ルーティング・ミドルウェア |
| `@hono/node-server` | `2.1.13` | `MIT` | Node.js LTS HTTP サーバーアダプタ |
| `kysely` | `0.29.9` | `MIT` | 型安全 SQL クエリビルダー・マイグレーション |
| `pg` | `8.23.1` | `MIT` | PostgreSQL ドライバ・コネクションプール |
| `pg-boss` | `12.42.1` | `MIT` | PostgreSQL ベースのトランザクショナルジョブキュー |
