# ADR-0001: Control Plane の Enterprise OLTP（Node.js LTS + PostgreSQL + Kysely）への転換

- Status: accepted
- Date (JST): 2026-12-16
- Decision owner / reviewer: PO / Architecture Review
- Project / profile / affected components: `Files` / `Enterprise OLTP`（目標）← `Edge`（現行 `apps/api`, `apps/web`）
- Related standard IDs / acceptance IDs: `DAT-01`, `DAT-02`, `DAT-03`, `DAT-06`, `ARC-01`, `ARC-02`, `ARC-06` / `AC-01`, `AC-02`, `AC-20`, `AC-21`, `AC-22`
- Related ADRs / Issues / commits: Baseline `ff4794f`, [ADR-0002](0002-rust-content-engine-boundary.md), [ADR-0003](0003-composable-tools-adoption.md)

## Context

現行の `Files` Control Plane（`apps/api`）は Cloudflare Workers + D1（SQLite 方言）+ Durable Objects + Queues 前提で構築されている（[apps/api/wrangler.jsonc](../../apps/api/wrangler.jsonc)）。これにより以下の制約・標準ギャップが生じている。

1. **Workers 実行上限との摩擦**: Free 枠 CPU 10ms 制限を意識した `max_batch_size: 2` 抑制（`wrangler.jsonc` L74-L75）、128MB メモリ制約、ネイティブ Rust プロセスとの直接連携不可。
2. **標準との整合**: Composable Architecture Standard v0.1（`DAT-01` / `03_Deployment_and_Stack.md` §3）は `Enterprise OLTP`（Node.js LTS + PostgreSQL + Kysely）を第一標準とし、`Cloudflare Workers + D1` は用途限定の Edge プロファイルとしている。
3. **周辺エコシステム**: `AccessKit` の PG/Kysely + RLS アダプタ、`pg-boss` による transactional enqueue、`Retraced`、`OpenTelemetry` がいずれも Node.js LTS + PostgreSQL を基準としている。

一方、`Files` は実験的プロジェクトであり、PO は手戻りコストよりも標準準拠と実験・拡張の自由度を優先する方針を承認した。

## Alternatives

| 選択肢 | 利用価値 | 実装 / 保守 / 移行費用 | 安全性・運用 | 制約 |
|---|---|---|---|---|
| 現行維持（Workers + D1 Edge 継続） | 既存 36 SQL マイグレーションと DO/Queues をそのまま利用可能 | 移行費用 0。ただし将来機能ごとに Wasm/外部プロキシの回避実装が増加 | D1 単一 writer / Workers CPU・メモリ上限がボトルネックになりやすい | `pg-boss` / PG RLS / `Retraced` 直結や Rust エンジンとの高速連携が困難 |
| **Node.js LTS + PostgreSQL + Kysely（採用）** | 標準 `DAT-01` 第一標準に一致。Rust サービス連携・`AccessKit`・`pg-boss`・`Retraced` を素直に統合可 | D1 SQL（`datetime('now')` 等 36 マイグレーション）の PG 移植と DO（`TenantSyncHub` / `FileLockHub`）の代替実装が必要 | 行ロック・厳格なトランザクション・RLS 追加防御・PITR によりエンタープライズ適合性が高い | 本番・開発環境に PostgreSQL コンテナ/マネージド DB が必須 |
| Workers + 外部 PG（Hyperdrive 等） | Workers 境界を維持しつつ DB だけ PG 化 | 接続プーリング・トランザクション・Workers 制限の二重苦 | Edge ランタイムでの Kysely / Node 前提ライブラリ互換が限定的 | `pg-boss` 常駐 Worker や `TimelineKit`/`AccessKit` の実 Node 検証対象から外れる |

## Decision

- `Files` Control Plane の主軸プロファイルを **Enterprise OLTP（Node.js LTS + TypeScript ESM + Hono + PostgreSQL + Kysely + S3 互換 / R2 + `pg-boss` / Outbox）** へ段階移行する。
- **非目標 / 共存原則**:
  - Phase 0〜Phase 1 の間、既存の `apps/api`（Workers + D1）および `apps/web` の動作中コードは破壊せず保持する。
  - DB 移行と並行して `route -> Use Case -> Repository` の責務分離（`ARC-01` / `ARC-03`）を行い、Hono ルーティングとドメインロジックを分離する。
  - SQLite/D1 固有の方言（例: `datetime('now')`）や Closure Table クエリは、PostgreSQL 移行時に Kysely の実 PG 検証（`DAT-02` / `AC-20`）で等価性を確認する。

## Evidence

- **確認済み事実**:
  - 現行 `apps/api/package.json` は `hono ^4.13.18`、`wrangler ^4.162.0` を採用。Node.js LTS へ移行しても `hono` は `@hono/node-server` 等により同じルーティング層を流用可能（要 Phase 2 で導入・検証）。
  - 現行ローカル検証環境には Docker `28.4.0`（Colima `aarch64` 稼働中）が整備済みであり、隔離 PostgreSQL コンテナを用いた `AC-20` / `AC-21` 実 DB 検証が可能。
- **未確認・Phase 2 で検証**:
  - 既存 36 本の D1 マイグレーション（`apps/api/migrations/`）の PG DDL 変換方針（新規クリーンベースライン化 vs 段階変換）と、`TenantSyncHub` / `FileLockHub`（Durable Objects）の PG advisory lock / SSE / Redis 等の代替方式。

## Consequences

- **信頼境界・正本**: 業務データ・ACL・Outbox・ロック状態の正本が PostgreSQL に一本化され、業務更新と監査 Outbox / `pg-boss` enqueue を単一 DB トランザクション境界（`DAT-03`）で確定できるようになる。
- **移行・Rollback**: Phase 2 で Control Plane 移行を行うまでは既存 `apps/api` を維持するため、Phase 0/1 時点での影響はゼロ。移行時も機能単位または新 `apps/api-oltp`（あるいは段階的アダプタ切替）で旧環境への戻し経路を保つ。
- **残余リスク**: Cloudflare Durable Objects に依存していたリアルタイム同期・ファイルロック調停の再設計工数。

## Acceptance / Re-evaluation

- **受入条件**:
  - Phase 2 で隔離 PostgreSQL（実 DB）に対する Kysely マイグレーション、Closure Table 認可と単体認可の同値性試験（`AC-09`）、トランザクション原子性試験（`AC-22`）、`pg-boss` ワーカー障害試験（`AC-24`）がすべて `PASS` すること。
- **再評価トリガー**: Edge デプロイが不可避な独立要件が発生した場合のみ、`Edge` プロファイルの維持・縮退方針を再評価する。
