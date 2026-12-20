# Architecture Decision Records (ADR)

`Files` の構造・技術選定・信頼境界・自作ツール統合に関する設計判断を記録する。テンプレートは Composable Architecture Standard v0.1（`templates/ADR.md`）に準拠する。

| ADR | タイトル | 状態 | 日付 (JST) | 関連標準 / 受入 ID | 実装・検証証跡（`main: 4e5e043`） |
|---|---|---|---|---|---|
| [ADR-0001](0001-enterprise-oltp-control-plane.md) | Control Plane の Enterprise OLTP（Node.js LTS + PostgreSQL + Kysely）への転換 | accepted / implemented (`api-oltp` + Web BFF) | 2026-12-16（更新 2026-12-20） | `DAT-01..03`, `DAT-06`, `ARC-01`, `ARC-02` / `AC-01`, `AC-02`, `AC-20..22` | PR #12, #15, #16（PG + FORCE RLS + Outbox/`pg-boss` + `Retraced`/OTel）, PR #25（AI 送信ガード）, PR #26（OIDC/SCIM）, PR #27/#28（Web BFF 切替 + Chromium E2E 3/3） |
| [ADR-0002](0002-rust-content-engine-boundary.md) | TypeScript + Rust 2 言語体制と Content Engine の Rust 独立分離 | accepted / implemented | 2026-12-16（更新 2026-12-20） | `ARC-02`, `SEC-10`, `SEC-12`, `OPS-01` / `AC-02`, `AC-15`, `AC-16`, `AC-18`, `AC-19`, `AC-29` | PR #7〜#11（Content Engine 5 クレート）, PR #20〜#22（`data-plane-gateway` / `files-sync`）, PR #24（`files-object-store` SigV4・`objectKey` ストリーミング、計 8 クレート・144 テスト・SBOM 99 件） |
| [ADR-0003](0003-composable-tools-adoption.md) | 自作 4 ツール（TimelineKit / AccessKit / Nobita / Draflow）の採用境界 | accepted / implemented (API/PG) | 2026-12-16（更新 2026-12-20） | `ARC-05`, `ARC-08`, `SEC-01`, `SEC-07`, `SEC-08`, `OBS-01`, `UI-01`, `UI-02` / `AC-03`, `AC-11`, `AC-12`, `AC-15`, `AC-26`, `AC-34..36` | PR #13（TimelineKit）, #14/#16（AccessKit）, #17/#19（Nobita）, #18/#19（Draflow）, #22（追補）。`<timeline-kit>` / `<nobita-editor>` / Draflow UI の実ブラウザ E2E は Phase 5 残課題 |

## 運用ルール

- `Status` は `proposed / accepted / superseded / rejected` を明記する。
- 「実装済み」と「実環境で検証済み」を混同せず、`Evidence` セクションで明確に区別する。
- 標準の `SHOULD` と異なる選定を行う場合は、同等保証・残余リスク・再評価条件を必ず記述する。
