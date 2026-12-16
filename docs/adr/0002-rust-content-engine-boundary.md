# ADR-0002: TypeScript + Rust 2 言語体制と Content Engine の Rust 独立分離

- Status: accepted
- Date (JST): 2026-12-16
- Decision owner / reviewer: PO / Architecture Review
- Project / profile / affected components: `Files` / `services/content-engine`（新設予定）、`apps/api`（`zip-builder.ts`, `ooxml-text-extractor.ts`, `dlp-scanner.ts`）、将来 `apps/sync-client`
- Related standard IDs / acceptance IDs: `ARC-02`, `SEC-10`, `SEC-12`, `OPS-01`, `ENG-02` / `AC-02`, `AC-15`, `AC-16`, `AC-18`, `AC-29`
- Related ADRs / Issues / commits: [ADR-0001](0001-enterprise-oltp-control-plane.md), [ADR-0003](0003-composable-tools-adoption.md)

## Context

現行 `apps/api` には、CPU 負荷・メモリ消費・セキュリティ境界（DoS / Zip Bomb / ReDoS / バイナリ解析）の観点で TypeScript（特に Workers ランタイム）に不向きな処理が内包されている：

1. **ZIP 生成（[apps/api/src/services/zip-builder.ts](../../apps/api/src/services/zip-builder.ts)）**: 無圧縮 STORE モード固定・100MiB 上限・100 ファイル上限。
2. **OOXML テキスト抽出（[apps/api/src/services/ooxml-text-extractor.ts](../../apps/api/src/services/ooxml-text-extractor.ts)）**: 5MiB ZIP 上限、PDF や大規模オフィス文書への拡張が困難。
3. **DLP / PII スキャン（[apps/api/src/services/dlp-scanner.ts](../../apps/api/src/services/dlp-scanner.ts)）**: 先頭 16KB 制限、JS 正規表現ベースのため複雑なカスタムパターンや大容量ファイルでの ReDoS リスク・タイムアウト制御が弱い。
4. **将来の同期クライアント（Box Drive 相当）**: [apps/api/src/routes/sync.ts](../../apps/api/src/routes/sync.ts) と連携するローカル常駐同期エージェント・高速転送 CLI には低メモリなネイティブバイナリが求められる。

一方、Control Plane（HTTP/MCP/Use Case/認可/PG）と Web UI（Next.js + Web Components）は TypeScript エコシステムおよび自作 4 ツールとの親和性が圧倒的に高く、全面 Rust 化は費用対効果が見合わない。

## Alternatives

| 選択肢 | 利用価値 | 実装 / 保守 / 移行費用 | 安全性・運用 | 制約 |
|---|---|---|---|---|
| TypeScript 単独継続 | 言語統一・単一ビルド | 低（既存維持） | 大容量 ZIP/PDF/DLP でイベントループ閉塞・メモリ高騰・ReDoS 対策負荷 | ネイティブ同期クライアントに不適 |
| TypeScript + Rust + Go（3 言語） | プロキシ用途で Go の開発速度を活用可能 | ビルド・CI・脆弱性管理・依存監査が 3 言語分に増加 | 言語間の契約・運用手順が分散 | 実験規模に対して保守コスト過剰 |
| **TypeScript + Rust（2 言語・採用）** | Control/UI は TS、重いバイナリ/DLP/将来の Sync/Data Proxy も Rust に集約 | 中（Cargo workspace 1 系統の追加のみ） | メモリ安全、線形時間 `regex` による ReDoS 根絶、厳格な上限・ストリーミング・ネイティブ配布を両立 | TS ↔ Rust 間の版管理された HTTP/UDS 契約と SBOM 管理が必要 |

## Decision

1. **2 言語体制の固定**: `Files` の開発言語は **TypeScript (ESM)** と **Rust** のみに限定する。Go その他の第 3 言語は、明確な代替不能要件が示された独立 ADR なしに導入しない。
2. **Rust `files-content-engine` の独立分離（Phase 1）**:
   - 配置予定: `services/content-engine`（Cargo workspace）。
   - 責務: ストリーミング ZIP 生成（DEFLATE 圧縮・Zip-Slip/Zip-Bomb 防御）、OOXML / PDF 等テキスト抽出、決定論的 DLP スキャン（Rust `regex` 等による線形時間保証）、および将来のハッシュ計算・サムネイル生成。
   - **非責務（ARC-01 / SEC-03 / SEC-10）**: `files-content-engine` は認証・ユーザー認可・テナント境界の正本を持たない。Control Plane（TS PEP）から **事前認可済みコンテキストと検査プロファイル（`not-required | advisory | required`）** を受け取って処理を実行する。
3. **検査プロファイルと失敗時挙動（`SEC-10` / `SEC-12` / `OPS-01`）**:
   - `required` 指定時はエラー・タイムアウト・未対応形式・サイズ/ネスト上限超過のいずれでも **検査済み bytes を返さず失敗（fail-closed / 配送 0）** とし、`advisory` への自動格下げを禁止する。
   - 検査・変換後の応答には不変ハッシュ（SHA-256）と検査ルール名/件数のみのエビデンスを付与し、**生 PII 原文は出力・ログに含めない**。
4. **将来の拡張**: Phase 4 のデスクトップ同期クライアント / 高速 CLI（`files-sync`）および必要時の Data Plane Gateway も同じ Rust ツールチェーンで構築する。

## Evidence

- **確認済み事実**:
  - ローカル環境に `rustc 1.97.1` / `cargo 1.97.1` がインストール済みで即座に構築・検証可能。
  - 現行 TS 実装の上限・挙動は [zip-builder.ts](../../apps/api/src/services/zip-builder.ts)、[ooxml-text-extractor.ts](../../apps/api/src/services/ooxml-text-extractor.ts)、[dlp-scanner.ts](../../apps/api/src/services/dlp-scanner.ts) で確認済み。
- **未確認・Phase 1 で検証**:
  - 選定 Rust クレート（HTTP サーバー、ZIP/DEFLATE、PDF 抽出、`regex`）の確定バージョン・ライセンス・`cargo audit`・メモリ/スループットベンチマーク（TS 版との比較実測）。

## Consequences

- **信頼境界**: TS Control Plane ↔ Rust Content Engine 間はローカルループバック / Unix Domain Socket / 内部認証付き HTTP とし、外部から Rust エンジンを直接叩ける迂回経路を作らない（`SEC-14`）。
- **障害隔離（`OPS-01`）**: Content Engine 停止時は `required` DLP 経路や ZIP/テキスト抽出のみが停止し、通常のフォルダ閲覧・権限管理・メタデータ操作（Control Plane）は継続する。
- **依存・保守**: `Cargo.lock` の固定、ライセンス確認、`cargo clippy -- -D warnings`、および契約 JSON Schema の互換テストを CI に組み込む必要がある（`ENG-02` / `ENG-03`）。

## Acceptance / Re-evaluation

- **受入条件（Phase 1 Gate）**:
  1. Zip-Slip・Zip Bomb・不正 UTF-8・未対応形式・サイズ超過・ReDoS 擬似入力に対する負の試験が `PASS` すること（`AC-18`）。
  2. `required` モードでのタイムアウト / エンジン停止時に配送 0 でブロックされ、`advisory` へ格下げされないこと（`AC-16`）。
  3. 現行 TS 実装と同一入力セットで性能（処理時間・ピークメモリ）を比較記録し、実測条件と限界を明記すること（`AC-41`）。
- **再評価トリガー**: Control Plane を再度 Workers 単体（外部コンテナなし）へ戻す必要が生じた場合、同一 Rust コアの `wasm32` ビルド可能性を再評価する。
