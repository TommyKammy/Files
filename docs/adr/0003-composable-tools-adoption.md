# ADR-0003: 自作 4 ツール（TimelineKit / AccessKit / Nobita / Draflow）の採用境界

- Status: accepted
- Date (JST): 2026-12-16
- Decision owner / reviewer: PO / Architecture Review
- Project / profile / affected components: `Files` / `apps/api`, `apps/web`
- Related standard IDs / acceptance IDs: `ARC-01`, `ARC-05`, `ARC-08`, `SEC-01`, `SEC-06`, `SEC-07`, `SEC-08`, `OBS-01`, `UI-01`, `UI-02` / `AC-03`, `AC-11`, `AC-12`, `AC-15`, `AC-26`, `AC-34`, `AC-35`, `AC-36`
- Related ADRs / Issues / commits: [ADR-0001](0001-enterprise-oltp-control-plane.md), [ADR-0002](0002-rust-content-engine-boundary.md)

## Context

PO より、`TommyKammy` 製の 4 ツール（`TimelineKit` / `AccessKit` / `Nobita` / `Draflow`）を Composable Architecture Standard v0.1 に沿って `Files` へ組み込む方針の検討・採用判断が求められた。標準（`01_Standard.md` / `04_Identity_Authorization_DLP.md` / `06_Application_Integration.md`）は各ツールの公開契約を維持しつつ、ホスト（`Files`）がデータの正本と最終認可を所有することを義務付けている。

現行 `Files` の調査により以下が判明している：
- [apps/api/src/routes/comments.ts](../../apps/api/src/routes/comments.ts#L422-L449) が `/activity` エンドポイントで `audit_logs` テーブルを直接照会しており、標準 `OBS-01`（監査台帳と利用者 Timeline の分離）に反している。
- [apps/api/src/services/authorization.ts](../../apps/api/src/services/authorization.ts) は Closure Table × 継承モード × 非全順序 8 ロール Capability × `path` トラバース可視性という階層 ACL モデルを採用しており、`AccessKit` 現行 `strict/1` + `provider-casl` の前提（平坦 scalar 属性照合）と意味論が異なる。

## Alternatives

| 対象 | 選択肢 A（全面置換 / 独自再実装） | 選択肢 B（採用: 標準準拠の境界付き組み込み） |
|---|---|---|
| **TimelineKit** | 現行コメント/アクティビティ UI を自作継続 | `@timelinekit/core` + `<timeline-kit>` を組み込み、`audit_logs` 直結を廃止してホスト投影 + `accessVersion` + 永続 `submissionId` 冪等性を実装 |
| **AccessKit** | フォルダ階層 Closure Table ACL まで無理に CASL へ置換 | **部分適用 + AND 合成**: フォルダ階層 ACL は `Files` 既存モデルを維持し、`AccessKit` は「平坦管理リソース認可」「`protector-json`（許可リスト投影・確定 bytes）」「`enforcement`（epoch/version 最終チェック）」として適用 |
| **Nobita** | WOPI/Collabora のみ、または新規リッチエディタ自作 | `<nobita-editor>` を `Files Notes`（Box Notes 相当の軽量ネイティブ文書）として採用。`.docx/.xlsx/.pptx` は引き続き Collabora/WOPI が担当 |
| **Draflow** | 単発 `tasks.ts` のハードコード延長 | ガバナンス自動化（イベント/ルール評価/承認待機）に採用。ただし業務 commit・最終認可はホスト Use Case が実行し、汎用 Job Queue（`pg-boss`）とは分離 |

## Decision

4 ツールすべてを **選択肢 B（標準に定められた責務境界を守った段階的組み込み）** で採用する。

1. **TimelineKit（Phase 2 最優先）**:
   - ファイル/フォルダのコメント・活動・承認履歴パネルに `<timeline-kit>` と `@timelinekit/core/controller` を採用する。
   - `audit_logs` の直接クエリを廃止し、利用者向け活動投影テーブル（または専用投影クエリ）と opaque cursor、`accessVersion`、同一 `submissionId` 照会による冪等性制御をホスト側に実装する（`OBS-01` / `UI-01`）。
2. **AccessKit（Phase 2・部分適用）**:
   - **禁止事項**: フォルダ継承・Closure Table・`path` トラバース可視性を `provider-casl` に押し込まない（`04_Identity_Authorization_DLP.md` §3.1 準拠）。
   - **適用範囲**:
     1. テナント平坦リソース（ガバナンスポリシー、DLP ルール、監査閲覧設定、API トークン、メタデータテンプレート等）の判定
     2. `@accesskit/protector-json` + `@accesskit/enforcement` による読み取り DTO 許可リスト投影・確定 bytes 配送・書き込み検証・権限 epoch 変化時の再読込/破棄（`createOwner`）
     3. フォルダ ACL 判定と `AccessKit` 判定は **AND 合成**（いずれも Allow のみ許可）とする。
3. **Nobita（Phase 3）**:
   - `Files Notes`（`.nobita.json` 形式）として組み込み、ブラウザ完結の軽量ドキュメント・議事録体験を提供する。
   - 文書 ID・フォルダ所属・ACL・版・ソフト削除・添付アップロード認可は `Files` ホストが所有する（`06_Application_Integration.md` §3）。
4. **Draflow（Phase 3）**:
   - ファイルアップロード・分類変更・共有申請をトリガーとする自動化ルール（`@draflow/rules`）・承認待機（Human Task）・フロー可視化に採用する。
   - `Draflow` の承認記録だけで業務状態（ファイル移動・外部共有開放等）を完了とみなさず、対象版・主体・operation ID を検証した上で `Files` ホスト Use Case が原子的に業務 commit する（`06_Application_Integration.md` §4）。

## Evidence

- **確認済み事実**:
  - 4 ツールの README / 基本契約（ローカル `/Users/tsinfra/Dev/{Draflow,TimelineKit,Nobita}` および `TommyKammy/AccessKit` GitHub README）から、いずれもゼロ/最小依存の ESM・Web Components / Pure Core 設計であることを確認済み。
  - `Files` 側の `comments.ts` `/activity` における `audit_logs` 直接参照、および `authorization.ts` の 8-role capability + `path` トラバース構造を確認済み。
- **未確認事項（各 Phase 着手時に必須確認）**:
  - 4 ツール最新 HEAD の実際の `pnpm pack` tarball を `Files` へインストールした consumer ビルド/型検査/CSP（`default-src 'self'`）互換性（`AC-03` / `AC-40`）。
  - `Draflow` の Rules / Approval / State 機能の最新実装完了度（未完成機能は必須依存にしない / `ARC-08`）。
  - `AccessKit` の PG/Kysely adapter（I3-01）の完成度と `Files` への適合性。

## Consequences

- **UI 統一性**: `TimelineKit` / `Nobita` / `Draflow` の Shadow DOM テーマ変数を [DESIGN.md](../../DESIGN.md) の Linear 風ライトトークン（`--bg`, `--surface`, `--accent: #5e6ad2` 等）にマップする薄いテーマアダプタが必要。
- **契約維持**: 4 ツールの Web Components / Vanilla 公開 API を維持し、`Files` 側の都合で安易に Fork しない（`ARC-05` / `UI-02`）。

## Acceptance / Re-evaluation

- **受入条件**:
  - Phase 2: `TimelineKit` で `viewer/scope/accessVersion` 変更時の旧 draft・旧一覧破棄試験（`AC-34`）および `audit_logs` 分離確認（`AC-26`）が `PASS`。`AccessKit` 経路で全否定ケース負の試験（`AC-05`, `AC-11`, `AC-12`）が `PASS`。
  - Phase 3: `Nobita` で保存失敗/競合/権限変更・XSS 無害化試験（`AC-35`）が `PASS`。`Draflow` で承認束縛・取消競合・定義版固定試験（`AC-36`）が `PASS`。
- **再評価トリガー**: いずれかのツールで `Files` の必須セキュリティ要件（CSP・IME・PG 互換）を満たせない重大ギャップが実証された場合、独立 ADR で代替を評価する。
