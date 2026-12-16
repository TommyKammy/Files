# files-content-engine

`Files` の重いバイナリ・コンテンツ処理（ZIP 生成、OOXML/PDF テキスト抽出、線形時間 DLP スキャン）を担う Rust サービス（[ADR-0002](../../docs/adr/0002-rust-content-engine-boundary.md)）。

## 責務と非責務（ARC-01 / SEC-10）

- **責務**:
  - バージョン管理された HTTP / Unix Domain Socket（UDS）内部契約（`v1`）
  - 厳格なリクエスト境界（クローズド DTO、`Content-Type` 検証、ボディサイズ上限、同時実行数上限、リクエストタイムアウト、定数時間 Bearer 認証）
  - `not-required | advisory | required` 検査プロファイル境界（`required` は fail-closed、自動格下げ禁止）
  - （Issue 1.2 以降）ストリーミング ZIP 生成（DEFLATE）、OOXML/PDF 抽出、ReDoS ゼロ DLP スキャン
- **非責務**:
  - ユーザー認証・セッション管理・フォルダ ACL・テナント権限の解決は行わない（Control Plane 側の PEP が事前認可した要求のみ受け付ける）。
  - 外部クライアントへ直接公開しない（既定は loopback TCP または `0600` UDS）。

## クレート構成（ARC-03）

- `crates/contracts` (`files-content-engine-contracts`): 純粋契約 DTO・バリデーション・サニタイズ。HTTP / Tokio / I/O 依存ゼロ。
- `crates/server` (`files-content-engine-server` / バイナリ `files-content-engine`): Axum ベースの HTTP / UDS サーバー。
- `contracts/v1/*.schema.json`: Draft 2020-12 JSON Schema 定義。

## エンドポイント（Issue 1.1 スケルトン）

| Method & Path | 認証 | 現行動作 |
|---|---|---|
| `GET /health` | 不要 | `200 OK`（`schemaVersion`, `capabilities: { zip: false, extract: false, dlp: false }`, `limits`） |
| `POST /v1/zip` | Bearer 必須 | 閉じた JSON 検証後 `501 NOT_IMPLEMENTED`（Issue 1.2 で実装予定） |
| `POST /v1/extract` | Bearer 必須 | 閉じた JSON 検証後 `501 NOT_IMPLEMENTED`（Issue 1.3 で実装予定） |
| `POST /v1/dlp/scan` | Bearer 必須 | 閉じた JSON 検証後 `501 NOT_IMPLEMENTED`（fail-closed、Issue 1.3 で実装予定） |

## 環境変数

| 変数 | 既定値 | 説明 |
|---|---|---|
| `CONTENT_ENGINE_INTERNAL_TOKEN` | **必須**（32 bytes 以上） | `/v1/*` 用内部 Bearer トークン（制御文字禁止） |
| `CONTENT_ENGINE_SOCKET_PATH` | 未設定 | 設定時は Unix Domain Socket（`0600`）で待ち受け |
| `CONTENT_ENGINE_BIND_ADDR` | `127.0.0.1:8790` | `SOCKET_PATH` 未設定時の TCP バインド先 |
| `CONTENT_ENGINE_ALLOW_NON_LOOPBACK` | `false` | 非 loopback TCP 許可フラグ（明示的設定なしは起動拒否） |
| `CONTENT_ENGINE_MAX_BODY_BYTES` | `10485760` (10 MiB) | 最大リクエストボディ（上限 128 MiB） |
| `CONTENT_ENGINE_REQUEST_TIMEOUT_MS` | `15000` | リクエストタイムアウト（`100`〜`300000` ms） |
| `CONTENT_ENGINE_MAX_CONCURRENCY` | `32` | 同時実行上限（`1`〜`1024`、超過時は `503 SERVICE_BUSY`） |

## ローカル実行・検証

```bash
cargo fmt --manifest-path services/content-engine/Cargo.toml --all -- --check
cargo clippy --manifest-path services/content-engine/Cargo.toml --workspace --all-targets -- -D warnings
cargo test --manifest-path services/content-engine/Cargo.toml --workspace --locked
node services/content-engine/scripts/verify-contracts.mjs
node services/content-engine/scripts/generate-sbom.mjs --check
```

ルートからも `pnpm rust:fmt:check` / `pnpm rust:clippy` / `pnpm rust:test` / `pnpm rust:contracts:check` / `pnpm rust:sbom:check` で実行できる。

## SBOM（CycloneDX 1.5）

推移的依存を含むロック済みクレート一覧は [sbom.cdx.json](sbom.cdx.json) として生成・保持し、CI で差分検証・アーティファクト保存を行う。`Cargo.lock` 更新時は `node services/content-engine/scripts/generate-sbom.mjs --write` で再生成する。

## 直接依存クレート・ライセンス記録（`ENG-02`、`cargo metadata` 実測）

### `files-content-engine-contracts`
| クレート | 解決版 | ライセンス | 用途 |
|---|---|---|---|
| `serde` | `1.0.230` | `MIT OR Apache-2.0` | シリアライズ / `deny_unknown_fields` |
| `serde_json` | `1.0.157` | `MIT OR Apache-2.0` | JSON 契約テスト |
| `thiserror` | `2.0.21` | `MIT OR Apache-2.0` | バリデーションエラー型 |

### `files-content-engine-server`
| クレート | 解決版 | ライセンス | 用途 |
|---|---|---|---|
| `axum` | `0.8.9` | `MIT` | HTTP ルーティング / HTTP/1.1 サーバー |
| `subtle` | `2.6.1` | `BSD-3-Clause` | 定数時間 Bearer トークン比較 |
| `thiserror` | `2.0.21` | `MIT OR Apache-2.0` | 設定エラー型 |
| `tokio` | `1.54.2` | `MIT` | 非同期ランタイム / TCP・UDS / シグナル |
| `tower` | `0.5.3` | `MIT` | ミドルウェア / `oneshot` 試験 |
| `tower-http` | `0.6.11` | `MIT` | HTTP 境界補助 |
| `tracing` | `0.1.45` | `MIT` | 構造化ログ |
| `tracing-subscriber` | `0.3.24` | `MIT` | JSON ロガー / env filter |
| `http-body-util` (dev) | `0.1.5` | `MIT` | 統合テストでのボディ収集 |
| `tempfile` (dev) | `3.27.0` | `MIT OR Apache-2.0` | 一時 UDS ソケット試験 |
