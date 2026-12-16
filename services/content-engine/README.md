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
- `crates/zip-engine` (`files-content-engine-zip`): 単一パス・ストリーミング PKZIP ビルダー（`STORE` / `DEFLATE`、Zip-Slip 防止、サイズ/エントリ上限、SHA-256 計算）。HTTP / Tokio 依存ゼロ。
- `crates/extractor` (`files-content-engine-extractor`): プレーンテキスト・OOXML（`.docx`/`.xlsx`/`.pptx`）・PDF（非暗号化、`/FlateDecode`・`BT/ET` テキスト演算子）の有界抽出、Zip Bomb / XML ネスト深さ防御。HTTP / Tokio 依存ゼロ。
- `crates/dlp-engine` (`files-content-engine-dlp`): 線形時間決定論的 DLP スキャナ（Luhn クレジットカード、Mod-11 マイナンバー、メール大量送信、`regex` 線形時間カスタムルール、生 PII 非返却）。HTTP / Tokio 依存ゼロ。
- `crates/server` (`files-content-engine-server` / バイナリ `files-content-engine`): Axum ベースの HTTP / UDS サーバー。
- `contracts/v1/*.schema.json`: Draft 2020-12 JSON Schema 定義。

## エンドポイント（Issue 1.3 時点）

| Method & Path | 認証 | 現行動作 |
|---|---|---|
| `GET /health` | 不要 | `200 OK`（`schemaVersion`, `capabilities: { zip: true, extract: true, dlp: true }`, `limits`） |
| `POST /v1/zip` | Bearer 必須 | `payloadBase64` 入力に対し `200 OK`（`application/zip`、`x-content-sha256` 封印ヘッダ付き）。`objectKey` 指定時は `501 NOT_IMPLEMENTED`（Issue 1.4 予定） |
| `POST /v1/extract` | Bearer 必須 | `payloadBase64` 入力（プレーンテキスト / `.docx` / `.xlsx` / `.pptx` / 非暗号化 PDF）に対し `200 OK`（`ExtractTextResponse`）。`objectKey` 指定時は `501 NOT_IMPLEMENTED`（Issue 1.4 予定） |
| `POST /v1/dlp/scan` | Bearer 必須 | `not-required | advisory | required` プロファイルと線形時間 DLP 評価を実行し `200 OK`（`DlpScanResponse`、生 PII 非含有）。`required` 上限超過・不正パターンは fail-closed（`413` / `400`） |

### 抽出・DLP の運用上限・非対応範囲（`ARC-08`）
- **テキスト抽出 (`ExtractLimits`)**: 最大入力 20 MiB、OOXML 最大エントリ数 500・単体展開 4 MiB・合計展開 16 MiB・圧縮比上限 100 倍（64 KiB 超で検査）・XML ネスト深さ 64、PDF 最大ストリーム数 256。暗号化 PDF（`/Encrypt`）および未対応バイナリ形式は `422 UNSUPPORTED_FORMAT` で fail-closed 拒否（カスタムフォント CMap 等の高度 PDF レイアウト復元は非対象）。
- **DLP (`DlpLimits`)**: 最大スキャン 1 MiB、カスタム正規表現コンパイル上限 256 KiB、ルールあたり最大 1,000 件、メール大量検出閾値 5 件（重複排除後）。`not-required` は検査を行わず `outcome: "uninspected"` を返却し、`required` は上限超過・不正正規表現でも自動格下げせずエラー返却する。

## 環境変数

| 変数 | 既定値 | 説明 |
|---|---|---|
| `CONTENT_ENGINE_INTERNAL_TOKEN` | **必須**（32 bytes 以上） | `/v1/*` 用内部 Bearer トークン（制御文字禁止） |
| `CONTENT_ENGINE_SOCKET_PATH` | 未設定 | 設定時は Unix Domain Socket（`0600`）で待ち受け |
| `CONTENT_ENGINE_BIND_ADDR` | `127.0.0.1:8790` | `SOCKET_PATH` 未設定時の TCP バインド先 |
| `CONTENT_ENGINE_ALLOW_NON_LOOPBACK` | `false` | 非 loopback TCP 許可フラグ（明示的設定なしは起動拒否） |
| `CONTENT_ENGINE_MAX_BODY_BYTES` | `150994944` (144 MiB) | 最大リクエストボディ（上限 160 MiB。`/v1/extract` は 32 MiB、`/v1/dlp/scan` は 4 MiB で追加制限） |
| `CONTENT_ENGINE_REQUEST_TIMEOUT_MS` | `15000` | リクエストタイムアウト（`100`〜`300000` ms） |
| `CONTENT_ENGINE_MAX_CONCURRENCY` | `32` | 同時実行上限（`1`〜`1024`、超過時は `503 SERVICE_BUSY`） |

## ローカル実行・検証

```bash
cargo fmt --manifest-path services/content-engine/Cargo.toml --all -- --check
cargo clippy --manifest-path services/content-engine/Cargo.toml --workspace --all-targets -- -D warnings
cargo test --manifest-path services/content-engine/Cargo.toml --workspace --locked
node services/content-engine/scripts/verify-contracts.mjs
node services/content-engine/scripts/generate-sbom.mjs --check
node services/content-engine/scripts/verify-adapter-e2e.mjs
```

ルートからも `pnpm rust:fmt:check` / `pnpm rust:clippy` / `pnpm rust:test` / `pnpm rust:contracts:check` / `pnpm rust:sbom:check` / `pnpm rust:adapter:e2e` で実行できる。

## Control Plane アダプタ接続（Issue 1.4）

`apps/api` 側の [content-engine-client.ts](../../apps/api/src/services/content-engine-client.ts) および [content-engine-zip.ts](../../apps/api/src/services/content-engine-zip.ts) が、`CONTENT_ENGINE_BASE_URL`・`CONTENT_ENGINE_INTERNAL_TOKEN`（32 bytes 以上）を通じて Rust `files-content-engine` を呼び出す。運用・障害対応手順は [content-engine-operations.md](../../docs/runbooks/content-engine-operations.md) を参照。

## SBOM（CycloneDX 1.5）

推移的依存を含むロック済みクレート一覧は [sbom.cdx.json](sbom.cdx.json) として生成・保持し、CI で差分検証・アーティファクト保存を行う。`Cargo.lock` 更新時は `node services/content-engine/scripts/generate-sbom.mjs --write` で再生成する。

## 直接依存クレート・ライセンス記録（`ENG-02`、`cargo metadata` 実測）

### `files-content-engine-contracts`
| クレート | 解決版 | ライセンス | 用途 |
|---|---|---|---|
| `serde` | `1.0.230` | `MIT OR Apache-2.0` | シリアライズ / `deny_unknown_fields` |
| `serde_json` | `1.0.157` | `MIT OR Apache-2.0` | JSON 契約テスト |
| `thiserror` | `2.0.21` | `MIT OR Apache-2.0` | バリデーションエラー型 |

### `files-content-engine-zip`
| クレート | 解決版 | ライセンス | 用途 |
|---|---|---|---|
| `crc32fast` | `1.5.6` | `MIT OR Apache-2.0` | 高速 IEEE 802.3 CRC-32 計算 |
| `flate2` | `1.1.11` | `MIT OR Apache-2.0` | ストリーミング DEFLATE 圧縮（pure Rust `rust_backend`） |
| `sha2` | `0.10.9` | `MIT OR Apache-2.0` | アーカイブ SHA-256 ダイジェスト計算 |
| `thiserror` | `2.0.21` | `MIT OR Apache-2.0` | ZIP エラー型 |

### `files-content-engine-extractor`
| クレート | 解決版 | ライセンス | 用途 |
|---|---|---|---|
| `flate2` | `1.1.11` | `MIT OR Apache-2.0` | OOXML `DEFLATE`・PDF `/FlateDecode` 展開 |
| `quick-xml` | `0.37.5` | `MIT` | ストリーミング XML 解析（XXE なし・深さ上限付き） |
| `sha2` | `0.10.9` | `MIT OR Apache-2.0` | 入力バイト SHA-256 算出 |
| `thiserror` | `2.0.21` | `MIT OR Apache-2.0` | 抽出エラー型 |

### `files-content-engine-dlp`
| クレート | 解決版 | ライセンス | 用途 |
|---|---|---|---|
| `regex` | `1.13.2` | `MIT OR Apache-2.0` | 線形時間正規表現（ReDoS 防止） |
| `sha2` | `0.10.9` | `MIT OR Apache-2.0` | 入力テキスト SHA-256 算出 |
| `thiserror` | `2.0.21` | `MIT OR Apache-2.0` | DLP エラー型 |

### `files-content-engine-server`
| クレート | 解決版 | ライセンス | 用途 |
|---|---|---|---|
| `axum` | `0.8.9` | `MIT` | HTTP ルーティング / HTTP/1.1 サーバー |
| `base64` | `0.22.1` | `MIT OR Apache-2.0` | インライン `payloadBase64` デコード |
| `subtle` | `2.6.1` | `BSD-3-Clause` | 定数時間 Bearer トークン比較 |
| `thiserror` | `2.0.21` | `MIT OR Apache-2.0` | 設定エラー型 |
| `tokio` | `1.54.2` | `MIT` | 非同期ランタイム / TCP・UDS / シグナル |
| `tower` | `0.5.3` | `MIT` | ミドルウェア / `oneshot` 試験 |
| `tower-http` | `0.6.11` | `MIT` | HTTP 境界補助 |
| `tracing` | `0.1.45` | `MIT` | 構造化ログ |
| `tracing-subscriber` | `0.3.24` | `MIT` | JSON ロガー / env filter |
| `http-body-util` (dev) | `0.1.5` | `MIT` | 統合テストでのボディ収集 |
| `sha2` (dev) | `0.10.9` | `MIT OR Apache-2.0` | HTTP 応答 SHA-256 検証 |
| `tempfile` (dev) | `3.27.0` | `MIT OR Apache-2.0` | 一時 UDS ソケット試験 |

## ZIP ベンチマーク比較実測（Issue 1.2、`AC-41`）

`node services/content-engine/scripts/bench-zip-compare.mjs` による合成データ比較（Apple Silicon Mac Studio `darwin/arm64`、Node `v26.13.0`、`rustc 1.97.1`、`--release` ビルド、2/3 可圧縮 JSONL + 1/3 非圧縮擬似乱数）：

| データセット | 実装 / モード | 所要時間 | スループット | 出力サイズ（圧縮率） |
|---|---|---|---|---|
| 50 files × 512 KiB (25 MiB) | TypeScript (`zip-builder.ts`, STORE のみ) | 58.1 ms | 430.3 MiB/s | 26,220,558 bytes (100.0%) |
| 50 files × 512 KiB (25 MiB) | Rust (`zip-engine`, STORE + SHA-256) | 71.08 ms | 351.73 MiB/s | 26,221,358 bytes (100.0%) |
| 50 files × 512 KiB (25 MiB) | Rust (`zip-engine`, **DEFLATE + SHA-256**) | 180.67 ms | 138.37 MiB/s | **8,461,793 bytes (32.3%)** |
| 200 files × 64 KiB (12.5 MiB) | TypeScript (`zip-builder.ts`, STORE のみ) | 27.47 ms | 455.11 MiB/s | 13,131,958 bytes (100.2%) |
| 200 files × 64 KiB (12.5 MiB) | Rust (`zip-engine`, STORE + SHA-256) | 26.72 ms | 467.76 MiB/s | 13,135,158 bytes (100.2%) |
| 200 files × 64 KiB (12.5 MiB) | Rust (`zip-engine`, **DEFLATE + SHA-256**) | 63.78 ms | 196 MiB/s | **4,401,602 bytes (33.6%)** |

- **観測・限界**: Rust `zip-engine` は STORE 相当に加えてアーカイブ全体の SHA-256 算出と `DEFLATE` 圧縮（約 1/3 サイズへの削減）を提供。本計測はローカル Mac Studio 上のオンメモリ単発実行であり、ネットワーク/R2 I/O および本番コンテナ資源下での持続負荷保証ではない。
