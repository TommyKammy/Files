# Runbook: `ssojet/mock-idp` OIDC / SCIM 2.0 実外部プロセス結合検証（Delta 1 / Delta 2）

本ドキュメントは、隔離 Docker コンテナ（`ghcr.io/ssojet/mock-idp`）と隔離 PostgreSQL 18（`postgres:18-alpine`、`FORCE RLS` + 非スーパーユーザー実行ロール）および実起動 `apps/api-oltp`（`@hono/node-server`）を用いた **OIDC Authorization Code + PKCE (`S256`) / Fault Injection / SCIM 2.0 Outbound Push・Conformance 結合検証** の実行手順と Mac Studio 実測記録をまとめる。

> [!NOTE]
> 本検証は **ローカル隔離環境・合成データ・`http://127.0.0.1` / `host.docker.internal` 通信** による外部プロセス結合・プロトコル方言検証である。本番前の **実 Okta / 実 Microsoft Entra ID テナント検証**（実 HTTPS/TLS、Entra `xms_edov` Optional Claim、グループ超過 `_claim_names`、Secrets ローテーション、SCIM Validator）とは区別して扱うこと。

---

## 1. 実行コマンド

ルート（`/Users/tsinfra/Dev/Files`）から実行できる再現コマンド（要 Docker / Colima、`@files/api-oltp` ビルド済み）。

```bash
# 事前ビルド
pnpm --filter @files/api-oltp build

# 隔離 PG 18 + ssojet/mock-idp + apps/api-oltp 実起動の 5 スイート一括検証
pnpm oltp:verify:idp

# JSON レポート出力付き
pnpm oltp:verify:idp --json=mock-idp-verify-report.json
```

関連ファイル:
- [verify-mock-idp.mjs](../../apps/api-oltp/scripts/verify-mock-idp.mjs)
- [mock-idp-utils.mjs](../../apps/api-oltp/scripts/lib/mock-idp-utils.mjs)（`DEFAULT_MOCK_IDP_IMAGE` / `classifyScimConformanceRun` / `extractSetCookieValues`）
- [mock-idp-utils.test.ts](../../apps/api-oltp/tests/unit/mock-idp-utils.test.ts)（Docker 非依存ユニットテスト 4 件）

---

## 2. 検証環境・固定イメージ（2026-12-21 実測）

- ホスト: Apple Silicon Mac Studio（`darwin/arm64`）
- Node.js: `v26.13.0`（`@files/api-oltp` 対象は Node.js `>=22.15.0`）
- Docker: `28.3.3`（Colima）
- `mock-idp` イメージ（マルチアーキ `linux/amd64` + `linux/arm64` ダイジェスト固定）:
  - `ghcr.io/ssojet/mock-idp@sha256:d92068e81b94fe465953dc198080ce9005a53518a3e1637bb953349deab76f14`（version `0.1.0`）
- 実行構成: `MOCKIDP_DATA=`（インメモリ）・`MOCKIDP_API_TOKEN` 必須・**ループバック限定バインド**（`apps/api-oltp` は `127.0.0.1` のみ待受。macOS/Colima は `host.docker.internal` 経由、Linux は `--network host` + `MOCKIDP_ADDR=127.0.0.1:<port>`）・終了時コンテナ自動削除（残存コンテナ `0` 件確認済み）
- 所要時間: **`3,424 ms`**（Delta 2: `0013_scim_user_name_fields` 適用後）

---

## 3. Mac Studio 実測結果（全 5 スイート `PASS`）

### 3.1 Suite 1〜4 サマリー

| スイート | 検証内容 | 結果 | 主な観測値 |
|---|---|---|---|
| **Suite 1: Okta OIDC PKCE** | フルログイン（Discovery → Authorize → Token → Session Cookie → `/api/auth/me`）、グループ権限昇格、クロステナント遮断、ログアウト失効 | **PASS** | `302 -> /workspace`、`role = "sys_admin"`、異テナント `403 OIDC_TENANT_NOT_ALLOWED`、ログアウト後 `401` |
| **Suite 2: Okta JWKS ローテーション & OIDC Fault 12 種** | `rotate-keys` 直後の JWKS 自動再取得、および全 12 種 Fault Injection の負の試験 | **PASS** | 鍵ローテーション後 `302` 成功、Fault **12/12 PASS**（下表参照） |
| **Suite 3: Microsoft Entra ID OIDC クセ検証** | nOAuth 防止、未検証新規 JIT 遮断、`oid` 事前バインド済みユーザーのログイン & GUID グループ昇格 | **PASS** | 未紐付け既存 `409 ACCOUNT_LINK_CONFLICT`、未検証新規 JIT `403 EMAIL_NOT_VERIFIED`、事前バインド済み `302` / `role = "sys_admin"` / `external_idp_id === oid` |
| **Suite 4: SCIM 2.0 Outbound Push（Okta & Entra 方言）** | `test` プローブ、`upsert`、`deactivate` 時の即時セッション失効、`sync_changes` `user.suspended` 記録、Group `upsert` | **PASS** | Okta / Entra とも `failed = 0`、`deactivate` 直後 `/api/auth/me` **`401`**、`user.suspended` 記録確認、Entra `PATCH` 後も `external_idp_id === oid` 維持 |

### 3.2 Suite 2: OIDC Fault Injection 実測一覧（12/12 `PASS`）

| Fault | HTTP Status | 応答コード | 判定 |
|---|---:|---|---|
| `oidcExpired` | `401` | `TOKEN_EXPIRED` | PASS |
| `oidcWrongIssuer` | `401` | `UNTRUSTED_ISSUER` | PASS |
| `oidcWrongAudience` | `401` | `INVALID_AUDIENCE` | PASS |
| `oidcBadSignature` | `401` | `INVALID_SIGNATURE` | PASS |
| `oidcAlgNone` | `401` | `MISSING_KID` | PASS |
| `oidcUnknownKid` | `401` | `KEY_NOT_FOUND` | PASS |
| `oidcWrongNonce` | `401` | `INVALID_NONCE` | PASS |
| `oidcWrongState` | `400` | `INVALID_OIDC_STATE` | PASS |
| `oidcEmailUnverified` | `409` | `ACCOUNT_LINK_CONFLICT` | PASS |
| `oidcMissingEmail` | `401` | `MISSING_EMAIL` | PASS |
| `tokenError` (`invalid_grant`) | `401` | `TOKEN_EXCHANGE_FAILED` | PASS |
| `authError` (`access_denied`) | `401` | `access_denied` | PASS |

### 3.3 Suite 5: SCIM 2.0 Conformance Suite 実測（Okta & Entra 両方言 — Delta 2 適用後）

| 方言 | 合計チェック | PASS | WARN | 既知ギャップ FAIL | 予期せぬ FAIL | 判定 |
|---|---:|---:|---:|---:|---:|---|
| **Okta (`PUT` / `filter-path`)** | 24 | **23** | 0 | **1** | **0** | **PASS** |
| **Entra ID (`PATCH` `"Replace"` / `"False"` / `value-array`)** | 24 | **23** | 0 | **1** | **0** | **PASS** |

**PASS した主要項目（両方言共通 23/24）**:
- `GET /ServiceProviderConfig` (`200`)
- `Filter with no match` (`200`, `totalResults: 0`, `ListResponse`)
- `Create user` (`201`) / `Create echoes userName` / `Content-Type` (`application/scim+json; charset=utf-8`)
- `Duplicate userName is 409`
- `Get user by id` / `Filter by userName` / `userName filter ignores case` (`totalResults: 1`)
- `Update user`（Okta `PUT` / Entra `PATCH` とも `200`） / **`Update persisted` (`name.givenName === "Updated"`, Delta 2 / `0013` で解消済み)**
- `Deactivate (PATCH active)`（Entra 文字列 `"False"` 受理） / `Deactivation persisted` (`active: false`)
- `Unknown user is 404` / `404 uses the SCIM Error schema`
- `Pagination (count=1)`
- `Create group` / `Add member (PATCH)` / `Member persisted` / `Remove member (PATCH, filter-path | value-array)` / `Removal persisted` / `Delete group` (`204`)
- `Delete user` (`204`)

**既知ギャップ 1 項目（両方言共通、`unexpectedFailures: []`）**:
1. **`Deleted user is 404` (`HTTP 200`)**: `scimDeleteUser` が監査・FK 保全のため論理停止（`status = 'suspended'`）として残す設計のため。

---

## 4. 実測で確定した運用知見・改修状況

1. **【解消済み — Delta 2 / Migration `0013_scim_user_name_fields`】SCIM `name.givenName` / `name.familyName` の永続化と返却**
   - `users` テーブルに nullable な `given_name` / `family_name` 列を追加し、`toScimUserResource` で `name: { formatted, givenName?, familyName? }` を返却。部分的な `name.givenName` / `name.familyName` PATCH（および `Remove`）でも既存 `displayName` を意図せず上書きしないよう整備し、`Update persisted` を両方言で必須 PASS 化（`23/24 PASS`）済み。
2. **【意図的設計維持】`DELETE /scim/v2/Users/:id` 後の論理停止仕様（`OBS-02`）**
   - 物理削除は監査履歴・ファイル所有者の整合を破壊するため禁止。Okta は `DELETE` を送らず `active: false` のみ送信する。必要が生じた場合のみ `scim_deleted_at` 列で SCIM 応答上の非露出化を別途検討する。
3. **【実 Microsoft Entra ID テナント設定要件】Optional Claim `xms_edov` ＆ `objectId -> externalId` マッピング**
   - `apps/api-oltp` は nOAuth 防止のため、`email_verified !== true` かつ `xms_edov` 不在の未紐付けユーザーを fail-closed で拒否する（未紐付け既存: `409 ACCOUNT_LINK_CONFLICT`、未紐付け新規 JIT: `403 EMAIL_NOT_VERIFIED`）。
   - したがって実 Entra ID 本番接続では、① ID トークン Optional Claim に **`xms_edov`** を付与するか、② SCIM プロビジョニング側で **`externalId` を Entra `objectId` (`oid`) にマッピング**して事前同期する運用が必須となる（`mock-idp` の Entra SCIM は `externalId = mailNickname` を送るため、本スクリプトでは `oid` 事前バインド状態で `PATCH` 後も `oid` が維持されることを確認済み）。

---

## 5. `mock-idp` では代替できない検証範囲（実サービス残課題）

- `ES256` 署名検証（`mock-idp` は `RS256` 固定。既存の [oidc-scim.test.ts](../../apps/api-oltp/tests/unit/oidc-scim.test.ts) で担保）
- Entra 固有の `xms_edov` クレーム・グループ超過（`_claim_names` overage）
- 本番 HTTPS/TLS、実 Okta / Entra 管理 UI、レート制限、Secrets ローテーション、Microsoft Entra SCIM Validator（`https://scimvalidator.microsoft.com/`）
