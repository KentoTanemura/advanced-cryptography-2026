# 実装仕様書 — Trust Gateway: Agent Action Gateway & Verifiable Audit Platform

> 対象: [summary.md](summary.md) で定義したプロダクト
> 「AIエージェントの外部操作を実行前に制御し、実行後には改ざん検知可能な証跡を生成するセキュリティ・監査基盤。将来的にその証跡を保険の引受・継続監視・事故査定に利用する。」
>
> 言語戦略: **主言語は Go。Rust は信頼境界内(TEE 署名・commitment・ZK)に限定。**
> 構成比の目安: Go 70% / Rust 15% / TypeScript 10% / Python 5%。

---

## 0. 仕様サマリ(決定事項一覧)

| 項目 | 決定 | 理由 |
|---|---|---|
| Gateway / Control API | Go 1.24+ (grpc-go + chi, 単一バイナリ) | ネットワークサービスの開発速度・運用性。OTel Go は traces/metrics Stable |
| Policy Engine | Rego / OPA (Gateway プロセスに embed)。**評価エラー・未定義は全て deny (fail-closed)** | 宣言的・決定的評価、`opa test` |
| 集計制限 | Go 実装の Limits Service (PostgreSQL 予約カウンタ) | OPA は状態集計を持たない |
| TEE 署名・commitment | Rust (AWS Nitro Enclave, vsock) | 鍵を扱う最小コードをメモリ安全な言語で分離 |
| ZK 証明系 | **Noir (≥1.0) + Barretenberg UltraHonk**、witness 組立 host は Rust | 生成 1〜3 秒(ラップトップ)・検証 1 秒未満 |
| ハッシュ | SHA-256 (古典検証) + **Poseidon2/BN254 (ZK 用)** の二重ツリー + **batch manifest による両ルート同一集合検証** (§2.4) | SHA-256 は透明性ログ互換、Poseidon2 は回路コスト最小 |
| Receipt 形式 | **判別共用体 (decision / intent / outcome)**。固定長レイアウト `receipt_core` (512B) を正とし COSE_Sign1 (EdDSA/Ed25519) 署名。交換表現は CBOR | 状態ごとの必須/禁止フィールドを型で分離。ハッシュ・ZK・言語間整合は固定バイト列の突合に単純化 |
| 委任トークン | 短寿命 JWT (RFC 9068) + mTLS バインド (RFC 8705)、委任連鎖は `act` claim (RFC 8693)。TTL 10 分 | 承認待ち(最大4h)はトークン延命ではなく**実行前再検証**で扱う (§3.4) |
| Agent SDK | Python 先行 → TypeScript。`client_operation_id` 必須 | SDK は非信頼前提 |
| API 定義 | Protobuf (`proto/`) 単一ソース (buf) | 言語間の型ずれ防止 |
| DB | PostgreSQL 16 (pgx)。`synchronous_commit=on` + 同期スタンバイ quorum (§11) | Intent の RPO=0 を構成条件込みで定義 |
| 透明性ログ | Enterprise 版でセルフホスト SCITT 互換 (§2.4 にヘッダープロファイル定義) | |
| オンチェーン | Solidity は Phase 3 のみ: Anchor + UltraHonk verifier + NullifierRegistry | |
| 初期対象領域 | **決済領域のみ**: `payment.execute` / `refund.execute` (summary §9 の「1領域限定」に整合)。`order.create` / `deploy.production` は Phase 2 以降 | |
| ID | UUIDv7 (16B バイナリ)。**trace_id は例外**: OTel 準拠の非ゼロ 16B 値であり UUID とは規定しない | |

**summary との意図的な差分(1点)**: summary §8 は署名付き Receipt を Phase 2 に置くが、本仕様は **COSE 署名と hash chain を Phase 1 から導入**する。署名器を後付けするとチェーンの再構築・過去証跡の非互換が生じるため。Phase 2 で追加するのは「企業間で検証可能にする層」(Merkle batch・透明性ログ・portal) のみとする。

---

## 1. リポジトリ構成

```text
trust-gateway/
├── proto/                     # 共通 Protobuf 定義 (buf)。receipt/decision/enclave/claim
│   └── testdata/              # 言語間ゴールデンベクトル (§10)
├── gateway/                   # Go — データ/コントロールプレーン
│   ├── cmd/gateway/           # データプレーン (Agent向け gRPC + HTTP)
│   ├── cmd/controld/          # Control API (console/SDK管理向け)
│   ├── cmd/agctl/             # 検証 CLI (receipt/chain/inclusion/batch audit/zk verify)
│   ├── internal/auth/         # JWT発行検証, mTLS, session失効, 委任深度
│   ├── internal/policy/       # OPA embed, bundle管理, Limits Service
│   ├── internal/executor/     # tool adapters, 冪等性, 復旧・照合フロー
│   ├── internal/receipt/      # receipt_core組立, chain採番, signer interface
│   ├── internal/broker/       # Credential Broker (KMS lease)
│   ├── internal/ledger/       # Merkle batch, manifest, checkpoint, SCITT/anchor client
│   ├── internal/approval/     # 人間承認 (WebAuthn) + 実行前再検証
│   └── internal/audit/        # 検索・検証・検知・SIEM export・カバレッジ突合
├── policy/                    # Rego bundles + opa test
├── enclave/                   # Rust — Nitro Enclave 内 (署名・chain検証・commitment・attestation)
├── circuits/
│   └── claim/                 # Noir 回路 (Phase 3)
├── zk/                        # Rust — Phase 3
│   ├── policy-spec/           # Claim Policy Manifest 型 + witness 組立・入力検証
│   └── host/                  # bb 呼び出し prover/verifier, claim package 組立
├── sdk-python/                # Python SDK (@secured_tool)
├── sdk-typescript/            # TS SDK (Phase 2)
├── console/                   # Next.js 監査コンソール
├── contracts/                 # Solidity (Phase 3): Anchor, ClaimVerifier, NullifierRegistry
└── deploy/                    # docker-compose, migrations, enclave image (EIF)
```

---

## 2. データモデル

### 2.1 Agent Identity Registry

(スキーマは既定義の通り: `tenants` / `agents` / `sessions`。`agents.allowed_tools`, `max_delegation_depth`, `risk_tier` を含む。)

### 2.2 委任トークン (短寿命 JWT)

- Ed25519 署名、TTL **10 分**(最大 60 分)、`cnf.x5t#S256` による mTLS バインド、`act` claim による委任連鎖(`tools` は親の部分集合をサーバ側強制、深度上限チェック)。
- 失効: `session_id` / `jti` denylist、watch 配布 P99 < 2s。
- **トークン有効期限と承認待ちの関係**: トークンは「要求を提出する権限」のみを証明する。承認待ち(最大 4h)の間にトークンが切れても pending は破棄しない。実行はエージェントではなく Gateway が行い、実行直前に §3.4 の再検証を必ず通す。

### 2.3 Action Receipt — 判別共用体と固定レイアウト

#### 2.3.1 型と状態機械

```text
receipt_type: 1 = decision   … 実行に至らない終端判定 (deny / 承認タイムアウト / kill switch abort)
              2 = intent     … 実行直前の宣言。承認が必要な操作では承認完了「後」に発行
              3 = outcome    … 外部応答確定後 (成功・失敗・不定)

action の状態機械:
  requested → denied                       (decision receipt, result=denied)
  requested → pending_approval → denied    (decision receipt: 却下/タイムアウト/再検証失敗)
  requested [→ pending_approval] → intent_issued → executing
      → completed        (outcome, result=success | business_error | system_error)
      → aborted          (outcome, result=aborted: 外部送信前に中断したことが確実な場合のみ)
      → indeterminate    (outcome, result=indeterminate: 送信後に実行有無を確認できない場合)
  indeterminate → completed | aborted      (照合フロー §3.1.3 による解決後、補正 outcome を追発行)
```

#### 2.3.2 receipt_core 固定レイアウト (512B, パディング込み)

全タイプ共通の物理レイアウト。タイプごとに「必須 / ゼロ必須」をバリデーションする(署名前に Gateway と enclave の双方が検査)。

| offset | size | field | 備考 |
|---|---|---|---|
| 0 | 1 | receipt_type | 1/2/3 |
| 1 | 16 | action_id | UUIDv7 |
| 17 | 16 | trace_id | **OTel TraceId: 非ゼロ 16B。UUID ではない** |
| 33 | 16×4 | agent_id / principal_id / tenant_id / session_id | UUID |
| 97 | 16 | client_operation_id | 冪等性キー (§3.1.1)。SDK 提出値 |
| 113 | 8 | sequence | per-tenant 単調増加・欠番不可 (u64 BE) |
| 121 | 32 | previous_receipt_hash | per-tenant chain |
| 153 | 32 | tool_hash | SHA-256(tool 名) |
| 185 | 32 | purpose_hash | **SHA-256(salt_purpose ‖ purpose)**。業務目的は語彙が小さく、無 salt では開示先が辞書で復元できる。`tool_hash` は `covered_tool` が回路の public input のため意図的に無 salt |
| 217 | 32 | request_commitment | SHA-256(salt_req ‖ canonical_request) |
| 249 | 32 | amount_commitment | SHA-256(salt_amt ‖ amount_le8)。金額なし tool は zero32 |
| 281 | 32 | policy_version | Rego bundle SHA-256 |
| 313 | 1 | policy_decision | 1=allow 2=deny 3=require_approval |
| 314 | 1 | approval_status | 0=不要 1=承認済 2=必要だが不在 |
| 315 | 32 | approval_reference | §3.4 承認レコード hash。intent にも入る |
| 347 | 32 | intent_receipt_hash | **outcome のみ**: 対応する intent の receipt_hash (暗号的リンク)。他タイプは zero32 |
| 379 | 32 | external_tx_commitment | **outcome のみ** |
| 411 | 32 | response_commitment | **outcome のみ** |
| 443 | 1 | result_class | 0=n/a(intent) 1=success 2=business_error 3=system_error 4=denied 5=aborted 6=indeterminate |
| 444 | 32 | runtime_measurement | Nitro PCR0 / image digest |
| 476 | 8 | timestamp | unix 秒 UTC (u64 BE) |
| 484 | 28 | reserved | zero 必須 |

タイプ別バリデーション:

| field | decision | intent | outcome |
|---|---|---|---|
| intent_receipt_hash / external_tx_commitment / response_commitment | zero 必須 | zero 必須 | intent_receipt_hash 必須。external/response は結果に応じ設定 |
| result_class | 4 (denied) のみ | 0 のみ | 1/2/3/5/6 |
| approval_reference | 任意 | require_approval だった場合必須 | intent の値を引き継ぎ必須 |

- `receipt_hash = SHA-256(receipt_core)`。
- COSE_Sign1 は `receipt_core` を payload に署名 (protected: `alg: EdDSA`, `kid`, `cty: "application/agent-receipt-core"`)。
- 交換用 CBOR 表現は RFC 8949 §4.2.1 決定的エンコード(長さ最短・**map キーは決定的エンコード後バイト列の bytewise lexicographic 順**)。CDDL では `uuid = #6.37(bstr .size 16)` を自前定義する(標準 prelude に無い)。
- **deny も decision receipt として必ず発行**(拒否率・承認回避検知の証拠)。
- コミットメントは全て 32B 乱数 salt 必須(低エントロピー値の総当たり開封防止)。

### 2.4 Merkle バッチ・Batch Manifest・Checkpoint (二重ツリー)

- **SHA-256 ツリー** (RFC 6962 §2.1 準拠): `leaf = SHA-256(0x00 ‖ receipt_hash)`、`node = SHA-256(0x01 ‖ left ‖ right)`。
- **Poseidon2 ツリー** (BN254, 深さ 32, 空葉 `Poseidon2([0,0])`):

```text
to_field(x) = SHA-256(x) の下位 31B を BE 整数として field 化
zk_leaf = Poseidon2([
  to_field(action_id), to_field(tenant_id), to_field(tool),
  c_amount,                      // Poseidon2([amount_u64, r_amt])
  timestamp_u64, approval_status, result_class, to_field(policy_version),
])
```

金額のみ ZK 側は Poseidon コミット `c_amount` を使うため、Receipt 生成時に同じ amount・同じ `r_amt` から SHA-256 側と併産する(`r_amt` は evidence store)。

- **バッチ進捗の永続化(必須)**: 「どこまでバッチ済みか」と直前 checkpoint hash は receipt chain と同じ耐久性で保存する。メモリ保持だと再起動で連番が巻き戻り、**checkpoint チェーンが分岐して第三者検証が破綻する**(実装レビューで検出)。
- **Batch Manifest**: バッチ内の順序付き列 `[(receipt_hash_i, zk_leaf_i)]` を manifest として保存し、`manifest_hash = SHA-256(manifest)` を checkpoint に含める。**両ルートが同一の順序付き集合から導出されたことは、manifest から両ツリーを再計算することで第三者が検証できる**。`agctl batch audit` がこれを行い、さらに開示された receipt について `receipt_core → receipt_hash` と `receipt_core → zk_leaf` の導出一致を検査する。
- **信頼モデルの明確化**: 透明性ログと manifest が保証するのは「**登録後の改ざん・削除・分岐が検出可能**」であることに限られる。悪意ある Gateway が架空の receipt を最初から登録すること自体は防げない(SCITT の位置づけと同じ)。架空登録への対抗は外部照合 — external transaction ID・provider 明細・クラウド監査ログとの突合 (§3.5) — で行う。Phase 2 の exit 条件もこの範囲で記述する (§12)。

```cddl
uuid = #6.37(bstr .size 16)
batch_checkpoint = {
  batch_id: uuid, tenant_id: uuid,
  seq_from: uint, seq_to: uint, receipt_count: uint,
  sha256_root: bstr .size 32,
  poseidon_root: bstr .size 32,
  manifest_hash: bstr .size 32,
  prev_checkpoint_hash: bstr .size 32,
  created_at: uint,
}
```

- バッチ条件: tenant ごとに 5 分 or 1,000 receipt の早い方。連番欠番はバッチ生成失敗 = Sev-1。
- **SCITT ヘッダープロファイル** (checkpoint 登録時の COSE protected header): `alg: EdDSA` / `kid` / `cty: "application/tg-batch-checkpoint"` / CWT Claims (label 15) に `iss = <operator URI>`、`sub = "tenant:<uuid>#batch:<uuid>"`。inclusion receipt を保存。
- 日次アンカー (Phase 3): 当日の全 checkpoint hash の Merkle root (`day_root`) を `Anchor.sol` へ 1 tx。

### 2.5 Private Evidence Store と暗号プロファイル

**鍵階層 (用語統一)**: KMS ルート鍵 = **tenant KEK** (per-tenant, KMS 内)。オブジェクトごとに 256-bit 乱数 **object DEK** を生成し、tenant KEK でラップして保存。

**暗号化**: AES-256-GCM。object DEK は単一オブジェクト専用(鍵単位で使い捨てのため 96-bit 乱数 nonce で衝突リスクなし)。**AAD = tenant_id ‖ object_type ‖ object_id ‖ action_id** を必須とし、暗号文の載せ替えを防ぐ。

**保存順序 (監査要件)**:

1. `canonical_request`・`salt_req`・`salt_amt`・`r_amt` は **Intent 署名前に**、Intent と同一 PostgreSQL トランザクションで耐久保存する。署名済みコミットメントだけ残って開封手段を失う状態を構造的に排除。
2. response・external_tx 原文は **Outcome と同一トランザクションの transactional outbox** に暗号化格納し、非同期で S3 へ搬出。搬出状態は `evidence_state (pending_upload / stored / failed)` として action に記録し、`failed` は検知対象。
3. 閲覧は `access_grants(purpose, grantee, case_id, expires_at)` 必須。閲覧イベント自体も receipt 化 (tool = `evidence.read`)。
4. 削除要求には object DEK 破棄 (crypto-erasure)。ログにはコミットメントしか無いため矛盾しない。

---

## 3. Go コンポーネント仕様

### 3.1 Action Gateway (データプレーン)

#### 3.1.0 Policy 可視事実の導出(申告値の禁止)

**Gateway は金額・宛先などの policy 可視事実をクライアントの申告として受け取ってはならない。** 必ず「実際に provider へ送る params」から tool ごとの `ToolSpec` で導出する。申告フィールドを受け取る設計は、小額を申告して高額を実行する**ポリシー完全バイパス**を許す(実装レビューで検出)。

- params は tool スキーマで strict 解釈(**未知フィールドは拒否** — 解釈できないフィールドが provider 挙動を変えうるため)。解釈失敗・spec 未登録 tool は fail closed。
- `amount_commitment` も導出値にコミットするため、Receipt は実行値を証明する。

#### 3.1.1 冪等性

- SDK は論理操作ごとに安定な **`client_operation_id` (UUID) を必須提出**する。リトライ時は同一値を再送。
- サーバは `UNIQUE (tenant_id, agent_id, client_operation_id)` を張り、重複時は**保存済みの結果 (decision/outcome) をそのまま返す**。salt を含む `request_commitment` やクライアント任意 nonce は冪等キーに使わない(salt が変わると別キーになり重複検知が壊れるため)。
- **予約は処理開始前に行う**(完了後の記録では不十分): 同一 id の並行リクエストは予約で待機させ、両方が provider に到達することを防ぐ。プロセス内予約 + DB の UNIQUE 予約の二段で、水平スケール時も at-most-once を保つ。
- provider 側冪等キーには保存済み `action_id` を使う(送信前に確定・永続化されている値)。

#### 3.1.2 処理列 (正常系)

```text
1. mTLS + JWT 検証 + session/agent status (kill switch)
2. client_operation_id 重複チェック (重複なら保存済み結果を返却)
3. Limits Service: 日次集計+予約を読み OPA input へ注入 (当該金額を予約)
4. OPA 評価 → allow / deny / require_approval (エラー・未定義は deny)
   - deny → decision receipt 発行 → 返却
5. require_approval → §3.4 承認フロー (pending 保留、202 応答)
6. [承認後] §3.4 の実行前再検証
7. request 原文 + 全 salt を耐久保存 ∥ Intent Receipt 署名・commit  (同一 TXN)
8. Broker: credential lease (ttl=30s)。前提条件 = 手順 7 の commit 済み
9. tool adapter 実行 (provider 冪等キー = action_id)
10. Outcome Receipt 署名 + response evidence を outbox へ  (同一 TXN)
11. 応答返却、OTel span 完了
```

#### 3.1.3 クラッシュ復旧と不定状態

- Outcome の無い Intent を復旧ジョブが検出したら:
  - provider に**照会手段がある** (冪等キー検索・取引照会 API) → 実行済みなら outcome(success 等) を補完、未実行が確認できたら outcome(aborted)。
  - 照会手段が**ない** → `outcome(result=indeterminate)` を発行し、**手動照合キュー**へ。provider 明細等で確定後、補正 outcome(chain 上は新 sequence、`intent_receipt_hash` で同一 intent に紐づく) を追発行。
  - **実行有無を確認できないまま `aborted` と断定することを禁止する。**
- 24h 超の未解決 intent / indeterminate は Sev-2 アラート。

#### 3.1.4 採番・chain・署名の原子性 (水平スケール対応)

per-tenant の欠番なし sequence と hash chain は tenant 単位の直列化点になる。次で原子性を定義する:

```sql
chain_heads (tenant_id PK, last_seq BIGINT, last_hash BYTEA)
-- TXN: SELECT … FOR UPDATE → seq = last_seq+1, prev = last_hash
--      → receipt_core 組立 → Signer.Sign(core)   ← TXN 内で同期呼び出し
--      → INSERT receipts → UPDATE chain_heads → COMMIT
```

- 行ロック保持中に署名を行うため、tenant あたりのスループット上限 ≒ 1 / (署名+INSERT 時間)。目標 200 actions/s/tenant は KMS/enclave 署名 3〜4ms 以内で成立。超える tenant はシャーディング(chain を tenant 内で論理分割)を Phase 2 で検討。
- 署名後 COMMIT 前のクラッシュ: enclave は「直前に署名した (seq, prev_hash, core_hash)」をキャッシュし、**同一入力の再署名要求には冪等に応じる**。DB 側は未 commit なので seq は消費されない。enclave の chain 状態は起動時に DB の chain_heads から再シードする。

### 3.2 Policy Engine (Rego / OPA) — fail-closed 契約

- OPA embed。バンドルは content-addressed (`policy_version = SHA-256(bundle.tar.gz)`) で全 receipt に刻む。
- エントリポイント契約: `data.gateway.decision` は `{"effect": "allow"|"deny"|"require_approval", "reasons": [...], "obligations": {"required_approvers": n}}` を返す。
- **fail-closed を明文化**: 評価エラーが 1 件でもある / `decision` が未定義 / `effect` が 3 値以外 / bundle 未ロード → すべて `deny` として扱い、decision receipt に `reasons: ["policy_evaluation_error"]` を残す。
- エスカレーション条件や必要承認者数は annotation ではなく **Rego のルール本体と data(構造化データ)で表現**し、input/data スキーマは JSON Schema でバリデーションする。`opa test policy/ -v`(effect 3 値の網羅 + エラーパス)を CI ゲート。
- 決定ログ: OPA input 全体のハッシュを保存し、同一 bundle + 同一 input での再評価で同一結果を再現できること。

### 3.3 Credential Broker

- KMS エンベロープ暗号化、lease 単位払い出し (TTL 30s、メモリのみ、使用後ゼロ化)。
- lease 前提条件 = 対象 action の Intent が commit 済み(§3.1.2 手順 7)。

### 3.4 人間承認と実行前再検証

- **順序**: decision(require_approval) → 承認 → **再検証** → Intent 発行 → 実行。承認記録は Intent に `approval_reference` として入る(Outcome だけでなく)。
- **WebAuthn challenge のバインド**: `challenge = SHA-256(action_id ‖ request_commitment ‖ tool_hash ‖ amount_le8 ‖ destination_hash ‖ policy_version ‖ approval_expiry)`。承認者が「何を」承認したかを暗号的に固定する。
- `approval_record = {action_id, approver_id(s), decision, challenge, webauthn_assertion_hash, ts}`、`approval_reference = SHA-256(canonical(approval_record))`。
- **実行前再検証** (承認後・Intent 発行直前に必ず実施):
  1. session / agent / tenant の status と kill switch
  2. 承認者の権限が現在も有効か
  3. Policy bundle が承認時と同一か — 変わっていれば**現行 bundle で再評価**。deny になれば decision receipt で終端、require_approval になれば再承認要求
  4. Limits(予約は承認待ち中も保持) と宛先 allowlist の現在値
  5. JWT の失効状態(期限切れ自体は許容 — §2.2)
- 再検証失敗は decision receipt (`reasons` に不一致内容) で終端。承認タイムアウト 4h も同様。
- 二重承認は `obligations.required_approvers = 2`(assertion 2 件が同一 challenge に揃って成立)。

### 3.5 監査・検知・カバレッジ

- 調査 / 検証 / 検知 API は既定義の通り(連番欠番 = Sev-1 を含む)。
- **カバレッジ指標の分母**: 「全外部操作の 99.8% が Gateway 経由」は Gateway ログ単独では測定不能。突合ジョブを仕様に含める:
  - provider 側明細 (決済プロバイダの取引一覧 API) との external_tx 突合
  - クラウド監査ログ (CloudTrail 等)・egress フローログとの突合
  - `coverage = Gateway 由来と突合できた外部イベント数 / 外部イベント総数`。突合不能イベントは「迂回疑い」として検知キューへ。

---

## 4. Rust Enclave 仕様 (Enterprise 版)

Enclave 内は最小: 署名鍵保持 (KMS attestation 条件付き解放) / receipt_core のタイプ別バリデーション (§2.3.2) と commitment 再計算 / chain 連続性検証 (chain_heads から再シード、§3.1.4 の冪等再署名対応) / COSE_Sign1 署名 / attestation 提供。vsock + protobuf。

**保証**: 署名者自身が構造・chain・commitment を検証するため、Go 層が侵害されても「偽チェーン」「中身と合わないコミットメント」「タイプ規則違反の receipt」に有効署名を作らせない。MVP は同一 `Signer` インタフェースの Go/KMS 実装で代替(ワイヤ形式同一)。

---

## 5. ZK 仕様 (`circuits/claim`, `zk/`) — Phase 3

### 5.1 Claim Policy Manifest (保険者署名)

ZK 証明単体では「どの契約のどの条件か」を拘束できないため、**保険者が署名する manifest** を導入し、公開入力を全てここに固定する:

```text
claim_policy_manifest = {
  tenant_id,
  accepted_roots: [poseidon_root…] または checkpoint 範囲 (透明性ログで検証可能なもの),
  coverage_period: [start, end],
  threshold_minor_units,          // 「これを超える」= strict greater-than
  covered_tools: [tool_hash…],
  underwritten_policy_version,    // 引き受けた Rego バンドルの SHA-256。
                                  // これと異なる設定下の事故は免責であり、
                                  // 回路が証明を拒否する (§5.2)
  exclusion_codes: […],           // 決定的に評価可能な免責条件の列挙
  circuit_version, verifier_key_hash,
  insurer_signature (COSE_Sign1)
}
claim_policy_id = to_field(SHA-256(canonical(manifest)))
```

**検証手順で拘束する**: 検証者 (`agctl claim verify` / `ClaimVerifier.sol` 呼び出し側) は公開入力を証明者から受け取るのではなく **manifest から導出**し、`poseidon_root ∈ accepted_roots` を透明性ログ/anchor で確認した上で proof を検証する。回路は `tenant` も public input に持ち、manifest の tenant と一致することを検証者が確認する。

### 5.2 証明する言明と、証明できないことの明示

回路が証明するのは「**事前コミット済みログに記録された内容**が claim 条件を満たす」ことである。以下を仕様として明記する:

- ⚠️ **`approval_status == 2` は到達不能であり、本条件のままでは請求が一件も成立しない。**
  当初の論拠は「正常な Gateway はこの組合せを生成しないから、存在すれば事故の痕跡である」
  というものだった。**この論法は成立しない。2 を書く主体が存在しないためである。**
  実装上 `execute()` に渡される値は `ApprovalNotRequired`(0)か `ApprovalApproved`(1)のみで、
  `ApprovalRequiredButAbsent`(2)は定数定義・範囲検査・表示文字列・テストにしか現れない。
  さらに事故の類型を辿ると:
  - **ポリシーのバグ/設定ミス** → ポリシーは allow を返す → 記録は `approval_status = 0`。正常な操作と区別がつかない
  - **侵害された Gateway** → 攻撃者は 0 を書く。2 を書くのは自らの違反の自己申告である
  - **迂回** → レシートが存在しない → 葉がない → 証明対象がない

  実測(`scripts/agent-scenarios.sh`、乗っ取られたエージェント6シナリオ):
  7 レシート中 `approval_status == 2` はゼロ。成功した outcome 2 件はいずれも
  `approval_status = 0`。閾値をいくつに設定しても連言は充足されない。

- **修正済み(回路 v2)**。`approval_status` は誰かが設定する項目ではなく実行経路から決まる。
  一方**監督者が設定したもの**はレシートの別フィールドにある:

  | offset | フィールド | 誰が決めるか |
  |---|---|---|
  | 281 | `policy_version` | 情シスが書いた Rego バンドルの SHA-256 |
  | 313 | `policy_decision` | その Rego が返した判定 |
  | 314 | `approval_status` | 実行経路(承認を経たか) |

  保険者が引き受けるのは**特定のポリシー設定**である。テナントが後から承認閾値を緩めれば
  保険者が価格付けしたリスクは変わっており、そこで起きた事故は請求ではなく免責である。
  この区別は査定者の判断ではなく**証明可能**でなければならない。したがって:

  ```
  f_policy == underwritten_policy_version   // manifest 由来、public
  amount > threshold
  result_class == 1
  approval_status != 1                      // 人間が承認していない
  ```

  第1条件が「引受時と違う設定下の事故」を自動的に除外し、残りが純粋な引受リスクを捉える。
  `approval_status != 1` としたのは、`== 2` が到達不能で補償が無価値になるためであり、
  かつ将来 Gateway が「承認必須だったが得られなかった」を記録するようになれば
  その 2 も同じ条件で捉えられる(回路テスト `recorded_missing_approval_also_claims`)。

  **引受条件**: ポリシーの承認閾値 ≤ manifest の `threshold_minor_units`。
  両者の差分がそのまま「**無承認で通る帯域**」であり、これが引受リスクの実体である。

  回路: 228 ACIR opcodes(制約予算 10 万に対して十分)。公開入力が1つ増えたため
  `circuit_version` と `verifier_key_hash` は更新が必要。

- 記録の真正性への異議は、external transaction ID・provider 明細等の外部証拠 (§2.4 信頼モデル) で解決する。
- 「免責条件に非該当」は manifest の `exclusion_codes` に列挙された**決定的に評価可能な条件のみ**を対象とする(receipt のフィールドで判定できるもの)。それ以外の免責は ZK の対象外で、査定プロセス側で扱う。
- nullifier は「未請求の証明」ではなく**二重請求検出の識別子**である。未請求性は NullifierRegistry(オンチェーン)または保険者 DB への**原子的な照会+登録**で成立する。

| 条件 | 回路内制約 |
|---|---|
| コミット済みログに含まれる | `MerkleVerify(zk_leaf, path, poseidon_root)`、root は manifest 由来 (public) |
| 補償対象期間内 | `period_start ≤ timestamp ≤ period_end` |
| 金額が閾値を**超える** | `c_amount == Poseidon2([amount, r_amt])` かつ `amount > threshold` (strict) |
| 引き受けた設定下での事故か | `f_policy == underwritten_policy_version`(public、manifest 由来) |
| 人間の承認を経ていない | `approval_status != 1` |
| 実行が成立・対象 tool・免責非該当 | `result_class == 1` ∧ `tool == covered_tool` ∧ 免責コード判定 |
| 二重請求検出子 | `nullifier == Poseidon2([f_action, claim_policy_id])` を public 出力 |

### 5.3 回路インタフェース(**疑似コード** — `merkle_verify` 等は実装時に定義)

```text
// circuits/claim/src/main.nr — 疑似コード
public:  poseidon_root, f_tenant, claim_policy_id,
         period_start, period_end, threshold, covered_tool, nullifier
private: f_action, f_policy, amount, r_amt, timestamp,
         approval_status, result_class, merkle_path[32], path_index[32]

c_amount = Poseidon2([amount, r_amt])
zk_leaf  = Poseidon2([f_action, f_tenant, covered_tool, c_amount,
                      timestamp, approval_status, result_class, f_policy])
assert MerkleVerify(zk_leaf, merkle_path, path_index) == poseidon_root
assert period_start <= timestamp <= period_end
assert amount > threshold                 // strict: 「閾値を超える」
assert approval_status == 2
assert result_class == 1
assert exclusion_check(...)               // manifest の免責コードに対応する決定的判定
assert nullifier == Poseidon2([f_action, claim_policy_id])
```

**Poseidon2 プロファイルの固定**: BN254 スカラー体、Noir stdlib `std::hash::poseidon2` の sponge 構成・padding・パラメータをそのまま採用し、**nargo / stdlib のバージョンを `circuit_version` として manifest に固定**する。Rust 側 (zk_leaf 生成) は同一プロファイルを実装し、§10 のゴールデンテストで一致を保証。arity は本仕様の使用箇所 (2 入力 / 8 入力) のみ許可。

### 5.4 検証経路とパフォーマンス

1. オフチェーン: `agctl claim verify` — manifest 検証 → root の透明性ログ/anchor 確認 → `bb verify`。全体で数秒。
2. オンチェーン: `ClaimVerifier.sol` (bb 生成 UltraHonk verifier) + `NullifierRegistry.sol`。verify 成功と nullifier 未登録を**同一トランザクションで**確認し登録(原子性)。
3. 生成は顧客ローカル限定 (`agctl claim prove`)、1〜3 秒 / claim。witness が外部に出ないため外部証明サービスは使用禁止。制約予算 10 万未満を維持。

### 5.5 Claim Package

```text
claim_package/
├── claim_policy_manifest.cose   # 保険者署名済み manifest
├── checkpoint.cose              # accepted root を含む BatchCheckpoint
├── scitt_receipt.cbor           # 透明性ログ inclusion receipt
├── anchor_proof.json            # day_root への path + anchor tx hash
├── open/                        # 開示可能な場合のみ: receipt原文・外部取引ID・承認履歴・前後action
└── zk/
    ├── proof.bin                # UltraHonk proof
    └── public_inputs.json       # manifest から導出可能な値 + nullifier
```

---

## 6. SDK 仕様

- Python 先行 (`@secured_tool`)。役割: JWT 添付 / **`client_operation_id` の生成・保持・リトライ時再送** / request 標準化 / W3C traceparent 伝播 / 承認待ち処理 (202 + ポーリング) / receipt 受領。
- **SDK は侵害され得る前提**: Policy 判定・秘密鍵・上限管理を持たない。最終判断は常に Gateway。
- TypeScript SDK は Phase 2 (proto 生成型を共有)。

## 7. 管理画面 (Next.js)

Control API 経由のみ (DB 直接続禁止 — 操作自体が監査対象)。Agent 管理 / Policy bundle diff + version hash / 承認キュー (WebAuthn) / Incident timeline / Receipt 検証 / 照合キュー (indeterminate) / kill switch。

## 8. Control API 一覧(抜粋)

| Method | Path | 説明 |
|---|---|---|
| POST | /v1/agents, /v1/tokens, /v1/policies | 登録・発行 (既定義) |
| POST | /v1/approvals/{id}:decide | WebAuthn 承認/却下 |
| POST | /v1/killswitch | tenant/agent/tool 停止 |
| GET | /v1/actions | 証跡検索 (trace_id/agent/期間) |
| POST | /v1/verify/receipt | 署名+chain+inclusion+anchor 検証 |
| POST | /v1/reconciliations/{id}:resolve | indeterminate の手動解決 (補正 outcome 発行) |
| GET | /v1/underwriting/reports | COSE 署名付きリスク指標 |
| POST | /v1/claim-manifests | 保険者署名 manifest の登録 |
| POST | /v1/claims/{manifest}:package | Claim package 生成 (ZK モード指定) |

---

## 9. 脅威モデル(要件化)

| 脅威 | 対応 |
|---|---|
| **Policy 評価値と実行値の乖離** | 金額・宛先は params から導出し申告を受け取らない (§3.1.0)。未知フィールドは拒否 |
| **委任元のなりすまし(受領書の誤帰属)** | 実行時に session の principal・purpose・agent を全て照合。トークン発行時も同様に照合 |
| Agent の権限逸脱・誤操作 | JWT tools ∩ Registry、Rego fail-closed、Limits 予約カウンタ、tool ごとレート制限 |
| Gateway 迂回 | 資格情報は Broker のみ保持、egress 制限、カバレッジ突合 (§3.5) |
| SDK/Runtime 侵害 | SDK 無権限設計、mTLS バインド JWT、TTL 10 分 |
| 承認済み内容のすり替え | WebAuthn challenge を action 内容にバインド (§3.4)、実行前再検証 |
| 二重送金 | client_operation_id 一意制約、provider 冪等キー = action_id、indeterminate 照合フロー |
| 運営による**登録後**の証跡改ざん・削除・分岐 | COSE 署名 + chain + batch manifest + 透明性ログ + アンカー。欠番・root 不一致として露見 |
| 運営による**架空の証跡登録** | 透明性ログでは防げない (§2.4 信頼モデル)。外部照合 (provider 明細・external_tx) で検出 |
| Go 層侵害による偽チェーン署名 | enclave がタイプ規則・chain・commitment を検証してから署名 (§4) |
| salt/原文の喪失によるコミットメント開封不能 | Intent 前の同一 TXN 保存 + outbox (§2.5) |
| 署名鍵漏えい | 90 日ローテ + kid 対応表の透明性ログ登録 + enclave 保持 |
| 顧客の保険金詐欺 (事後生成 receipt) | 契約期間中に事前登録された root のみ受理 (manifest の accepted_roots) |
| 二重請求 | nullifier + registry での原子的照会・登録 (§5.2) |
| コミットメント総当たり | 32B salt 必須 |

**保証境界**: 保証対象は Gateway を経由したデジタル操作のみ。物理世界の事実、Gateway 外での純粋な推論・生成は対象外。

---

## 10. 言語間整合性(最重要テスト要件)

- `proto/testdata/` ゴールデンベクトル: 同一入力 → `receipt_core` バイト列 / receipt_hash / sha256_root / zk_leaf / poseidon_root / nullifier / batch manifest_hash。
- CI 突合: Go (gateway) / Rust (enclave, zk/policy-spec) / Noir (`nargo test` 出力)。特に **Rust Poseidon2 実装と Noir stdlib の一致は ZK 成立条件そのもの**なので必須ゲート。1 バイトのずれでビルド失敗。
- Rego: `opa test`(3 値網羅 + fail-closed パス)。
- 回路: 負例(期間外・閾値ちょうど/未満・承認あり・偽 path・nullifier 不一致・tenant 不一致)が証明不能になることを確認。
- 結合: docker-compose (PostgreSQL, MinIO, mock provider, mock SCITT, anvil)。クラッシュ復旧(手順 7〜10 の各間で kill)、indeterminate 解決、承認後の policy 変更 → 再検証失敗、二重 client_operation_id、batch audit の再計算一致を E2E で検証。

---

## 11. 非機能要件

| 項目 | 目標 |
|---|---|
| Gateway 付加レイテンシ (外部 API 除く) | 目標 p50 < 50ms / p99 < 200ms。下表の 3 構成すべてで達成 |
| スループット | 目標 200 actions/s/tenant。下表の 3 構成すべてで達成(最悪構成でも 231) |
| 可用性 | 99.9%。Gateway 停止時 fail-closed |
| Intent 耐久性 (RPO=0 の構成条件) | PostgreSQL `synchronous_commit=on` + 同期スタンバイ quorum (`ANY 1 (…)`)、フェイルオーバーは同期スタンバイのみに限定。この構成でのみ「Intent commit 後にのみ外部作用」が RPO=0 を意味する |
| バッチ→透明性ログ | ≤ 10 分、anchor ≤ 24h |
| 失効伝播 | P99 < 2s |
| ZK 証明 | 生成 ≤ 3s (顧客ローカル、10 万制約未満) / オフチェーン検証 < 1s / オンチェーン検証 ガス定数 |

### 11.1 耐久性構成ごとの実測値

RPO=0 は「同期スタンバイが flush するまで commit が返らない」という意味であり、
その往復は**すべてのレシート commit の経路上にある**。したがって耐久性の強さは
そのままレイテンシに現れる。開発機 + コンテナ PostgreSQL で 3 構成を測定した
(`internal/action/load_test.go`、300 アクション逐次 / 400 アクション並行16)。

| 構成 | p50 | p99 | スループット |
|---|---|---|---|
| 単一ノード、`synchronous_commit=on`、スタンバイ無し | 3.7ms | 5.8ms | 635 /s |
| + 同期スタンバイ(同一ホスト、RTT≈0) | 4.4ms | 7.2ms | 453 /s |
| + レプリケーション RTT 1ms(AZ 跨ぎ相当、`netem`) | 13.7ms | 17.8ms | 231 /s |

**1ms の RTT が p50 を 9ms 増やす**のは、1 アクションが **7 コミット**を発行するため
(`pg_stat_database.xact_commit` で実測)。各コミットが往復を丸ごと払う。
律速は §3.1.4 の行ロックでも署名でもなく、コミット回数である。

構造上分離が必須なのは outcome レシートだけ(外部作用の**後**でなければならない)で、
decision と intent、および 2 つの予約は原理的には統合できる。7 → 4 に減らせば
AZ 跨ぎ構成の余裕は約 2 倍になる。ただしチェーンヘッド更新は最も安全性critical な
コードであり、目標 200 /s は現状でも満たしているため、**未着手**とする。
本番ハードウェアで余裕が不足した場合の最初の手段がこれ。

**設定順序の落とし穴**: `synchronous_standby_names` をスタンバイ接続前に設定した
primary は、initdb 直後の自身の書き込みで停止する。ローカルソケットの
`pg_isready` は通るのでヘルスチェックは緑になる。スタンバイが streaming に
なってから `ALTER SYSTEM` で有効化すること(`deploy/docker-compose.replica.yml`)。

---

## 12. 開発段階

### MVP (Phase 1) — Go / Python / Rego / TypeScript
Gateway・Control API・JWT・OPA (fail-closed)・Limits・Broker・**decision/intent/outcome receipt (Go signer, COSE 署名 + chain)**・冪等性・承認 + 再検証・kill switch・evidence store (保存順序込み)・OTel・console 最小・Python SDK。**対象 tool は決済領域 (payment.execute / refund.execute) のみ。リファレンス provider は Stripe** — 同一 Idempotency-Key の再送で前回結果がそのまま返るため、クラッシュ復旧 (§3.1.3) が「再送のみ」に単純化され、indeterminate は実質発生しない。
Exit: 「10 万円以下は自動、超過は WebAuthn 承認、未承認宛先は拒否」E2E + クラッシュ復旧・indeterminate 照合が動作し、全決定に検証可能 receipt が残る。

### Enterprise 版 (Phase 2) — + Rust enclave / ledger
Merkle 二重ツリー・batch manifest・checkpoint・SCITT 登録・`agctl`・verification portal・Nitro enclave signer・TS SDK・対象 tool 拡張 (order.create / deploy.production)・**銀行振込 adapter**(取引照会の弱い provider に対する indeterminate 照合フロー §3.1.3 の実証)。
Exit: 第三者が `agctl` のみで「**登録後の**改ざん・削除・分岐が無いこと」を運営を信頼せずに検証でき、batch manifest から両ルートの同一集合性を再計算確認できる。(架空登録の検出は外部照合による — §2.4)

### Insurance-ready 版 (Phase 3) — + Noir/Rust zk / Solidity
claim_policy_manifest・`policy-spec`・Noir 回路・bb host・Claim package・`Anchor.sol`・`ClaimVerifier.sol`・`NullifierRegistry.sol`・underwriting レポート・パラメトリック条件判定。
Exit: 生ログ非開示のまま §5.2 の言明を ZK 証明した Claim を、保険会社ロールが manifest 由来の公開入力で受理・検証し、nullifier の原子的登録まで通る。

### 作らないもの (summary §9)
LLM 推論全体の ZK 証明 / 全ログのオンチェーン保存 / 独自チェーン / 「AI の判断の正しさ」証明 / 完全自動保険金支払い / 全 framework 対応 / TEE 内 LLM 実行。

---

## 13. 実装状況

本仕様は実装済み。リポジトリ: `github.com/KentoTanemura/trust-gateway`(private)。

| 層 | 実装 | 検証方法 |
|---|---|---|
| receipt_core 512B | Go + Rust(バイト同一) | ゴールデンベクトルを両言語 CI で照合 |
| 署名 chain | memory + PostgreSQL(chain_heads 行ロック) | 並行20writer・再起動・改ざんテスト |
| enclave 署名器 | Rust(型規則+chain 強制)+ Go vsock ブリッジ | 分岐チェーンへの署名拒否を実プロトコルで実証 |
| Merkle batch + manifest | Go (RFC 6962) + 永続バッチ進捗 | 監査人ウォーク + 改ざん4種検出 |
| 透明性ログ | 別プロセス `translogd`(自前鍵) | inclusion receipt を保存前に必ず検証 |
| Evidence | S3 + KMS エンベロープ(DEK は DB 行) | バックアップから復元しても読めないことを実証 |
| Policy | OPA embed(fail-closed)+ 予約カウンタ | 3値網羅 + 評価エラー時 deny |
| 承認 | WebAuthn 実検証 + PG 永続化 | challenge 差し替え・リプレイ・クローンを拒否 |
| ZK claim | Noir 226 opcodes + **Go Poseidon2(回路と一致)** | 回路が印字した値と Go 実装の一致を CI で固定 |
| オンチェーン | Anchor / NullifierRegistry / bb 生成 verifier | 検証と nullifier 消費が単一 TX |
| 本番構成 | gateway×N + worker + PG + S3/KMS + translogd | 2レプリカ compose、readiness、digest ピン、cosign 署名 |

### 実装で発見し修正した設計の穴

1. **金額バイパス** — 申告値と実行値の乖離を許す設計だった。params から導出する方式に変更 (§3.1.0)
2. **二重送金** — 冪等キーの予約が完了後だった。処理開始前の予約 + DB UNIQUE に変更 (§3.1.1)
3. **受領書の誤帰属** — session の principal/purpose を照合していなかった
4. **checkpoint チェーン分岐** — バッチ進捗が非永続だった (§2.4)
5. **承認の単一インスタンス制約** — 承認キューがメモリにあり LB 下で壊れた
6. **COSE タグ不一致** — enclave (Rust `coset`) はタグ無し COSE_Sign1 を出力し、Go の検証器(`go-cose`、agctl と第三者検証器が使う)はタグ付き(CBOR tag 18)を要求する。enclave が署名したレシートは**誰も検証できなかった**。両側の Go 実装同士のテストでは原理的に検出不能で、実バイナリを動かして初めて出た
7. **enclave の逐次処理** — 接続の生存期間ずっと signer ロックを保持していた。Go 側は永続接続を張るため、gateway レプリカ2は最初の署名で永久にブロックする。1 レプリカでは決して現れない。リクエスト単位のロック + 接続ごとスレッドに変更

8. **operator にテナントスコープが無かった** — ケイパビリティは「どの種類の操作を
   してよいか」しか答えず、「**誰のレコードに対してか**」を答えていなかった。
   `read_audit` を持つ operator は `tenant_id` クエリを変えるだけで
   **全テナントのレシートをエクスポートできた**。マルチテナントの穴であり、
   ポリシー選択ではない。`Operator.TenantID` を必須にし、読み取り経路
   (receipts / actions / batches / evidence / grants)で照合する。
   運営自身は `platform_admin`(テナント無し)としてプロビジョニングのみ可能で、
   **どのテナントのレコードも読めない**。プロビジョニングを非スコープに保つのは
   「まだ存在しないテナントを作る主体が必要」だからで、それゆえ読み取り側を縛る。

   **未対応**: 証拠の復号は enclave ではなく Gateway プロセス内 (`ObjectVault`) で
   行われる。enclave が守るのは署名鍵であって平文ではない。

6 と 7 はどちらも「同じ規則の 2 言語実装」「単一インスタンスでは現れない」という
5 と同じ形をしている。**実物を動かさない検証はこの形の欠陥を通す。**

### ZK 請求経路の実データ検証

`scripts/claim-demo.sh` が、実際のエージェント実行 → バッチ切り出し →
証拠ストアからの salt 読み出し(grant 経由)→ witness 組立 → 回路実行 →
SNARK 生成 → 検証 を通す。

**Poseidon2 ツリーは未実装だった**(`PoseidonRoot` がゼロのまま置かれていた)。
深さ32・空葉 `Poseidon2([0,0])` で実装し、`Cut` で計算する。
包含パス生成 (`PoseidonProofFor`) も追加。

到達までに**規約の不一致が3件**出た。いずれも「同じ値の変換が2箇所にある」形:

| 不一致 | 内容 |
|---|---|
| `covered_tool` | SHA-256 の生32バイトは BN254 のモジュラスを超える。葉と同じ `ToField`(下位31バイト)に統一 |
| `r_amt` | 同上。`AmountCommitment` と同じ `salt[1:]` に統一 |
| `underwritten_policy_version` | **受領書から取っていたため常に一致し、免責検査が無意味だった**。manifest 由来に修正 |

3件目が最も重大。`f_policy == underwritten_policy_version` は、
両者が**異なる出所**から来て初めて検査になる。

### 実機 (AWS Nitro) での確認結果

`deploy/aws/` の一連のスクリプトで、ローカルでは原理的に確認できない4点を実機検証した。

| 項目 | 結果 |
|---|---|
| enclave イメージの PCR0 | キャッシュ無し再ビルドで**再現** |
| ハイパーバイザによる CID 割り当て | 要求どおり CID 16、gateway から到達可 |
| NSM の attestation 文書 | AWS 発行の実文書が**自作検証器を通過**。PCR0・nonce・鮮度・**鍵の束縛**すべて成立 |
| KMS の `RecipientAttestation:PCR0` 条件 | 親インスタンスからの `Decrypt` が**拒否**される |
| 同条件の**両方向** | 実行中 enclave の PCR0 を名指し → **復号成功**。同じ enclave のまま**別の実イメージ**の PCR0 に変更 → **拒否**。変数はポリシーが名指しする測定値のみ |

合成 CA チェーンで組んだ検証器が実文書をそのまま検証できたことは、
CBOR 構造・タグ無し COSE_Sign1・ES384・cabundle の順序の解釈が
正しかったことを意味する。

ゼロ列でなく「別の実イメージ」を使うのは、ゼロ列なら
「値が空でないこと」しか見ないポリシーでも落ちるためである。

**検証手法から得た教訓**: 到達までに3回失敗し、その内容が本質的だった。
2回は「ツールが起動できなかった」ことを「拒否された」と誤認していた
(非ゼロ終了を拒否と解釈していた)。1回は `PutKeyPolicy` の1秒後に
復号を試し、**変更前のポリシー**を測っていた(KMS のキーポリシー伝播は分単位)。
**陽性対照が成立していない状態の陰性結果は証拠ではない。**

### 意図的に実装しないもの(spec §9 の再確認)

外部証明ネットワーク(witness 漏えい)、運営自身が運用する透明性ログのみの構成(制約力が弱い)、照会不能な provider に対する `aborted` の断定(虚偽の監査記録になる)。

## 14. 未決事項

1. SCITT セルフホスト vs Rekor — 現状は自前 `translogd`(SCITT 互換の検証契約)。運用主体の選定が残る。
2. anchor 先 L2 の選定とガス運用アカウントの管理主体。
3. WebAuthn 未整備企業向けの代替承認経路 (TOTP + 監査強化) を許すか。
4. ~~Poseidon2 実装の選定~~ — 解決。Noir バックエンドの定数を Go に移植し、回路が印字した値との一致を CI で固定。
5. 依存 OSS のライセンス監査 (§14) — 特に go-cose (MPL-2.0) と Barretenberg のライセンス・特許条項の確認。
6. per-tenant chain の論理分割 (200 actions/s 超 tenant 向け) の設計 — Phase 2。

---

## 15. OSS 公開方針

本プロジェクトは OSS として公開する前提で設計・実装する。

### ライセンス
- 本体は **Apache-2.0** を推奨(特許許諾条項があり、OPA / OTel / grpc 等の主要依存と同系で、企業採用の障壁が低い)。
- 依存監査を CI に組み込む (`go-licenses` / `cargo-deny` / license-checker)。既知の注意点: veraison/go-cose は MPL-2.0(ファイル単位コピーレフト — 同梱は問題ないが当該ファイル改変時の公開義務に注意)、Barretenberg/bb は Phase 3 着手時にライセンス・特許条項を確認 (§13-5)。

### OSS であることが信頼モデルを強化する点(設計要件)
- **enclave イメージ (EIF) は再現可能ビルド必須**: 公開ソースから誰でも同一 PCR0 を再計算できること。これにより `runtime_measurement` が「運営の自己申告」から「第三者検証可能な値」になり、§4 の保証が公開検証可能になる。ビルド手順・ツールチェーンのバージョン固定を `deploy/` に含める。
- `agctl`(検証 CLI)が OSS であることで、保険会社・監査人・取引先は運営配布のバイナリを信頼せず**ソースからビルドして**検証できる。receipt / chain / manifest / inclusion / proof の検証ロジックはすべて `agctl` 側に置き、サーバ API への依存を持たせない。

### セキュリティ運用
- `SECURITY.md` + 脆弱性報告窓口 (coordinated disclosure、90 日標準)。
- リリース署名: Sigstore (cosign) でバイナリ・コンテナに署名し SLSA provenance を付与 — 自プロダクトの供給網にも透明性ログを使う (dogfooding)。
- リポジトリに秘密情報を置かない: 設定は env / Secret Manager 参照のみ、`deploy/` はサンプル値のみ。gitleaks を CI に。

### 公開範囲
- **OSS**: gateway / enclave / circuits / zk / SDK / agctl / console / contracts / 本仕様書。
- **非公開**: 各社の Rego bundle 実体・claim_policy_manifest 実体・運用鍵・保険会社との商用条件(サンプルのみ同梱)。
