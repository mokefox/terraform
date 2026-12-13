# 🛡️ Zero-Trust Multi-Layer Security Architecture (OSI Reference Model)

OSI参照モデルおよび多層防御（Defense in Depth）・ゼロトラストセキュリティモデルに基づく包括的なセキュリティ基盤の設計・実装リポジトリです。
近年の大規模インシデント（セガ フェイブの社内サーバー不正アクセス、アフラック生命の大量照会、タイムズカー等の過剰データ保持）を徹底分析し、**「侵入を前提とし、入られた後の被害を最小化する」** 実践的アーキテクチャを提供します。

---

## 🗺️ 全体アーキテクチャ構成図 (System Overview)

```mermaid
flowchart TD
    subgraph EdgeLayer["🌐 1. エッジ & DNS層 (L7)"]
        Client["ユーザー / 外部クライアント"]
        DNS["Route 53 DNSSEC + Resolver"]
        CF["CloudFront (TLS 1.3 / HSTS / CSP)"]
        WAF["AWS WAF v2 (SQLi / XSS / Bot / レート制限)"]
        Client --> DNS
        Client --> CF
        CF --> WAF
    end

    subgraph IngressLayer["🚪 2. ロードバランサー & 接続制御層 (L4/L7)"]
        ALB["ALB (TLS 1.3 / X-Origin-Verify)"]
        ZTNA["AWS Verified Access / mTLS<br/>(ゼロトラスト・アプリ単位接続)"]
        WAF --> ALB
        WAF --> ZTNA
    end

    subgraph AppContainerLayer["⚙️ 3. アプリケーション & コンテナ要塞化層"]
        App["Secure Go Backend<br/>・CSRF (HMAC-SHA256)<br/>・XSS サニタイズ<br/>・Bulk Export Throttler (大量照会遮断)"]
        Container["Hardened Container<br/>・Distroless / Non-root (UID: 10001)<br/>・ReadOnly RootFS / Drop ALL Caps"]
        Falco["Falco eBPF ランタイム監視<br/>・内部スキャン検知<br/>・無許可横接続検知"]
        ALB --> App
        ZTNA --> App
        App --- Container
        Container -.-> Falco
    end

    subgraph DataLayer["💾 4. ネットワーク分離 & データ保護層 (L3/L6)"]
        SG["Security Group (Default Deny / 階層化)"]
        DB[("RDS / Aurora (TLS 1.3 / KMS CMK)")]
        S3["S3 機密ストレージ<br/>・専用 KMS CMK (免許証・口座分離)<br/>・Lifecycle 90日自動完全消去"]
        App --> SG
        SG --> DB
        SG --> S3
    end

    subgraph NDR_SOAR["🚨 5. 内部監視 & 自律封じ込め層 (NDR / SOAR)"]
        VPCFlow["VPC Flow Logs (East-West 通信記録)"]
        DNSFW["Route 53 Resolver DNS Firewall (C2遮断)"]
        GuardDuty["Amazon GuardDuty (機械学習異常検知)"]
        ExfilAlarm["CloudWatch 大量送信アラーム"]
        SOAR["EventBridge + Quarantine Lambda<br/>(侵害ホストの SG を即時置換・通信全遮断)"]

        App -.-> VPCFlow
        App -.-> DNSFW
        VPCFlow --> GuardDuty
        DNSFW --> GuardDuty
        GuardDuty --> SOAR
        ExfilAlarm --> SOAR
        SOAR ==>|自動隔離| Container
    end

    subgraph AuditForensics["🏛️ 6. 監査ログ保全 & 行動調査基盤 (WORM / UEBA)"]
        CT["AWS CloudTrail (管理 & S3 データイベント)"]
        WORM["S3 Object Lock Vault<br/>・COMPLIANCE モード (root削除不可)<br/>・SHA-256 署名ダイジェスト検証"]
        Athena["Amazon Athena (secops-forensic-analytics)"]
        SQL["UEBA SQL (大量照会・MFA変更・特権操作特定)"]

        App -.-> CT
        CT --> WORM
        WORM --> Athena
        SQL --> Athena
    end
```

---

## 📌 1. 背景 (Background)

従来の「社内ネットワーク＝安全」とみなす境界型防御（ペリメタモデル）は、近年の脅威動向により完全に破綻しています。

### 直近のインシデントがあぶり出した3大教訓:

1. **セガ フェイブ事案 (2026年11月: ALL.Net / Aime 内部サーバー不正アクセス)**:
   - 内部サーバーに不正侵入された際、社内通信（East-West）の監査証跡や境界分離が不十分だと、「どのサーバーまで侵害が及んだか（ブラストラジアス）」を即座に証明できず、**安全確認のため基幹サービス全体の長期全面停止**に追い込まれる。
   - ※一方で、PCI-DSS等によりネットワークと権限が完全隔離されていた決済系（クレジットカード情報）は無事であった。
2. **アフラック生命・デンマークCPR事案 (正規操作を装った大量照会)**:
   - 脆弱性悪用ではなく、**正規のアカウント・通信形式（API）を用いて短時間に大量データが照会**された。従来のWAFや認証は「通った後の挙動」を監視・制限できず、正常なHTTP 200として大量流出を許してしまった。
3. **タイムズカー・KDDI・DMDC事案 (不要データの過剰保持)**:
   - 退会・解約済みユーザーや故人のデータ、運転免許証などの再発行できない身元確認画像が長年平文で保管され続け、侵害時の被害を劇的に拡大させた。

> **本質的結論**: 被害の大きさを決定づけるのは「侵入されたこと」そのものではなく、**「入られた後の動きが続いた時間（潜伏期間：Dwell Time）」** と **「そこで手が届いたデータの量」** である。

---

## 🎯 2. 目的 (Objectives)

本アーキテクチャは、以下の4つの目的を達成するために設計されています。

1. **侵入前提（Assume Breach）の設計**: 1つの端末やサーバーが侵害されても、他のサーバーやデータベースへ一切横展開（Lateral Movement）させない。
2. **ブラストラジアス（被害範囲）の極小化**: 侵害検知時に自動で対象ノードをネットワークから瞬時に隔離（Quarantine）し、**サービス全体の全面停止を回避**する。
3. **認証「後」の挙動制御**: 正規の認証済みセッションであっても、通常あり得ないペースの大量データ照会・持ち出しをリアルタイムで制限・遮断する。
4. **データの最小保持・暗号分離**: 退会・解約後や確認完了後の不要データを自動消去し、機密情報は専用CMKで分離保護する。

---

## 🛠️ 3. 取りうる手段とディレクトリ構成 (Measures & Implementation)

多層防御（OSI 7階層 + サプライチェーン + SOAR）に基づき、以下のモジュール群で実装されています。

```text
security-architecture/
├── 01_dns_dnssec/              # L7 (DNS層): Route 53 DNSSEC署名 & CoreDNS検証
├── 02_waf_edge/                # L7 (エッジ層): AWS WAF v2 & CloudFront (TLS 1.3 / HSTS / CSP)
├── 03_load_balancer/           # L4/L7 (ロードバランサー層): ALB TLS 1.3 終端 & X-Origin-Verify
├── 04_network_segmentation/    # L3/L4 (ネットワーク層): Default Deny SG & K8s NetworkPolicy
├── 05_container_hardening/     # ホスト層: Distroless, Non-root, Falco eBPF ランタイム監視
├── 06_app_backend/             # アプリ層: CSRF (HMAC), XSSサニタイズ, Bulk Export Throttler
├── 07_ci_cd_shift_left/        # サプライチェーン層: SPDX SBOM 検証, Trivy, Cosign 署名
├── 08_soar_incident_response/  # 自動対応層: WAF遮断・アラーム検知 & Slack ChatOps 通知
├── 09_zero_trust_ndr/          # 内部監視・隔離層: GuardDuty, DNS Firewall, 隔離SG, Auto-Quarantine Lambda
└── 10_audit_logging_forensics/ # 監査ログ・フォレンジック層: S3 Object Lock (WORM), CloudTrail S3 Data, Athena UEBA
```

### レイヤー別の主要防御手段一覧

| レイヤー | 導入コンポーネント | 目的・防ぐ脅威 |
| :--- | :--- | :--- |
| **01 DNS層** | `Route 53 DNSSEC`, `CoreDNS DoT` | DNSキャッシュポイズニング、偽装ドメイン誘導の完全防御 |
| **02 エッジ層** | `AWS WAF v2`, `CloudFront` | SQLi, XSS, CSRF, Tor/匿名VPN遮断, TLS 1.3 強制, HSTS/CSP付与 |
| **03 LB層** | `ALB Security Policy`, `Nginx` | `TLS13-1-2-2021-06` 適用, CloudFront経由外の直接アクセス完全遮断 |
| **04 ネットワーク層** | `Security Groups`, `NetworkPolicy` | `DMZ -> App -> DB` の一方向通信許可, East-West 横通信の 100% 遮断 |
| **05 ホスト層** | `Distroless`, `Falco (eBPF)` | シェル・ツール排除, 内部ポートスキャン・不正通信のリアルタイム検知 |
| **06 アプリ層** | `Go Backend`, `ExfilThrottler` | HMAC-CSRF, XSSエスケープ, **短時間大量データ照会の自動遮断 (アフラック対策)** |
| **07 サプライチェーン** | `SPDX SBOM Inspector`, `Cosign` | 依存パッケージ脆弱性排除, 改竄イメージのデプロイ遮断 |
| **08 SOAR層** | `EventBridge`, `Slack Block Kit` | WAF遮断イベントのリアルタイム監視と即時チャット通知 |
| **09 ゼロトラストNDR** | `GuardDuty`, `DNS Firewall`, `Quarantine SG` | C2通信遮断, **侵害サーバーの自律的SG置換・隔離 (セガフェイブ対策)**, S3 90日自動消去 |
| **10 監査・フォレンジック** | `S3 Object Lock (WORM)`, `CloudTrail S3 Data`, `Athena` | **証跡改竄の物理的遮断 (SEC/CIS準拠)**, 誰が何をダウンロードしたかの即時特定 (UEBA) |

---

## 🧪 4. 確認方法とテストガイド (Verification & Testing)

本リポジトリには、実装された多層防御機能の動作をエンドツーエンドで自動検証するテストスイートが整備されています。

### ① ワンコマンド統合自動検証 (推奨)

統合検証スクリプトを実行することで、**全7つのセキュリティテスト**が一括実行されます。

```bash
./security-architecture/verify_security.sh
```

#### 検証項目一覧:
- **[TEST 1/7] Go 単体テスト**: CSRFトークン検証、暗号学的改竄検知、XSSサニタイズ
- **[TEST 2/7] SBOM Inspector**: SPDX 2.3 SBOM 解析と不正コンポーネント検出
- **[TEST 3/7] 安全サーバー起動**: ポート 8899 でセキュア Go バックエンドを起動
- **[TEST 4/7] E2E セキュリティ呼び出し検証**:
  - ヘルスチェック (HTTP 200 OK)
  - セキュリティヘッダー付与 (`X-Frame-Options: DENY`, `nosniff`, `HSTS`)
  - HMAC-SHA256 CSRF トークン生成と改竄トークンの拒否 (HTTP 403)
  - XSS ペイロードのエスケープ確認
  - 通常の顧客照会 (10件) の正常通過 (HTTP 200)
  - **大量データ持ち出し攻撃 (60件 > 50件上限) の自動遮断 (HTTP 429 Too Many Requests)**
- **[TEST 5/7] レートリミッター検証**: トークンバケットによるバースト DoS 攻撃遮断
- **[TEST 6/7] SOAR / Slack 通知検証**: Go WAF 通知 & AI Guardrail Slack Block Kit 通知
- **[TEST 7/8] ゼロトラスト NDR & 自律隔離検証**:
  - Python Lambda 自動隔離ロジック単体テスト (`test_quarantine_lambda.py`)
  - Terraform 構成バリデーション (`terraform validate`)
- **[TEST 8/8] 監査ログ保全 (WORM) & フォレンジック基盤検証**:
  - Python テストによる Athena 調査クエリ構文 & S3 Object Lock COMPLIANCE 整合性検証 (`test_forensics.py`)
  - Terraform 構成バリデーション (`terraform validate`)

---

### ② 個別コンポーネントの確認手順

#### (a) 大量照会スロットリング (Data Exfiltration Throttler) のテスト
```bash
cd security-architecture/06_app_backend
go test -v -run TestDataExfiltrationThrottling ./...
```

#### (b) 自動隔離 Lambda (Quarantine SOAR) のテスト
```bash
cd security-architecture/09_zero_trust_ndr
python3 -m unittest test_quarantine_lambda.py
```

#### (c) 監査ログ保全 (WORM) & フォレンジック SQL のテスト
```bash
cd security-architecture/10_audit_logging_forensics
python3 -m unittest test_forensics.py
terraform validate
```

#### (d) Terraform インフラ構文の検証
```bash
cd security-architecture/09_zero_trust_ndr
terraform validate
```

#### (e) OSI 参照モデル セキュリティ静的監査ツールの実行
```bash
# 全体監査レポートの出力
python3 scripts/osi_security_audit.py

# Mermaid トポロジー図の確認
python3 scripts/osi_security_audit.py --mermaid-only
```
