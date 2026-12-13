# 🛡️ Layer 9: Zero-Trust NDR (Network Detection and Response) & Automated Containment

社内サーバー環境（内部ネットワーク / VPC）における**ゼロトラスト（Never Trust, Always Verify）**および**多層防御（Defense-in-Depth）**を実現するためのネットワーク監視・異常検知・自律隔離モジュールです。

---

## 📌 背景と教訓（セガ フェイブ ALL.Net/Aime 不正アクセス事案より）

2026年11月、セガ フェイブの基幹アーケードネットワーク（ALL.Net / Aime）に関連する社内サーバーへの不正アクセスが発生し、安全確認・影響範囲調査のため**サービス全体の全面停止**を余儀なくされました。
一方で、クレジットカード情報を含む決済系サーバーは分離管理されていたため被害を受けませんでした。

### 本事案が示す3大教訓:
1. **「社内＝安全」という境界防御の完全な破綻**: 拠点（店舗/端末）やVPNの向こう側を無条件に信頼すると、侵入後の探索・横展開（Lateral Movement）を許してしまう。
2. **社内通信（East-West）の可視化とログ監査の欠如**: 侵入範囲（ブラストラジアス）を即時証明できないと、事業を全断して調査するしかなくなる。
3. **完全分離と自律隔離の必要性**: 決済系のように厳格に分離されたセグメントは守られる。また、侵害されたサーバーだけをネットワークから瞬時に切り離す（Quarantine）仕組みがあれば、サービス全体の停止を防げる。

---

## 🏗️ アーキテクチャと防御コンポーネント

```text
security-architecture/09_zero_trust_ndr/
├── main.tf                      # GuardDuty, DNS Firewall, Traffic Mirror, Quarantine SG, SOAR
├── variables.tf                 # VPC ID, ENI ID, KMS Key, SOCフォレンジックCIDR
├── outputs.tf                   # 検知・隔離リソースの ARN / ID 出力
├── quarantine_lambda.py         # 侵害ホストを即時隔離する Python Lambda ロジック
├── test_quarantine_lambda.py    # 隔離ロジックの単体テストスイート
└── README.md                    # 本ドキュメント
```

```mermaid
flowchart TD
    subgraph Detection["1. 内部ネットワーク監視 & 異常検知 (NDR)"]
        GD["Amazon GuardDuty<br/>(VPC Flow Logs & DNS 機械学習検知)"]
        DNSFW["Route 53 Resolver DNS Firewall<br/>(C2/トンネリング遮断)"]
        Mirror["VPC Traffic Mirroring<br/>(基幹通信を NDR センサーへ複製)"]
    end

    subgraph EventRouter["2. 高精度イベント抽出"]
        EB["Amazon EventBridge<br/>(High/Critical Finding Filter: 7.0+)"]
        GD -->|Finding| EB
    end

    subgraph Containment["3. 自律封じ込め & 被害局所化 (SOAR)"]
        Lambda["zero-trust-auto-quarantine (Lambda)"]
        QSG["Quarantine SG<br/>(Egress 全遮断 / SOC SSH のみ)"]
        Server["侵害された社内サーバー"]

        EB -->|Trigger| Lambda
        Lambda -->|SG 置換| Server
        Server -.->|隔離適用| QSG
    end
```

---

## 🔍 主な機能

### 1. Amazon GuardDuty による内部トラフィック機械学習検知
- VPC Flow Logs および DNS Logs をバックグラウンドで常時解析。
- **内部ポートスキャン（Recon:EC2/Portscan）**、**C2通信（Backdoor:EC2/C&CActivity）**、**未知の外部IPへの異常送信（Trojan:EC2/DNSDataExfiltration）** を検知。

### 2. Route 53 Resolver DNS Firewall による L7 遮断
- 社内サーバーからの不審ドメイン・C2サーバー・Tor Exitノードへの名前解決をクエリレベルでブロック（`NODATA` 応答）。
- DNS トンネリングによる社内重要データの持ち出しを防止。

### 3. 基幹サーバー向け VPC Traffic Mirroring (NDR 連携)
- ALL.Net や Aime 等の最重要サーバーの ENI トラフィックを複製。
- セキュリティ監視アプライアンス（Zeek / Suricata）に転送し、平文・暗号プロトコルのディープパケットインスペクションを実施。

### 4. Quarantine SG による瞬時の自律隔離 (Blast Radius Containment)
- 脅威検知時、Lambda が対象インスタンスのセキュリティグループを `zero-trust-quarantine-sg` に差し替え。
- **Egress（外向き）通信は完全ゼロ（全拒否）**: C2通信の維持や他の社内サーバーへの横展開（East-West）を物理的に停止。
- **Ingress（内向き）は SOC 専用 CIDR の SSH (22) のみ許可**: フォレンジック・インシデント調査チームのみが安全にアクセス可能。
- **元々の SG 設定はタグに自動バックアップ**: 調査完了後に安全に元の状態に復旧可能。

---

## 🧪 単体テストと検証

```bash
# Lambda 隔離ロジックの単体テスト実行
python3 -m unittest security-architecture/09_zero_trust_ndr/test_quarantine_lambda.py

# Terraform 構文検証
cd security-architecture/09_zero_trust_ndr
terraform validate
```
