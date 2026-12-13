# 🛡️ Layer 10: Audit Logging, Tamper-Proof Preservation (WORM) & Forensic Analytics

クラウド・インフラストラクチャにおける**「監査ログの完全性保全（改竄防止・削除防止）」**および**「ユーザー行動調査・インシデントフォレンジック（UEBA）基盤」**を提供するモジュールです。

---

## 📌 背景と目的

インシデント対応において、「ログが残っていない」「攻撃者にログを消去・改竄された」「通常アクセスに見える大量照会のログから誰が犯人か特定できない」という事態は、調査を迷宮入りさせ、法的な説明責任（被害範囲の証明）を破綻させます。

### 本モジュールが解決する4大課題:

1. **証跡の改竄・消去防止 (WORM: Write Once, Read Many)**:
   - 攻撃者が管理者権限（root / Administrator）を奪取した場合でも、**一切の削除・上書きを物理的・論理的に拒否する `S3 Object Lock (COMPLIANCE モード)`** を適用。
2. **ログファイルの暗号学的完全性証明 (Log File Validation)**:
   - AWS CloudTrail のダイジェストファイル（SHA-256 / RSA 署名）により、保管中のログが1バイトたりとも改竄されていないことを数学的に証明。
3. **認証「後」の大量データ照会・持ち出しの追跡 (S3 Data Events)**:
   - 管理APIだけでなく、S3バケット内の個別オブジェクトに対するアクセス（`GetObject`, `PutObject`）を全量記録し、アフラック生命やデジタル庁GSSのような「正規操作を装った大量照会」の全容を特定。
4. **即時フォレンジック調査基盤 (Amazon Athena & UEBA SQL)**:
   - 数百万〜数億行のログから、インシデント発生時に「誰が・いつ・どのIPから・どのデータを抜き取ったか」を数秒〜数分でクエリ特定。

---

## 🏗️ 構成リソース

```text
security-architecture/10_audit_logging_forensics/
├── main.tf                 # KMS CMK, S3 Object Lock Vault, CloudTrail, Athena Workgroup
├── variables.tf            # 保持期間 (年数), 調査用ロール ARN
├── outputs.tf              # Vault Bucket ARN, Athena Workgroup 名
├── forensic_queries.sql    # 4大インシデント調査用 Athena SQL テンプレート集
├── test_forensics.py       # SQL構文 & WORM保全ポリシー単体テスト
└── README.md               # 本ドキュメント
```

---

## 🔍 主要機能と保全メカニズム

```mermaid
flowchart TD
    subgraph Sources["監査ログソース (Audit Sources)"]
        Mgmt["AWS 全リージョン管理イベント"]
        DataEvents["S3 データイベント (GetObject/PutObject)"]
        IAM["IAM / MFA / 権限変更イベント"]
    end

    subgraph Vault["改竄不可 ログ保管庫 (Immutable WORM Vault)"]
        CT["AWS CloudTrail<br/>・暗号学的ダイジェスト検証<br/>・専用 KMS CMK 暗号化"]
        S3Vault["S3 Object Lock Vault<br/>・COMPLIANCE モード (root削除不可)<br/>・Deny All Deletes バケットポリシー<br/>・HTTPS 通信強制"]
        CT --> S3Vault
    end

    subgraph Forensics["フォレンジック・UEBA 調査基盤 (Athena)"]
        Athena["Amazon Athena (secops-forensic-analytics)"]
        Catalog["Glue Data Catalog (security_forensic_db)"]
        SQL["forensic_queries.sql<br/>・大量照会特定<br/>・MFA変更後追跡<br/>・未許可横展開特定"]
        Athena --> Catalog
        Catalog --> S3Vault
        SQL --> Athena
    end

    Sources --> CT
```

### 1. S3 Object Lock (COMPLIANCE モード)
- `rule { default_retention { mode = "COMPLIANCE", years = var.log_retention_years } }`
- AWSアカウントの root ユーザーであっても、指定された保持期間内（デフォルト3年）はオブジェクトの削除・バージョンの消去ができません。
- バケットポリシーでも `s3:DeleteObject`, `s3:DeleteObjectVersion` を明示的 Deny（拒否）しています。

### 2. CloudTrail Log File Validation
- ログファイルが作成されるたびに、SHA-256 ハッシュとデジタル署名を含むダイジェストファイルが自動生成されます。
- `aws cloudtrail validate-logs` コマンドで、ログが改竄されていないことをいつでも監査機関に証明できます。

### 3. S3 データイベント（オブジェクトレベル監査）
- 機密データを保管するS3バケットに対する `GetObject` を全量監査。
- 「誰が何件の個人情報ファイルをダウンロードしたか」を完全に記録します。

---

## 🕵️‍♂️ インシデント調査用 SQL テンプレート ([`forensic_queries.sql`](forensic_queries.sql))

Athena ワークグループ `secops-forensic-analytics` から実行可能なプリセットクエリです。

1. **短時間での大量データ照会・ダウンロード調査 (アフラック・デンマーク事案対策)**:
   - 24時間以内に100回以上の S3 GetObject を実行したアカウント・IPアドレスを特定。
2. **MFA変更・パスワードリセット直後の行動追跡 (デジタル庁GSS・ShinyHunters対策)**:
   - 認証変更や権限昇格ポリシー付与の直後に不審な操作がないか特定。
3. **内部サーバー間・未知のIPからの管理API呼び出し調査 (セガフェイブ対策)**:
   - 内部ネットワークや予期しない外部IPから実行された EC2/KMS/SecretsManager の操作を特定。
4. **ログ設定の変更・停止試行の検知 (証跡隠滅対策)**:
   - `StopLogging`, `DeleteTrail`, `DeleteDetector` などの隠滅試行を特定。

---

## 🧪 単体テストと検証手順

```bash
# フォレンジッククエリ構文 & WORM保全ルールのテスト実行
python3 -m unittest security-architecture/10_audit_logging_forensics/test_forensics.py

# Terraform 構文検証
cd security-architecture/10_audit_logging_forensics
terraform validate
```
