# AWS Emulator × Terraform CI 検証 PoC

AWSが公式にリリースしたローカルAWS APIエミュレータ **「AWS Emulator」** を用い、CI（GitHub Actions）およびローカル環境で Terraform のライフサイクル（init / plan / apply / destroy）を高速・安全に実行するための検証スタックです。

参考記事: [DevelopersIO - AWS Emulator がリリースされたので試してみた](https://dev.classmethod.jp/articles/aws-emulator-local-try/)

---

## 1. 概要と背景

従来のローカル検証（LocalStack等）と比較して、AWS Emulator は以下の特徴を持ちます：

* **超高速・軽量**:
  - Rust製ネイティブバイナリとして動作。
  - 起動時間: **約0.25秒**（実測値）
  - アイドル時メモリ消費: **約170MB**
* **公式 API モデルベース**:
  - AWS公式の公開APIモデル（Smithy）から自動生成。未実装APIは HTTP 501 `NotImplemented` を明示返却。
* **CI との高い親和性**:
  - Ubuntu/Debian環境（GitHub Actionsランナー）であれば、公式 `.deb` パッケージを直接インストールして数秒でテストを開始可能。

---

## 2. 検証対象リソース

本ディレクトリ（`examples/aws_emulator_poc`）では、以下の代表的なAWSリソースを検証対象として定義しています：

| サービス | リソース種別 | 検証内容 |
| :--- | :--- | :--- |
| **Amazon S3** | `aws_s3_bucket`, `aws_s3_bucket_versioning`, `aws_s3_object` | バケット作成、バージョニング有効化、JSONメタデータオブジェクト配置 |
| **Amazon DynamoDB** | `aws_dynamodb_table` | オンデマンド課金モード（PAY_PER_REQUEST）、複合キー（PK/SK）テーブル作成 |
| **Amazon SQS** | `aws_sqs_queue` | 標準キュー作成、保持期間・可視性パラメータ検証 |
| **AWS SSM** | `aws_ssm_parameter` | パラメータストアへのエンドポイント設定値の登録 |
| **AWS IAM** | `aws_iam_role`, `aws_iam_role_policy` | サービス信頼ポリシーおよびインラインポリシーの紐付け |

---

## 3. Terraform 設定のポイント

AWS Emulator はデフォルトで `https://127.0.0.1:9297` で待受を行い、起動時に一時証明書 (`ca.pem`) と一時認証情報を `~/.aws/emulator/9297/` に生成します。

```hcl
provider "aws" {
  region                      = "us-east-1"
  skip_credentials_validation = true
  skip_metadata_api_check     = true
  skip_requesting_account_id  = true
  s3_use_path_style           = true
  insecure                    = true # または AWS_CA_BUNDLE を指定
}
```

Terraform AWS Provider (v5.0+) は環境変数 `AWS_ENDPOINT_URL` を自動認識するため、実行時に以下を設定するだけで全サービスのエンドポイントがエミュレータへ向きます：

```bash
export AWS_ENDPOINT_URL=https://127.0.0.1:9297
```

---

## 4. ローカルでの実行方法

### 4.1. AWS Emulator の起動
```bash
# Docker またはネイティブバイナリで起動
./scripts/run_local_emulator.sh
```

### 4.2. Terraform ライフサイクルのテスト
```bash
# 一連の init -> validate -> plan -> apply -> CLI確認 -> destroy を自動実行
./scripts/test_lifecycle.sh
```

---

## 5. CI (GitHub Actions) での実行

[`.github/workflows/aws-emulator-terraform-ci.yml`](../../.github/workflows/aws-emulator-terraform-ci.yml) により、PR作成時および push 時に以下が自動実行されます：

1. `ubuntu-latest` ランナー上で `aws-emulator` debパッケージをダウンロード & 起動
2. エミュレータのヘルスチェック（ミリ秒単位で待機完了）
3. Terraform のインストール（`.terraform-version` に準拠）
4. `terraform init` / `plan` / `apply`
5. AWS CLI によるリソース照会（S3, DynamoDB, SQS, SSM）
6. `terraform destroy`
7. パフォーマンス計測サマリーの出力

---

## 6. 注意点・制約事項

* **IAM ポリシー評価**:
  - AWS Emulator は開発/テスト用のエミュレーションを目的としているため、厳密な IAM 評価ロジックや権限拒否（Deny）の評価は実AWS環境とは異なりバイパスされます。認可セキュリティテストには利用しないでください。
* **Fidelity（再現度）**:
  - 一部の高度な機能（特定のイベント通知やストリーム連携など）は HTTP 501 `NotImplemented` となる場合があります。各APIの対応状況はAWS公式の Fidelity レポートを参照してください。
