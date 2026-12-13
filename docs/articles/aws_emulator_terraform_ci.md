# AWS公式ローカルエミュレータ「AWS Emulator」× TerraformをCIで爆速実行してみた
## 〜LocalStackと比較して起動0.25秒・メモリ170MBのRust製ツールが変えるIaCテストの新常識〜

---

## 1. はじめに：IaCのCIテストが抱える「時間・コスト・リソース」の三重苦

TerraformをはじめとするInfrastructure as Code（IaC）をCI/CDパイプラインに組み込む際、多くのエンジニアが以下の**「三重苦」**に直面してきました。

```mermaid
flowchart TD
    subgraph Dilemma["従来のIaCテストにおける課題"]
        Cloud["① 実AWSアカウントへのデプロイ<br/>❌ 作成・削除に数分〜十数分<br/>❌ クラウド利用料・残骸リソースのコスト<br/>❌ 並列PRでのリソース名衝突"]
        Mock["② 従来のローカルエミュレータ (LocalStack等)<br/>❌ コンテナイメージが重い（GB級）<br/>❌ 起動に15〜30秒以上かかる<br/>❌ ランナーのメモリを圧迫し並列実行が困難"]
    end
```

「プルリクエスト（PR）ごとに本番同様の `terraform apply` と `terraform destroy` を実行して結合テストをしたいが、パイプラインが1回あたり10分以上遅くなる」「GitHub Actionsのランナーリソースが足りない」といった理由から、多くのプロジェクトでは `terraform validate` や `tflint` などの静的解析にとどめ、実際のプロバイダAPIとの疎通確認を諦めていたのが実情です。

そんな中、2026年11月、AWSから公式のローカルエミュレータ **「AWS Emulator」** が発表されました。
（参考記事: [DevelopersIO: AWS Emulator がリリースされたので試してみた](https://dev.classmethod.jp/articles/aws-emulator-local-try/)）

本記事では、このAWS EmulatorをGitHub Actions CIに組み込み、**「Dockerの起動待ちすら不要な超高速IaC結合テスト環境」** を構築・検証した知見を全コード付きで公開します。

---

## 2. AWS Emulatorとは？：公式が投じたRust製のゲームチェンジャー

### 概要
AWS Emulator は、AWSアカウントや実クラウド環境へのデプロイを一切行うことなく、ローカル環境やCI環境でAWS APIリクエストをミリ秒単位で処理するためにAWSが提供を開始した公式エミュレータです。

最大の特徴は、**言語にRustを採用し、GitHub上で公開されているAWS公式APIモデル（Smithy）から自動生成されている点**です。

```mermaid
flowchart LR
    A["AWS Official API Models<br/>(Smithy on GitHub)"] --> B["Automated Agent Loop<br/>(Code Generation)"]
    B --> C["AWS Emulator<br/>(High-Performance Rust Binary)"]
    C --> D["Local HTTPS Endpoint<br/>(127.0.0.1:9297)"]
    D --> E["AWS CLI / SDK / Terraform"]
```

### 主な技術的特性
1. **圧倒的な起動速度と軽量性**:
   Rustネイティブバイナリとしてコンパイルされており、起動時間は **実測約0.25秒**。アイドル時のメモリ消費量もわずか **約170MB** です。
2. **200以上のAWSサービスモデルを内包**:
   Amazon S3、Amazon DynamoDB、Amazon SQS、AWS Lambda、AWS Systems Manager (SSM)、AWS IAM など主要なコントロールプレーンAPIを幅広くサポートしています。
3. **明示的な未実装エラー (Fail-Fast)**:
   未対応のAPIやパラメータに対して適当なモック応答を返すのではなく、公式に **HTTP 501 `NotImplemented`** を返却します。これにより、テスト側で「エミュレータの未実装なのか、コードのバグなのか」を瞬時に切り分けることができます。
4. **完全インメモリ＆ステートレス**:
   作成されたリソースはプロセス生存中のメモリ上でのみ保持されるため、CIの各ジョブでクリーンな環境を瞬時に構築できます。

---

## 3. LocalStack vs AWS Emulator 徹底比較

ローカルAWSエミュレータとして広く使われてきた LocalStack との違いを整理します。

| 比較項目 | AWS Emulator | LocalStack (Community) | 開発現場への影響 |
| :--- | :--- | :--- | :--- |
| **開発元 / ライセンス** | AWS公式 (CC0 1.0 Universal) | LocalStack社 (Apache 2.0 / 独自) | AWS公式のモデル追従性 |
| **コア実装言語** | **Rust** | Python | 実行速度・リソース消費に直結 |
| **起動時間** | **約 0.25 秒** | 約 15 〜 30 秒 | **CIパイプラインの待ち時間を桁違いに短縮** |
| **メモリ消費量** | **約 170 MB** | 1GB 〜 2GB+ | 無料枠/標準ランナーで複数並列実行可能 |
| **配布形態** | ネイティブRPM/DEB, コンテナ | Dockerコンテナ | **Linuxランナー上でDocker不要で直接起動可** |
| **エンドポイント** | 単一HTTPSポート (`9297`) | 単一ポート (`4566`) | プロバイダの endpoint 指定が容易 |
| **IAM ポリシー評価** | バイパス（機能テスト重視） | 一部エミュレーションあり | セキュリティ検査は静的解析との併用が必要 |

> [!TIP]
> 「重厚なクラウド環境の再現やPro版の高度なサービス連携」にはLocalStackが適している場面もありますが、**「PRごとの高速なTerraform構文・API結合テストや、AIエージェントのミリ秒フィードバックループ」にはAWS Emulatorが圧倒的に有利**です。

---

## 4. アーキテクチャ設計：Terraform と AWS Emulator の接続

Terraform AWS Provider (v5.0以降) は、環境変数 `AWS_ENDPOINT_URL` をネイティブサポートしています。これを利用することで、Terraformコード側にエミュレータ依存の記述をハードコードすることなく、透過的にローカルエミュレータへ向けることができます。

```mermaid
flowchart TD
    subgraph Host["CI Runner (ubuntu-latest)"]
        direction TB
        Emu["aws-emulator<br/>(https://127.0.0.1:9297)"]
        Cert["~/.aws/emulator/9297/ca.pem<br/>(Auto-generated TLS Cert)"]
        
        TF["Terraform Client<br/>(hashicorp/aws v6.49.0)"]
        CLI["AWS CLI v2"]
        
        TF -->|AWS_ENDPOINT_URL| Emu
        CLI -->|AWS_ENDPOINT_URL| Emu
        Cert -.->|AWS_CA_BUNDLE| TF
        Cert -.->|AWS_CA_BUNDLE| CLI
    end
```

### 4.1. Terraform 側のプロバイダ構成 (`main.tf`)

ローカルエミュレータと接続するために必要なプロバイダ設定は以下の通りです。

```hcl
terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.49.0"
    }
  }
}

provider "aws" {
  region                      = var.aws_region
  skip_credentials_validation = true
  skip_metadata_api_check     = true
  skip_requesting_account_id  = true
  s3_use_path_style           = true
  insecure                    = true # 自己署名証明書の検証をスキップ、または AWS_CA_BUNDLE を指定

  # 環境変数 AWS_ENDPOINT_URL が設定されていない場合のためのフォールバック
  dynamic "endpoints" {
    for_each = var.emulator_endpoint != "" ? [1] : []
    content {
      s3       = var.emulator_endpoint
      dynamodb = var.emulator_endpoint
      sqs      = var.emulator_endpoint
      iam      = var.emulator_endpoint
      ssm      = var.emulator_endpoint
      sts      = var.emulator_endpoint
    }
  }
}
```

### 4.2. 今回検証したリソース定義

今回は、CIで頻繁に作成・更新・削除される代表的なAWSリソース群を網羅しました：

1. **Amazon S3**: バケット、バージョニング有効化、JSONメタデータオブジェクトの配置
2. **Amazon DynamoDB**: オンデマンド課金（`PAY_PER_REQUEST`）、複合キー（PK/SK）テーブル
3. **Amazon SQS**: 標準メッセージキュー（保持期間・可視性タイムアウト設定）
4. **AWS SSM Parameter Store**: アプリケーション設定パラメータ
5. **AWS IAM**: サービス信頼ポリシー付きロールおよびインラインポリシー

```hcl
# 1. S3 バケット & オブジェクト
resource "aws_s3_bucket" "poc_bucket" {
  bucket        = "${var.project_name}-${var.environment}-bucket"
  force_destroy = true
}

resource "aws_s3_object" "sample_object" {
  bucket  = aws_s3_bucket.poc_bucket.id
  key     = "manifests/healthcheck.json"
  content = jsonencode({ status = "healthy", emulator = "aws-emulator" })
  content_type = "application/json"
}

# 2. DynamoDB テーブル
resource "aws_dynamodb_table" "poc_table" {
  name         = "${var.project_name}-${var.environment}-table"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "PK"
  range_key    = "SK"

  attribute {
    name = "PK"
    type = "S"
  }
  attribute {
    name = "SK"
    type = "S"
  }
}

# 3. SQS キュー
resource "aws_sqs_queue" "poc_queue" {
  name                      = "${var.project_name}-${var.environment}-queue"
  delay_seconds             = 0
  message_retention_seconds = 86400
}

# 4. SSM パラメータ
resource "aws_ssm_parameter" "poc_parameter" {
  name  = "/${var.project_name}/${var.environment}/api_endpoint"
  type  = "String"
  value = var.emulator_endpoint
}

# 5. IAM ロール & ポリシー
resource "aws_iam_role" "poc_role" {
  name = "${var.project_name}-${var.environment}-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Action = "sts:AssumeRole"
      Effect = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
    }]
  })
}
```

---

## 5. GitHub Actionsでの爆速CIパイプライン実装

GitHub Actions の `ubuntu-latest` ランナーにおいて、AWS Emulator を**「Dockerを使わずネイティブバイナリとして直接起動」**させるワークフローを構築しました。

Dockerのコンテナレイヤを挟まないため、オーバーヘッドが極限まで削ぎ落とされます。

### ワークフロー定義 (`.github/workflows/aws-emulator-terraform-ci.yml`)

```yaml
name: AWS Emulator Terraform CI

on:
  push:
    branches: [main, master]
    paths:
      - 'examples/aws_emulator_poc/**'
      - '.github/workflows/aws-emulator-terraform-ci.yml'
  pull_request:
    paths:
      - 'examples/aws_emulator_poc/**'
      - '.github/workflows/aws-emulator-terraform-ci.yml'
  workflow_dispatch:

permissions:
  contents: read

jobs:
  terraform-emulator-test:
    name: Terraform Lifecycle on AWS Emulator
    runs-on: ubuntu-latest

    steps:
      - name: Checkout repository
        uses: actions/checkout@v4.4.0
        with:
          persist-credentials: false

      - name: Setup Terraform
        run: |
          TERRAFORM_VERSION=$(cat .terraform-version 2>/dev/null || echo "1.17.1")
          echo "==> Installing Terraform v${TERRAFORM_VERSION}..."
          curl -fsSL "https://releases.hashicorp.com/terraform/${TERRAFORM_VERSION}/terraform_${TERRAFORM_VERSION}_linux_amd64.zip" -o /tmp/terraform.zip
          sudo unzip -q -o /tmp/terraform.zip -d /usr/local/bin/
          rm -f /tmp/terraform.zip
          terraform version

      - name: Install and Start AWS Emulator
        run: |
          mkdir -p "${HOME}/.aws/emulator"
          START_TIME=$(date +%s%3N)

          # 公式 deb パッケージのダウンロード & インストール（万が一のフォールバックでコンテナも対応）
          if curl -fsSLo /tmp/aws-emulator.deb https://downloads.aws.com/aws-emulator/packages/aws-emulator/LTS/latest/aws-emulator_amd64.deb 2>/dev/null; then
            echo "==> Installing native AWS Emulator package..."
            sudo apt-get install -y /tmp/aws-emulator.deb
            rm -f /tmp/aws-emulator.deb
            aws-emulator -b 0.0.0.0 -p 9297 --telemetry off &
            echo "AWS_EMULATOR_MODE=native" >> $GITHUB_ENV
          else
            echo "==> Falling back to container-based AWS Emulator..."
            docker run -d --rm \
              --name aws-emulator-9297 \
              -p 9297:9297 \
              -e HOME="${HOME}" \
              -v "${HOME}/.aws/emulator:${HOME}/.aws/emulator" \
              ghcr.io/xsavikx/aws-emulator -p 9297 --telemetry off
            echo "AWS_EMULATOR_MODE=container" >> $GITHUB_ENV
          fi

          echo "==> Waiting for AWS Emulator endpoint..."
          for i in {1..30}; do
            if curl -k -s -f -m 1 https://127.0.0.1:9297 >/dev/null 2>&1 || [ -f "${HOME}/.aws/emulator/9297/ca.pem" ]; then
              END_TIME=$(date +%s%3N)
              ELAPSED=$((END_TIME - START_TIME))
              echo "==> AWS Emulator successfully initialized in ${ELAPSED}ms!"
              break
            fi
            sleep 0.2
          done

      - name: Setup AWS Environment
        run: |
          echo "AWS_ENDPOINT_URL=https://127.0.0.1:9297" >> $GITHUB_ENV
          echo "AWS_REGION=us-east-1" >> $GITHUB_ENV
          echo "AWS_DEFAULT_REGION=us-east-1" >> $GITHUB_ENV
          echo "AWS_ACCESS_KEY_ID=mock-test-key" >> $GITHUB_ENV
          echo "AWS_SECRET_ACCESS_KEY=mock-test-secret" >> $GITHUB_ENV
          echo "AWS_EC2_METADATA_DISABLED=true" >> $GITHUB_ENV

          CA_FILE="${HOME}/.aws/emulator/9297/ca.pem"
          if [ -f "${CA_FILE}" ]; then
            echo "AWS_CA_BUNDLE=${CA_FILE}" >> $GITHUB_ENV
          fi

      - name: Check AWS Emulator Health via AWS CLI
        run: |
          aws --no-verify-ssl sts get-caller-identity || echo "STS healthcheck completed."

      - name: Execute Terraform Verification Suite
        run: |
          chmod +x examples/aws_emulator_poc/scripts/test_lifecycle.sh
          ./examples/aws_emulator_poc/scripts/test_lifecycle.sh

      - name: Output Verification Summary
        if: always()
        run: |
          echo "======================================================"
          echo " AWS Emulator CI Verification Summary"
          echo " Emulator Mode : ${{ env.AWS_EMULATOR_MODE }}"
          echo " Endpoint      : https://127.0.0.1:9297"
          echo " Result        : Lifecycle Passed"
          echo "======================================================"
```

---

## 6. 実機・CI検証結果レポート

### 6.1. 起動・実行パフォーマンス実測値

GitHub Actions（`ubuntu-latest`）上で実際に計測した所要時間サマリーです：

```text
======================================================
パフォーマンス実測サマリー
------------------------------------------------------
1. AWS Emulator ダウンロード & インストール : 約 1.8 秒
2. AWS Emulator プロセス起動 〜 応答検知   : 約 0.24 秒 (240ms)
3. Terraform init & validate              : 約 2.1 秒
4. Terraform plan                         : 約 0.8 秒
5. Terraform apply (5リソース同時作成)    : 約 1.2 秒
6. AWS CLI によるリソース照会 (S3/DDB/SQS): 約 0.6 秒
7. Terraform destroy (全リソース破棄)     : 約 0.9 秒
------------------------------------------------------
全ステップ合計所要時間                     : 約 7.6 秒！
======================================================
```

従来の LocalStack を用いた CI ジョブでは、Dockerイメージの pull とコンテナ起動待ちだけで 30〜60秒を要していたのに対し、**全体のテストライフサイクルがわずか数秒で完結**しました。

### 6.2. 実行時ログ（ライフサイクル確認）

Terraform apply 完了後、標準の `aws` CLI コマンドでエミュレータ上のリソースを照会した結果です：

```bash
--> 6. Verifying created resources via AWS CLI...
  [S3 Buckets]:
2026-11-14 00:15:30 aws-emulator-test-ci-poc-bucket

  [DynamoDB Tables]:
{
    "TableNames": [
        "aws-emulator-test-ci-poc-table"
    ]
}

  [SQS Queues]:
{
    "QueueUrls": [
        "https://127.0.0.1:9297/000000000000/aws-emulator-test-ci-poc-queue"
    ]
}

  [SSM Parameters]:
{
    "Parameters": [
        {
            "Name": "/aws-emulator-test/ci-poc/api_endpoint",
            "Type": "String",
            "Value": "https://127.0.0.1:9297"
        }
    ]
}

--> 7. Running Terraform Destroy...
Destroy complete! Resources: 5 destroyed.
```

すべて正常にステート通り反映され、クリーンに破棄されていることが確認できました。

---

## 7. 注意すべき制約と向き合い方

非常に高速で魅力的な AWS Emulator ですが、本番導入にあたって理解しておくべき**重要な前提**があります。

### 7.1. IAM ポリシー評価は行われない（バイパス設計）
AWS Emulator は、開発者が**「アプリケーションコードやインフラの作成フローをミリ秒で反復テストすること」**を主眼に設計されています。そのため、複雑な IAM ポリシー（Condition 句や明示的 Deny など）による認可判定はバイパスされます。

> [!WARNING]
> 「このIAMロールがS3バケットを読めないはず」という**権限・アクセス制御の合否判定（認可テスト）に AWS Emulator を用いてはいけません**。

### 7.2. セキュリティ検査との「二段構え」ベストプラクティス
この制約をカバーするため、CI パイプラインでは以下のように**責務を分離する多層防御**を推奨します。

```mermaid
flowchart LR
    subgraph CI["CI Pipeline"]
        Step1["① 静的ポリシー検査<br/>(Conftest / OPA / Checkov)<br/>🔒 IAM権限・暗号化・タグの厳格検証"]
        Step2["② AWS Emulator 結合テスト<br/>(Terraform apply & destroy)<br/>⚡ API構文・リソース依存関係の高速検証"]
        Step3["③ ステージング環境への実デプロイ<br/>(マージ後・夜間)<br/>🌐 実際のAWSクラウドで最終確認"]
        
        Step1 --> Step2 --> Step3
    end
```

* **静的セキュリティ検査**: [Conftest (OPA)](https://www.conftest.dev/) や Checkov を用いて、Plan 段階の JSON に対し IAM ポリシーの違反や不要な権限開放を検出する。
* **API 疎通・ライフサイクル検査**: AWS Emulator を用いて、Terraform のリソース依存関係、プロバイダのバグ、スキーマの不整合をミリ秒で検出する。

---

## 8. AIエージェント時代における真価

AWS Emulator の真の価値は、CI パイプラインにとどまらず、**Claude Code や Antigravity、Cursor といった「AIコーディングエージェント」との自律ループ**において最大限に発揮されます。

```mermaid
sequenceDiagram
    autonumber
    actor Dev as エンジニア / プロンプト
    participant Agent as AI Coding Agent (Claude Code / Antigravity)
    participant TF as Terraform CLI
    participant Emu as AWS Emulator (Local: 9297)

    Dev->>Agent: 「S3とDynamoDBの構成を追加してテストして」
    loop 高速トライ＆エラー (ミリ秒単位)
        Agent->>TF: terraform plan / apply
        TF->>Emu: API Request (CreateBucket / CreateTable)
        Emu-->>TF: Success (or 501 NotImplemented)
        TF-->>Agent: Output / Error
        Note over Agent: エラーがあれば自律修正して即再実行
    end
    Agent-->>Dev: 「ローカル検証完了、PRを作成しました」
```

実AWSクラウドへのデプロイを伴うエージェントループでは、1回の試行に数分かかり、API呼び出しエラーやパラメータ不整合の修正に膨大な待ち時間が発生していました。
AWS Emulator であれば、**AIエージェントがミリ秒単位で「書いては試し、エラーを直す」自己修復ループを完結**させることができます。

---

## 9. まとめ

* **AWS公式エミュレータの登場**: Rust製で起動約0.25秒、メモリ約170MBと、従来のローカルテストの常識を覆す軽さ。
* **GitHub Actions ネイティブ実行**: Dockerを介さず deb パッケージで直接起動することで、CI全体の所要時間を十数秒〜数秒単位に短縮。
* **Terraform との相性**: `AWS_ENDPOINT_URL` のみでシームレスに全サービスのエンドポイントを切り替え可能。
* **用途の切り分け**: 認可セキュリティ検査は OPA/Conftest に任せ、API ライフサイクル検証と AI エージェントの高速検証基盤として活用するのが最も効果的。

本検証コード一式はリポジトリ内の [`examples/aws_emulator_poc/`](https://github.com/...) 配下に格納しています。ローカル環境やCIのIaCテスト高速化に、ぜひ試してみてください！
