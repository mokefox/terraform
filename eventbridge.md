# EventBridge + Lambda で AWS セキュリティインシデントを自動修復する 〜安全に倒すための設計思想と実践〜

「S3 バケットがなぜか全公開されていた」  
「身に覚えのない IAM ユーザーが作られている」  
「気づいたら Security Group に `0.0.0.0/0` が追加されていた」

インフラを運用していると、冷や汗をかくような設定変更に遭遇することがあります。翌日の定期レビューや週次の棚卸しで気づいたのでは、すでに被害が拡大しているかもしれません。

そこで思い浮かぶのが、**AWS CloudTrail** で API 呼び出しを記録し、**Amazon EventBridge** から **AWS Lambda** をキックして、即座に設定を元に戻す「自動修復」の仕組みです。

しかし、いざ作ろうとすると、現場では次のような壁にぶつかります。

> 「正当なリリース作業まで巻き込んで壊してしまわないか？」  
> 「修復処理がトリガーになって、無限ループで Lambda が回り続けたらどうしよう……」

自動修復は、単に「検知して元に戻せば終わり」という単純なものではありません。この記事では、私たちが実際の運用を見据えてどのように境界線を設定し、**自己ループ・重複実行・部分失敗・誤修復といったリスクにどう向き合っていくべきか、その「設計の考え方」** をコードとともに共有したいと思います。

```mermaid
flowchart TD
    CT1["CloudTrail"] --> EB1["EventBridge"]
    EB1 --> L1["Lambda"]
    L1 -->|"修復 API 実行"| CT2["CloudTrail"]
    CT2 --> EB2["EventBridge"]
    EB2 --> L2["Lambda"]
    L2 -.->|"修復 API (無限ループの罠)"| CT2

    style L2 stroke:#f66,stroke-width:2px,stroke-dasharray: 5 5
```

> [!NOTE]
> 本稿で掲載しているコードは実装アイデアの解説用サンプルです。本番環境へ適用される際は、ご自身の組織のポリシーや検証環境に合わせて、API パラメータ、IAM 権限、イベント配送のテストを十分に行ってください。

---

## 1. 何を自動修復すべきか？ 〜自動化の境界線を引く〜

最初にお伝えしたい最も大切な考え方は、**「すべてのセキュリティインシデントを一気に自動修復しようとしない」** ということです。

何でもかんでも機械任せにすると、開発者の正当な緊急作業を阻害したり、誤判定で大規模な障害を引き起こしたりします。まずは以下の 5 つの条件をすべて満たせるものだけに絞り込むのが、安全な運用の第一歩です。

- **違反をルールベースで明確に判定できるか？**（曖昧な文脈判断を要しない）
- **修復方法と対象リソースを一意に特定できるか？**（巻き添え事故を防げる）
- **万が一誤判定が起きても、影響を局所化できるか？**
- **何回リトライしても安全に完了するか？（冪等性）**
- **例外や許可リスト（Allowlist）をコードで明示できるか？**

今回は、この基準に照らし合わせて次の 3 つのシナリオを対象に考えてみます。

| ケース | 検知イベント | アプローチの考え方 |
| :--- | :--- | :--- |
| **Security Group の危険なインバウンド** | `AuthorizeSecurityGroupIngress` | 今回追加された違反ルールだけを特定してピンポイント削除する |
| **S3 バケットポリシーの変更** | `PutBucketPolicy`<br>`DeleteBucketPolicy` | ポリシーの良し悪しを深追いせず、組織標準の Public Access Block（PAB）を再適用する |
| **許可されていない IAM ユーザーの作成** | `CreateUser`<br>`CreateLoginProfile` | 証跡保全のためユーザー自体は削除せず、Deny ポリシー付与・キー無効化で「安全に封じ込める」 |

### 「API 呼び出し ＝ セキュリティ違反」ではない
ここで意識しておきたいのは、**「API が呼ばれたこと」と「違反が発生したこと」は別物**だという点です。

例えば、`PutBucketPolicy` は正当なアクセス権限の更新でも日常的に呼ばれます。イベント名だけを見て「バケットポリシーを消してしまえ！」と実装してしまうと大事故になりますよね。

また S3 の場合、「ポリシーの中身を完璧に構文解析してパブリックかどうか判定する」のは非常に複雑です。そのため今回は、「管理対象バケットであれば、Public Access Block（PAB）を常に全有効にしておく」という**運用のベースラインを強制するアプローチ**をとっています。この「どこまでを割り切るか」の判断も、自動修復では重要な視点です。

---

## 2. 全体アーキテクチャの考え方

まずは全体の鳥瞰図を見てみましょう。

```mermaid
flowchart TD
    CT["CloudTrail\n(API 操作ログ記録)"] --> EB["EventBridge\n(イベントルーティング)"]
    EB -->|"ルールフィルタリング\n(検知対象外 API は除外)"| Lambda["Lambda\n(自動修復エンジン)"]
    
    subgraph LambdaProcessing["Lambda 内部処理フロー"]
        direction TB
        Auth["実行主体・イベント内容の検証\n(自己イベントの除外)"] --> Dispatch{API ディスパッチ}
        Dispatch -->|"SG"| SG["対象ルール特定 & ピンポイント削除"]
        Dispatch -->|"S3"| S3["PAB 検査 & 再適用"]
        Dispatch -->|"IAM"| IAM["Allowlist 判定後に安全な封じ込め"]
    end
    
    Lambda --> LambdaProcessing
    LambdaProcessing --> CW["CloudWatch Logs / SNS 通知"]
```

### 失敗の種類を「配送層」と「実行層」で分けて捉える

自動化を組む際、エラーハンドリングをひと括りにしてしまいがちですが、実は 2 つの異なる失敗が存在します。

1. **EventBridge から Lambda への配送失敗**（権限不足やスロットリングなど）
2. **Lambda 関数が起動した後の処理失敗**（ロジックの例外や AWS API のタイムアウトなど）

これらを混同せず、それぞれのレイヤーに応じた Dead Letter Queue（DLQ）を用意してあげるのが堅牢な設計のコツです。

```mermaid
flowchart TD
    subgraph DeliveryFailure["1. EventBridge 配送層"]
        EB["EventBridge"] -->|"配送失敗 (Retry超過)"| EBDLQ["EventBridge DLQ (SQS)"]
    end

    subgraph FunctionFailure["2. Lambda 実行層"]
        L["Lambda 関数"] -->|"関数実行失敗 (Exception)"| LRetry["Lambda 再試行 (非同期)"]
        LRetry -->|"再試行後も失敗"| LDLQ["Lambda 失敗先 / DLQ (SQS)"]
    end

    EB -.->|"非同期呼び出し"| L
```

> [!WARNING]
> EventBridge のターゲット側で retry_policy や DLQ を設定したからといって、Lambda 関数の中で起きたエラーまで救えるわけではありません。Lambda 側の「非同期呼び出しエラー設定（Event Invoke Config）」もセットで考えていきましょう。

### 最も警戒すべき「自己ループ」を防ぐ工夫

自動修復で一番恐ろしいのは、**修復処理が起こした API 変更を EventBridge が再び検知して、自分自身を呼び出し続けてしまうループ現象**です。

これを確実に断ち切るために、私たちは「二重のガードレール」を意識します。

1. **【第一防衛線】EventBridge 側で、検知 API と修復 API を明確に分離する**
2. **【第二防衛線】Lambda 側で、実行主体（Principal）が自分自身でないかをチェックする**

| 対象 | 検知対象にする API | 修復で呼び出す API（検知対象外にする） |
| :--- | :--- | :--- |
| **Security Group** | `AuthorizeSecurityGroupIngress` | `RevokeSecurityGroupIngress` |
| **S3** | `PutBucketPolicy` / `DeleteBucketPolicy` | `PutPublicAccessBlock` |
| **IAM** | `CreateUser` / `CreateLoginProfile` | `PutUserPolicy` / `DeleteLoginProfile` / `UpdateAccessKey` |

修復 API を EventBridge のルールに最初から含めない設計にすることで、物理的にループの芽を摘んでおきます。Lambda 側の自己チェックは、万が一将来のルール追加でミスがあった場合のバックアップとして機能させます。

---

## 3. なぜ 1 つの Lambda に統合するのか？

修復対象（SG、S3、IAM）ごとに個別の Lambda 関数を作る構成も考えられます。ですが今回は、共通の自動修復基盤として 1 つの Lambda に処理をまとめています。

なぜそうするのか、メリットとトレードオフを共有します。

### 1 つにまとめるメリット
- **共通基盤の統一**: ログ出力形式、SNS 通知、CloudWatch アラーム設定を 1 箇所で管理できる
- **多層防御の共通化**: CloudTrail イベントのパースや自己イベントの除外ロジックを一貫して適用できる
- **テスト運用の容易さ**: テストハーネスや CI/CD パイプラインをシンプルに保てる

### 意識しておきたいトレードオフ
もちろん、1 つにまとめることで Lambda の実行ロールが持つ IAM 権限が広がりがちになります。また、1 つのバグが他の修復機能に波及する恐れもあります。

> [!IMPORTANT]
> 「1 つに集約すること」そのものが正義ではありません。修復対象が 10 も 20 も増えたり、機密性の高いシステムで権限分離を極限まで突き詰めたい場合は、機能ごとに Lambda を分割するアプローチを検討してください。大切なのは**チームの運用規模に合ったバランスを見極めること**です。

---

## 4. SSM Automation ではなく EventBridge + Lambda を選ぶ理由

「AWS Config + Systems Manager（SSM）Automation の組み合わせじゃダメなの？」という疑問を持つ方も多いと思います。もちろん SSM Automation も非常に強力な選択肢です。

それぞれの特徴を比較してみましょう。

| 観点 | SSM Automation | EventBridge + Lambda |
| :--- | :--- | :--- |
| **起動トリガー** | AWS Config 評価結果 / 手動など | CloudTrail の API コールイベント |
| **処理ロジック** | YAML による Runbook 定義 | Python などの汎用プログラミング言語 |
| **条件分岐の柔軟性** | シンプルな定型フロー向け | 例外条件や Allowlist などを自在に記述可能 |
| **通知・連携** | 別サービス（EventBridge等）と組み合わせ | コード内で自由に一気通貫処理が可能 |
| **テストのしやすさ** | AWS 上での動作確認が主 | ローカル環境で pytest による単体テストが容易 |
| **得意な領域** | 枯れた標準運用手順の実行 | **文脈に応じた柔軟かつリアルタイムな判定** |

SSM Automation は「AWS 公式のベストプラクティスにそのまま乗っかりたいとき」に最高です。一方、今回のように「特定のタグがあるものは除外したい」「この IAM ロールからの変更なら許可したい」といった**細やかな組織固有のルールを組み込みたい場合は、EventBridge + Lambda の方が直感的でメンテナンスしやすい**と感じています。

---

## 5. Lambda の実装：ディスパッチと多層防御

それでは、実際の Python（`boto3`）コードを見ながら設計ポイントを紐解いていきましょう。

### 5.1 エントリポイントとディスパッチ

まずは受け取ったイベントを整然と振り分けるディスパッチ処理です。

```python
import json
import logging
import os

import boto3

logger = logging.getLogger()
logger.setLevel(logging.INFO)

ec2 = boto3.client("ec2")
s3 = boto3.client("s3")
iam = boto3.client("iam")

EXCLUDE_BUCKETS = set(
    json.loads(os.environ.get("EXCLUDE_BUCKETS", "[]"))
)

ALLOWED_PRINCIPALS = set(
    json.loads(os.environ.get("ALLOWED_PRINCIPALS", "[]"))
)

REMEDIATION_ROLE_ARN = os.environ.get(
    "REMEDIATION_ROLE_ARN", ""
)


def handler(event, context):
    detail = event.get("detail", {})

    if not isinstance(detail, dict):
        raise ValueError("Invalid CloudTrail event: detail is missing or not a dict")

    # 1. 自身が発火させた修復イベントなら即座にスキップ
    if is_self_invocation(detail):
        logger.warning("Skipped event generated by remediation role itself")
        return {"status": "self_event_skipped"}

    event_source = detail.get("eventSource", "")
    event_name = detail.get("eventName", "")

    # 2. イベント種別に応じたハンドラーへディスパッチ
    dispatch = {
        ("ec2.amazonaws.com", "AuthorizeSecurityGroupIngress"):
            handle_sg,

        ("s3.amazonaws.com", "PutBucketPolicy"):
            handle_s3,

        ("s3.amazonaws.com", "DeleteBucketPolicy"):
            handle_s3,

        ("iam.amazonaws.com", "CreateUser"):
            handle_iam,

        ("iam.amazonaws.com", "CreateLoginProfile"):
            handle_iam,
    }

    func = dispatch.get((event_source, event_name))

    if func is None:
        logger.info("Ignored event: source=%s event=%s", event_source, event_name)
        return {"status": "ignored"}

    return func(detail, event_name)
```

ここでの設計思想は、「対象外のイベントが来たら静かにスルー（`ignored`）する」一方で、「対象イベントなのに必要なフィールドが欠けている場合は例外を投げて検知させる」というメリハリをつけることです。

### 5.2 自己イベントをどうやって見破るか？

環境変数 `REMEDIATION_ROLE_ARN` に、この Lambda 自身の IAM ロール ARN を渡しておきます。

```bash
REMEDIATION_ROLE_ARN=arn:aws:iam::123456789012:role/SecurityAutoRemediationRole
```

```python
def is_self_invocation(detail):
    if not REMEDIATION_ROLE_ARN:
        return False

    identity = detail.get("userIdentity", {})

    # 直接の ARN 一致チェック
    if identity.get("arn") == REMEDIATION_ROLE_ARN:
        return True

    # AssumeRole（セッション）経由の場合の Issuer ARN チェック
    session_context = identity.get("sessionContext", {})
    session_issuer = session_context.get("sessionIssuer", {})

    return session_issuer.get("arn") == REMEDIATION_ROLE_ARN
```

ここが少し泥臭いポイントです。Lambda が AssumeRole で実行される場合、CloudTrail の `userIdentity.arn` は一時セッション用の ARN（`:assumed-role/...`）になります。元の IAM ロール ARN を確認するには、`sessionContext.sessionIssuer.arn` まで掘り下げてあげる必要があります。

---

## 6. Security Group の修復：既存ルールを巻き込まない配慮

Security Group で `0.0.0.0/0` が開放されたとき、**「その SG にある全公開ルールを一網打尽に消す」ような実装は絶対に避けたい**ところです。以前から業務上意図して空けていたルールまで吹き飛ばしてしまうからです。

目指すのは、「**今回の API コールで追加要求されたルールだけを、現在の SG 設定から探し出してピンポイントで revoke する**」アプローチです。

### 6.1 イベントから要求内容を抽出する

```python
def extract_requested_public_rules(detail):
    request_params = detail.get("requestParameters", {})
    group_id = request_params.get("groupId")

    if not group_id:
        raise ValueError("Security Group ID is missing")

    permissions = (
        request_params.get("ipPermissions", {}).get("items", [])
    )

    requested = set()

    for permission in permissions:
        protocol = permission.get("ipProtocol")
        from_port = permission.get("fromPort")
        to_port = permission.get("toPort")

        ip_ranges = permission.get("ipRanges", {}).get("items", [])

        for ip_range in ip_ranges:
            cidr = ip_range.get("cidrIp")

            # 危険な 0.0.0.0/0 のみ抽出
            if cidr != "0.0.0.0/0":
                continue

            requested.add((protocol, from_port, to_port, cidr))

    if not requested:
        logger.info("No public IPv4 CIDR found in request: %s", group_id)

    return group_id, requested
```

### 6.2 組織のポリシー判定

```python
def is_allowed_public_rule(rule):
    # 例：業務上 HTTPS (443) の全世界公開だけは認めるポリシーの場合
    return (
        rule.get("IsEgress") is False
        and rule.get("CidrIpv4") == "0.0.0.0/0"
        and rule.get("IpProtocol") == "tcp"
        and rule.get("FromPort") == 443
        and rule.get("ToPort") == 443
    )
```

> [!NOTE]
> `IpProtocol` に `-1`（全トラフィック許可）が指定された場合は、ポートが 443 であっても許可対象にはなりません。全プロトコル開放という重大なリスクを確実にキャッチできます。

### 6.3 該当ルールのみを特定して削除する

```python
def handle_sg(detail, event_name):
    group_id, requested = extract_requested_public_rules(detail)

    if not requested:
        return {"status": "no_action", "security_group_id": group_id}

    paginator = ec2.get_paginator("describe_security_group_rules")
    dangerous_rule_ids = []

    for page in paginator.paginate(
        Filters=[
            {"Name": "group-id", "Values": [group_id]},
            {"Name": "is-egress", "Values": ["false"]},
        ]
    ):
        for rule in page.get("SecurityGroupRules", []):
            cidr = rule.get("CidrIpv4")
            if cidr != "0.0.0.0/0":
                continue

            rule_key = (
                rule.get("IpProtocol"),
                rule.get("FromPort"),
                rule.get("ToPort"),
                cidr,
            )

            # 今回の変更要求に含まれていない既存ルールは触らない
            if rule_key not in requested:
                continue

            # 例外ポリシーに合致するルールはスキップ
            if is_allowed_public_rule(rule):
                continue

            rule_id = rule.get("SecurityGroupRuleId")
            if rule_id:
                dangerous_rule_ids.append(rule_id)

    if not dangerous_rule_ids:
        logger.info("No matching dangerous rules: %s", group_id)
        return {"status": "no_action", "security_group_id": group_id}

    # ルール ID 指定で安全に削除
    ec2.revoke_security_group_ingress(
        GroupId=group_id,
        SecurityGroupRuleIds=dangerous_rule_ids,
    )

    logger.warning("Revoked ingress rules: group_id=%s rule_ids=%s", group_id, dangerous_rule_ids)

    return {
        "status": "remediated",
        "security_group_id": group_id,
        "revoked_rule_ids": dangerous_rule_ids,
    }
```

この「要求された条件」と「現在の SecurityGroupRuleId」を付き合わせて ID 単位で削除するアプローチをとることで、他の安全なルールへの影響を最小限に抑えています。

---

## 7. S3 の修復：状態の強制と「事後検証」

S3 では、バケットポリシーを削除するのではなく、「**Public Access Block（PAB）の 4 項目を有効化する**」アプローチをとります。

### 7.1 除外バケットの管理

静的ウェブサイト用など、業務上どうしても公開が必要なバケットは環境変数などで除外リスト化しておきます。

```json
[
  "example-public-site",
  "example-static-assets"
]
```

### 7.2 実装：適用して終わりにしない「検証ステップ」

```python
from botocore.exceptions import ClientError

REQUIRED_PAB = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}


def handle_s3(detail, event_name):
    request_params = detail.get("requestParameters", {})
    bucket = request_params.get("bucketName")

    if not bucket:
        raise ValueError("Bucket name is missing")

    if bucket in EXCLUDE_BUCKETS:
        logger.warning("Skipped excluded bucket: %s", bucket)
        return {"status": "excluded", "bucket": bucket}

    try:
        response = s3.get_public_access_block(Bucket=bucket)
        current = response["PublicAccessBlockConfiguration"]
    except ClientError as exc:
        error_code = exc.response.get("Error", {}).get("Code", "")
        if error_code == "NoSuchPublicAccessBlockConfiguration":
            current = {}
        else:
            # AccessDenied などを「設定なし」と誤認して握りつぶさない
            raise

    # 既に要件を満たしていれば何もしない（冪等性の担保）
    if all(current.get(k) is v for k, v in REQUIRED_PAB.items()):
        logger.info("Bucket PAB already compliant: %s", bucket)
        return {"status": "no_action", "bucket": bucket}

    # PAB を再適用
    s3.put_public_access_block(
        Bucket=bucket,
        PublicAccessBlockConfiguration=REQUIRED_PAB,
    )

    # 適用されたかをその場で再取得して検証
    verified = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
    if not all(verified.get(k) is v for k, v in REQUIRED_PAB.items()):
        raise RuntimeError(f"PAB verification failed after remediation: {bucket}")

    logger.warning("Bucket PAB remediated: bucket=%s event=%s", bucket, event_name)

    return {"status": "remediated", "bucket": bucket}
```

ここで共有したい設計の工夫は、**`put_public_access_block` を呼んだ直後に `get_public_access_block` で結果を検証している点**です。API が 200 OK を返したことと、設定が意図通り反映されたことは別です。「修復できたつもり」を防ぐため、事後検証を挟む癖をつけておくと安心です。

---

## 8. IAM ユーザーの修復：「削除」ではなく「安全な封じ込め」

勝手に作られた IAM ユーザーを見つけたとき、反射的に `DeleteUser` したくなるかもしれません。

しかし、**削除してしまうとフォレンジック調査（誰が、いつ、どこから、何をしようとしたか）の手がかりが消えてしまいます**。また、ユーザーに紐づくリソースの依存関係によっては削除 API が失敗することもあります。

そこで、「**ユーザーの存在やログは残しつつ、実質的に何もできない状態へ即時隔離（Containment）する**」というアプローチを推奨します。

```mermaid
flowchart TD
    Detect["未承認 IAM ユーザー作成検知"] --> Step1["1. AutoBlock-DenyAll ポリシーを付与\n(全 API 操作を拒否)"]
    Step1 --> Step2["2. ログインプロファイルを削除\n(コンソールログインを遮断)"]
    Step2 --> Step3["3. アクティブなアクセスキーを Inactive 化\n(CLI / API 呼び出しを遮断)"]
    Step3 --> Finish["安全に封じ込め完了\n(調査用の証跡は維持)"]
```

### 8.1 実装コード

```python
DENY_ALL = json.dumps({
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Deny",
            "Action": "*",
            "Resource": "*",
        }
    ],
})

BLOCK_POLICY_NAME = "AutoBlock-DenyAll"


def handle_iam(detail, event_name):
    request_params = detail.get("requestParameters", {})
    user_name = request_params.get("userName")

    identity = detail.get("userIdentity", {})
    actor_arn = identity.get("arn", "")

    if not user_name:
        raise ValueError("IAM user name is missing")

    # CI/CD や管理者ロールからの正当な操作ならパス
    if is_allowed(actor_arn, identity):
        logger.info("Allowed IAM operation: actor=%s user=%s", actor_arn, user_name)
        return {"status": "allowed", "user_name": user_name}

    # 1. 最優先で明示的 Deny を付与
    iam.put_user_policy(
        UserName=user_name,
        PolicyName=BLOCK_POLICY_NAME,
        PolicyDocument=DENY_ALL,
    )

    # 2. コンソールログインを遮断
    try:
        iam.delete_login_profile(UserName=user_name)
    except iam.exceptions.NoSuchEntityException:
        # もともとコンソール利用のないユーザーならスルー
        pass

    # 3. 既存のアクセスキーを無効化
    response = iam.list_access_keys(UserName=user_name)
    for key in response.get("AccessKeyMetadata", []):
        if key.get("Status") == "Inactive":
            continue

        iam.update_access_key(
            UserName=user_name,
            AccessKeyId=key["AccessKeyId"],
            Status="Inactive",
        )

    logger.warning("IAM user containment completed: user=%s actor=%s", user_name, actor_arn)

    return {"status": "blocked", "user_name": user_name, "actor_arn": actor_arn}
```

この順序にも理由があります。最初にインラインポリシーで `Deny *` を付与することで、後続のプロファイル削除やキー無効化の最中に攻撃者が API を叩こうとしても、即座にブロックできるようにしています。

---

## 9. 許可リスト（Allowlist）の考え方

IAM の作成を誰彼かまわずブロックしては、Terraform や CloudFormation、CI/CD パイプラインが動きません。

### 9.1 設定例

```json
[
  "arn:aws:iam::123456789012:role/AdminRole",
  "arn:aws:iam::123456789012:role/CICDRole"
]
```

### 9.2 実装

```python
def is_allowed(actor_arn, identity):
    if actor_arn in ALLOWED_PRINCIPALS:
        return True

    session_context = identity.get("sessionContext", {})
    session_issuer = session_context.get("sessionIssuer", {})
    issuer_arn = session_issuer.get("arn", "")

    return issuer_arn in ALLOWED_PRINCIPALS
```

ここでも AssumeRole を見越して `sessionIssuer` をチェックしています。

---

## 10. 通知は「修復の成否」と切り離す

通知（Slack、SNS など）は運用者にとって不可欠ですが、**「通知の送信に失敗したからといって、修復処理そのものを失敗（例外）扱いにしてはいけない」** というのが鉄則です。

```python
sns = boto3.client("sns")


def notify(title, facts):
    topic_arn = os.environ.get("SNS_TOPIC_ARN", "")
    if not topic_arn:
        logger.warning("SNS_TOPIC_ARN is not configured")
        return

    message = {"title": title, "facts": facts}

    try:
        sns.publish(
            TopicArn=topic_arn,
            Subject=title[:100],
            Message=json.dumps(message, ensure_ascii=False),
        )
    except Exception:
        # 通知の失敗で修復処理を道連れにしない
        logger.exception("Notification failed, but remediation succeeded")
```

通知障害が起きたときでも、セキュリティの防御ラインは維持されるべきだからです。

---

## 11. Terraform で構築する EventBridge ルール

インフラ構成をコード化（IaC）する際のポイントを見ていきます。

### 11.1 Security Group 用ルール

```terraform
resource "aws_cloudwatch_event_rule" "sg" {
  name        = "remediation-sg-ingress"
  description = "Security Group へのインバウンドルール追加を検知"

  event_pattern = jsonencode({
    source      = ["aws.ec2"]
    detail-type = ["AWS API Call via CloudTrail"]
    detail = {
      eventSource = ["ec2.amazonaws.com"]
      eventName   = ["AuthorizeSecurityGroupIngress"]
    }
  })
}
```

### 11.2 S3 用ルール

```terraform
resource "aws_cloudwatch_event_rule" "s3" {
  name        = "remediation-s3-policy"
  description = "S3 バケットポリシーの変更・削除を検知"

  event_pattern = jsonencode({
    source      = ["aws.s3"]
    detail-type = ["AWS API Call via CloudTrail"]
    detail = {
      eventSource = ["s3.amazonaws.com"]
      eventName = [
        "PutBucketPolicy",
        "DeleteBucketPolicy"
      ]
    }
  })
}
```

> [!IMPORTANT]
> 前述のとおり、ここには `PutPublicAccessBlock` を絶対に入れません。

### 11.3 IAM 用ルール

```terraform
resource "aws_cloudwatch_event_rule" "iam" {
  name        = "remediation-iam-user"
  description = "IAM ユーザーの作成・ログインプロファイル作成を検知"

  event_pattern = jsonencode({
    source      = ["aws.iam"]
    detail-type = ["AWS API Call via CloudTrail"]
    detail = {
      eventSource = ["iam.amazonaws.com"]
      eventName = [
        "CreateUser",
        "CreateLoginProfile"
      ]
    }
  })
}
```

---

## 12. 最小権限で結ぶ Lambda 呼び出し権限

EventBridge から Lambda を起動できるようにしますが、ワイルドカードではなく `source_arn` でルールを 1 つずつ紐付けます。

```terraform
resource "aws_lambda_permission" "sg" {
  statement_id  = "AllowEventBridgeSG"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.remediation.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.sg.arn
}

resource "aws_lambda_permission" "s3" {
  statement_id  = "AllowEventBridgeS3"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.remediation.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.s3.arn
}

resource "aws_lambda_permission" "iam" {
  statement_id  = "AllowEventBridgeIAM"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.remediation.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.iam.arn
}
```

---

## 13. DLQ とリトライの設計：配送エラーと実行エラーの棲み分け

ここが本番運用のクオリティを左右するポイントです。

```terraform
# EventBridge の配送失敗を受け取るキュー
resource "aws_sqs_queue" "eventbridge_dlq" {
  name                      = "security-remediation-eventbridge-dlq"
  message_retention_seconds = 1209600 # 14日間保持
}

resource "aws_cloudwatch_event_target" "sg" {
  rule = aws_cloudwatch_event_rule.sg.name
  arn  = aws_lambda_function.remediation.arn

  retry_policy {
    maximum_event_age_in_seconds = 300
    maximum_retry_attempts       = 3
  }

  dead_letter_config {
    arn = aws_sqs_queue.eventbridge_dlq.arn
  }

  depends_on = [
    aws_lambda_permission.sg
  ]
}

# Lambda 内部の処理失敗を受け取るキュー
resource "aws_sqs_queue" "lambda_failure_dlq" {
  name                      = "security-remediation-lambda-failure-dlq"
  message_retention_seconds = 1209600
}

resource "aws_lambda_function_event_invoke_config" "remediation" {
  function_name = aws_lambda_function.remediation.function_name

  maximum_event_age_in_seconds = 300
  maximum_retry_attempts       = 2

  destination_config {
    on_failure {
      destination = aws_sqs_queue.lambda_failure_dlq.arn
    }
  }
}
```

「EventBridge が Lambda を呼べなかったのか」「Lambda は動いたが処理中にコケたのか」をキューレベルで分けておくことで、トラブルシュートの初動が劇的に早くなります。

---

## 14. Lambda の IAM ロール：必要な権限だけを渡す

```terraform
resource "aws_iam_role_policy" "remediation" {
  name = "security-remediation-policy"
  role = aws_iam_role.remediation.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "DescribeSecurityGroupRules"
        Effect = "Allow"
        Action = ["ec2:DescribeSecurityGroupRules"]
        Resource = "*"
      },
      {
        Sid    = "RevokeIngressRules"
        Effect = "Allow"
        Action = ["ec2:RevokeSecurityGroupIngress"]
        Resource = "*"
      },
      {
        Sid    = "ManageBucketPAB"
        Effect = "Allow"
        Action = [
          "s3:GetBucketPublicAccessBlock",
          "s3:PutBucketPublicAccessBlock"
        ]
        Resource = "arn:aws:s3:::*"
      },
      {
        Sid    = "ContainIAMUsers"
        Effect = "Allow"
        Action = [
          "iam:PutUserPolicy",
          "iam:DeleteLoginProfile",
          "iam:ListAccessKeys",
          "iam:UpdateAccessKey"
        ]
        Resource = "arn:aws:iam::*:user/*"
      }
    ]
  })
}
```

---

## 15. 「同じイベントが 2 回届く」前提で考える（冪等性）

クラウドの非同期メッセージングでは、**「At-least-once（最低 1 回配送）」** が基本です。ネットワークの瞬断やリトライによって、同一のイベントがほぼ同時に 2 回届くことは日常茶飯事です。

そのため、「1 回しか実行されない」前提のコードは破綻します。

```mermaid
flowchart TD
    A["イベント受信"] --> B{"リソースの現在状態を確認"}
    B -->|"既に安全な状態\n(ルール削除済 / PAB有効済)"| C["重複処理をスキップ\n(No-op 正常終了)"]
    B -->|"危険な設定が存在する"| D["修復処理を実行"]
    D --> E["結果の事後検証 & 記録"]
```

- **SG**: 削除対象のルールがすでに無ければ何もしない（エラーにしない）
- **S3**: PAB 4 項目がすでに True ならスキップ
- **IAM**: アクセスキーがすでに Inactive ならスキップ

コードの各所で現在状態を先にチェックしていたのは、この冪等性を担保するためでした。

---

## 16. コストと異常実行のセーフティネット

どんなに入念にコードを書いても、人為的ミスや未知の仕様によって自己ループが発生するリスクはゼロにはできません。

だからこそ、**「もし万が一暴走しても、数分以内にアラートが鳴って気づける」というセーフティネット**を張っておくことが心の平穏につながります。

```mermaid
flowchart LR
    A["通常時の実行頻度\n(1日数回〜数十回)"] --> B["異常な急増スパイク\n(自己ループの発生)"]
    B --> C["CloudWatch Alarm 発報\n(Invocations / Errors)"]
    C --> D["運用チームへ緊急通知\n(PagerDuty / Slack)"]
```

特に `Invocations`（呼び出し回数）、`Errors`（エラー数）、`DLQ のメッセージ数` の 3 点には必ずアラームを設定しておきましょう。

---

## 17. 新しい修復処理を追加するときの思考プロセス

例えば、「**KMS キーの削除予約（ScheduleKeyDeletion）を自動キャンセルしたい**」という要望が新しく出たとします。

このとき、私たちが考えるべきチェックリストは次のとおりです。

1. **検知 API の選定**: `ScheduleKeyDeletion` に絞り込めているか？
2. **修復 API の確認**: 修復で使う `CancelKeyDeletion` が、別の EventBridge ルールに引っかかってループしないか？
3. **安全な特定**: イベントから `KeyId` が確実に取れるか？
4. **冪等性**: 既にキャンセルされているキーに対して呼んでも安全か？

### 実装例

```terraform
resource "aws_cloudwatch_event_rule" "kms" {
  name        = "remediation-kms-delete"
  description = "KMS キーの削除予約を検知"

  event_pattern = jsonencode({
    source      = ["aws.kms"]
    detail-type = ["AWS API Call via CloudTrail"]
    detail = {
      eventSource = ["kms.amazonaws.com"]
      eventName   = ["ScheduleKeyDeletion"]
    }
  })
}
```

```python
# ディスパッチに追加
dispatch = {
    # ...
    ("kms.amazonaws.com", "ScheduleKeyDeletion"): handle_kms,
}

kms = boto3.client("kms")


def handle_kms(detail, event_name):
    key_id = detail.get("requestParameters", {}).get("keyId")
    if not key_id:
        raise ValueError("KMS key ID is missing")

    kms.cancel_key_deletion(KeyId=key_id)
    logger.warning("Cancelled KMS key deletion: key_id=%s", key_id)

    return {"status": "remediated", "key_id": key_id}
```

---

## 18. テスト方法：検証環境で安全に試す

本番に入れる前に、隔離された検証用 AWS アカウントで実際に違反を起こ行ってみましょう。

### 18.1 Security Group の動作確認

```bash
aws ec2 authorize-security-group-ingress \
  --group-id sg-xxxxxxxx \
  --protocol tcp \
  --port 22 \
  --cidr 0.0.0.0/0
```

- [ ] CloudTrail にイベントが記録され、EventBridge ルールにマッチするか？
- [ ] Lambda が起動し、指定した 22 番ポートのルールだけが消えているか？
- [ ] もともと存在していた 443 などの既存ルールは無傷で残っているか？

### 18.2 S3 の動作確認

```bash
aws s3api put-public-access-block \
  --bucket test-bucket \
  --public-access-block-configuration \
  'BlockPublicAcls=false,IgnorePublicAcls=false,BlockPublicPolicy=false,RestrictPublicBuckets=false'
```

- [ ] 検証用バケットの PAB が即座に全有効（True）へ押し戻されるか？
- [ ] 除外バケット（`EXCLUDE_BUCKETS`）に指定したものは無視されるか？

### 18.3 IAM の動作確認

```bash
aws iam create-user \
  --user-name test-autoblock-user
```

- [ ] `AutoBlock-DenyAll` ポリシーが即座にアタッチされるか？
- [ ] アクセスキーやログインプロファイルが無効化されるか？
- [ ] CI/CD ロールなど許可リストからの作成ならスルーされるか？

---

## 19. 自己ループ防止が機能しているかのテスト

テストで最も見落としやすいのが、「**修復処理が走った後、本当にイベントが止まっているか？**」の確認です。

```mermaid
sequenceDiagram
    autonumber
    actor Dev as 開発者 / 攻撃者
    participant CT as CloudTrail
    participant EB as EventBridge
    participant Lambda as Lambda (修復処理)
    
    Dev->>CT: 危険な変更 API を実行 (0.0.0.0/0 追加)
    CT->>EB: イベント記録 & ルール評価
    EB->>Lambda: ルール一致により起動 (1回目)
    Lambda->>CT: 修復 API を実行 (RevokeIngress)
    CT->>EB: 修復 API イベントを記録 & ルール評価
    Note over EB: 修復 API はルール対象外！<br/>検知条件に合致しないため転送しない
    EB--xLambda: イベント遮断 (1回でピタリと止まる)
```

CloudWatch Logs を眺めて、**修復処理のログが 1 回だけ出力され、2 回目の起動が起きていないこと**を確認してください。ここまで確かめて初めて「自己ループ対策が完了した」と言えます。

---

## 20. 本番導入の進め方：3 つのフェーズで信頼を築く

「よし、動いたから明日から本番で全自動化だ！」と焦るのは禁物です。現場の開発チームとの信頼関係を壊さないためにも、**3 つのフェーズを踏んで段階的に導入すること**を強くおすすめします。

```mermaid
flowchart TD
    subgraph Phase1["Phase 1: 検知のみ (Audit Mode)"]
        direction LR
        E1["イベント検知"] --> L1["Lambda"] --> Log1["ログ出力のみ\n(誤検知率やイベント構造を確認)"]
    end

    subgraph Phase2["Phase 2: 修復内容の記録・通知 (Dry Run Mode)"]
        direction LR
        E2["イベント検知"] --> L2["Lambda"] --> Log2["「修復対象候補」を通知\nチームで妥当性をレビュー"]
    end

    subgraph Phase3["Phase 3: 限定的な自動修復 (Remediation Mode)"]
        direction LR
        E3["イベント検知"] --> L3["Lambda"] --> Act3["まずは SG から順に自動修復\n徐々に対象を拡大"]
    end

    Phase1 --> Phase2 --> Phase3
```

1. **Phase 1: 検知のみ（Audit Mode）**  
   リソースには一切手を触れず、CloudWatch Logs に「もし修復するならこれを消していた」と出すだけ。誤判定がないかを 1〜2 週間観察します。
2. **Phase 2: 修復候補の通知（Dry Run Mode）**  
   Slack 等に「〇〇のルール違反を検知しました（修復候補）」と飛ばし、実際の運用チームに「これ勝手に直して大丈夫？」とヒアリングします。
3. **Phase 3: 限定的な自動修復（Remediation Mode）**  
   合意が取れたものから順次有効化します。

---

## 21. 自動修復で大切にしたい設計原則

最後に、自動修復を設計する上で心に留めておきたい原則をまとめます。

| カテゴリ | 特徴と対象リソースの目安 |
| :--- | :--- |
| **機械に任せて良いもの** | ・違反条件が客観的で、文脈に左右されない<br>・修復手順が決まりきっている<br>・影響範囲がそのリソース内に閉じる<br>・何回実行しても結果が変わらない（冪等性） |
| **人間に委ねるべきもの** | ・データの削除（S3 のオブジェクト削除や DB ドロップなど）<br>・IAM 権限の大規模な剥奪（業務全体が止まるリスク）<br>・ネットワークトポロジーの破壊的変更<br>・稼働中インスタンスの強制停止 |

セキュリティ対策の目的は「システムを止めること」ではなく、**「ビジネスを安全に前進させること」** です。リスクの大きさと自動化の影響度を天秤にかけながら、人間と機械の心地よい分担を見つけていきましょう。

---

## 22. まとめ：ガードレールとしての自動修復基盤

ここまで、EventBridge と Lambda を使った AWS 自動修復基盤の考え方と実装を見てきました。

```mermaid
flowchart TD
    CT["CloudTrail\n(API 操作ログ)"] --> EB["EventBridge\n(イベント選別)"]
    EB --> Lambda["Lambda\n(自動修復エンジン)"]
    
    subgraph Mindset["設計で意識したい 3 つの安全思想"]
        direction TB
        S1["1. 自己ループを防ぐ\n(検知と修復の API 分離)"]
        S2["2. 巻き添えを出さない\n(ID 特定 & 冪等性の担保)"]
        S3["3. 段階的に育てる\n(Dry Run から始める)"]
        S1 --> S2 --> S3
    end
    
    Lambda --> Mindset
    Mindset --> Ops["安全なクラウド運用へ"]
```

ポイントを振り返ると、次の 6 つに集約されます。

1. **EventBridge のルールで検知 API を絞り込み、修復 API は絶対に含めない**
2. **Lambda 側でも実行主体を二重チェックし、自己発火を防ぐ**
3. **既存の正当な設定を巻き込まないよう、対象リソースをピンポイントで特定する**
4. **イベントの重複配送に備え、状態チェックによる冪等性を確保する**
5. **EventBridge の配送失敗と Lambda の関数失敗は別々の DLQ で管理する**
6. **いきなり全自動にせず、検知・通知のみのフェーズから段階的に導入する**

自動修復は、開発者を縛り付けるための警察ではありません。開発者が安心してスピーディにクラウドを活用できるように、足元に敷いておく「ガードレール」です。

本稿で共有した考え方が、皆さんの組織に合った安全で優しい自動修復基盤づくりの一助になれば幸いです。