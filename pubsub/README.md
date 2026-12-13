# pubsub

Google Cloud Pub/Sub（`cloud.google.com/go/pubsub/v2`）の薄い型安全 JSON ラッパーパッケージです。
共有クライアントからの型付き `Publisher[T]` と、Push Subscription 用 HTTP ハンドラ（`NewPushHandler[T]` / `NewRawPushHandler`）を提供します。

## インストール

```sh
go get github.com/taomics/go-pkg/pubsub
```

Go 1.26 以上が必要です。

## 使い方

### メッセージの Publish

アプリケーションにつき 1 つの `Client` を作成して gRPC 接続プールを共有し、トピックごとに型付き `Publisher[T]` を生成します。

```go
package main

import (
	"context"
	"log"

	"github.com/taomics/go-pkg/pubsub"
)

type OrderCreated struct {
	OrderID int64 `json:"order_id"`
}

func main() {
	ctx := context.Background()

	// 環境から自動検出したい場合は明示的に pubsub.DetectProjectID を渡す（空文字は ErrEmptyProjectID）
	client, err := pubsub.NewClient(ctx, "your-gcp-project-id")
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = client.Close() }()

	pub, err := pubsub.NewPublisher[OrderCreated](client, "order-created",
		pubsub.WithMessageOrdering(), // OrderingKey を使う場合に指定
	)
	if err != nil {
		log.Fatal(err)
	}
	defer pub.Stop()

	msgID, err := pub.Publish(ctx, OrderCreated{OrderID: 123},
		pubsub.WithAttributes(map[string]string{"source": "api"}),
		pubsub.WithOrderingKey("order-123"),
	)
	if err != nil {
		log.Fatal(err)
	}

	log.Println("published message id:", msgID)
}
```

### Push Subscription の受信

`NewPushHandler[T]` は Pub/Sub Push の JSON エンベロープを展開し、`message.data` を型 `T` に JSON デコードしてハンドラへ渡します。

```go
mux.Handle("/pubsub/order-created", pubsub.NewPushHandler(
	func(ctx context.Context, event OrderCreated, meta *pubsub.PushMessage) error {
		if err := processOrder(ctx, event, meta.Message.MessageID); err != nil {
			if isTransient(err) {
				// リトライしたい一時エラーは RetryableError / RetryableErrorf でラップすると 500 (NACK) になる
				return pubsub.RetryableError(err)
			}

			// 通常のエラーはログ出力後に 200 OK (ACK) となりリトライしない
			return err
		}

		return nil
	},
	pubsub.WithLogger(slog.Default()),
	pubsub.WithMaxBodyBytes(pubsub.DefaultMaxBodyBytes),
))
```

- **リトライ方針**:
  - `RetryableError` / `RetryableErrorf` でラップされたエラーは **HTTP 500（NACK / リトライ）**
  - ハンドラが通常のエラーを返した場合はログ出力後に **HTTP 200（ACK / リトライしない）**
  - リクエストボディの読み取りエラー（通信断等）は **HTTP 500（NACK）**
  - Push エンベロープやペイロード JSON のデコード失敗・空データはデフォルトで **HTTP 200（ACK）**。Dead Letter Topic へ流したい場合は `WithNackOnDecodeError()` を指定すると **HTTP 500（NACK）** を返します。
- **バリデーション（任意）**:
  - メッセージ型（値レシーバまたはポインタレシーバ）が `Validator`（`Validate() error`）を実装している場合、`Publisher[T].Publish` の送信前と `NewPushHandler[T]` のデコード直後に自動で検証されます。
- **サイズ上限**:
  - デフォルトで `DefaultMaxBodyBytes`（16 MiB）を超えるリクエストボディは **HTTP 413** を返します。

### セキュリティに関する注意

`NewPushHandler` および `NewRawPushHandler` は、受信リクエストの OIDC JWT 検証を行いません。
Cloud Run の IAM 認証（`--no-allow-unauthenticated`）や前段の HTTP 認証ミドルウェアで Push エンドポイントを保護した上で利用してください。

## 開発・テスト

```sh
make all
```
