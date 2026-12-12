# Migration Guide

本ドキュメントは、`github.com/taomics/go-pkg/grpcutil` の `go-pkg/auth v0.3.0` 追従およびセキュリティ強化に伴う挙動の変化と、各サービス側での移行確認事項をまとめたものです。

---

## 0. `go-pkg/auth v0.3.0` 追従（認証インターセプターの API 変更）

### シグネチャ変更
* **変更前**:
  * `AuthUnaryInterceptor(opts ...auth.Option) grpc.UnaryServerInterceptor`
  * `AuthUnaryInterceptorConnect(opts ...auth.Option) connect.UnaryInterceptorFunc`
* **変更後**:
  * `AuthUnaryInterceptor(authenticator Authenticator) grpc.UnaryServerInterceptor`
  * `AuthUnaryInterceptorConnect(authenticator Authenticator) connect.Interceptor`

`grpcutil.Authenticator` インターフェースを新設し、`*auth.Authenticator`（`github.com/taomics/go-pkg/auth v0.3.0`）を DI で受け取る設計へ変更しました。

```go
authenticator, err := auth.NewAuthenticator(ctx,
	auth.WithOIDC(
		oidc.WithGoogle("your-google-client-id"),
	),
)
if err != nil {
	// 起動エラー処理
}
defer func() { _ = authenticator.Shutdown(ctx) }()

// gRPC
grpc.UnaryInterceptor(
	grpcutil.LogUnaryInterceptors(
		grpcutil.AuthUnaryInterceptor(authenticator),
	),
)

// ConnectRPC
connect.WithInterceptors(
	grpcutil.LogUnaryInterceptorConnect(),
	grpcutil.AuthUnaryInterceptorConnect(authenticator),
)
```

### サービス側での確認事項
* アプリケーション起動時に `auth.NewAuthenticator` でインスタンスを作成し、終了時に `authenticator.Shutdown(ctx)` を呼び出してください（JWKS キャッシュの再利用とバックグラウンドワーカー解放のため）。
* `authenticator` に `nil` が渡された場合（型なし `nil`・型付き `(*auth.Authenticator)(nil)` の双方）はパニックせず Fail-Closed でエラーを返します。
* `grpcutil.Authenticator` インターフェースによりテストやローカル開発でのモック注入が可能になったため、`//go:build develop` ビルドタグは廃止しました（詳細は「5. `-tags develop` の廃止と `DevEmailAuthenticator` への移行」を参照）。

---

## 1. エラー詳細（`details`）および `WithDetails` の挙動変化

### 挙動が変わらないもの
* `grpcutil.Error(code, grpcMsg, logMsg, details...)` で生成したエラーの `code`・`grpcMsg`・`details`（gRPC / Connect 双方）
* `grpcutil.WithDetails(grpcutil.Error(...), details...)` で追加した `details`
* ハンドラから明示的に返却された標準の gRPC `status.Status`（`WithDetails` 付き）および `*connect.Error`（`AddDetail` 付き）の `code`・`message`・`details`

### 挙動が変わるもの

| ケース | 変更前 | 変更後 |
| --- | --- | --- |
| `grpcutil.WithDetails(rawErr, details...)`<br>（`rawErr` が `*grpcError` / gRPC status / `*connect.Error` 以外の生 `error`） | `code: Unknown`<br>`message: rawErr.Error()`（生エラーがクライアントへ露出）<br>`details: details` | `code: Internal`<br>`message: "internal error"`（`rawErr.Error()` はサーバー側ログのみ）<br>`details: details` |
| `grpcutil.WithDetails(nil, details...)` | panic（nil pointer dereference） | `nil` を返却（panic しない） |
| `grpcError` をインターセプター非経由で gRPC 返却した場合 | `status.FromError` で認識されず `code: Unknown`・`message: logMsg` となり、**`details` が欠落** | `GRPCStatus() *status.Status` 実装により、**`code`・`grpcMsg`・`details` がそのままクライアントへ伝播**（`logMsg` は露出しない） |

### サービス側での確認事項
* 生の Go `error`（DB エラー等）に `grpcutil.WithDetails(err, detail)` を直接適用し、クライアント側で `err.Error()` の文字列に依存している箇所がないか確認してください。
* クライアントへ特定のステータスコード・メッセージと `details` を返したい場合は、`grpcutil.Error(code, grpcMsg, logMsg, details...)` または `grpcutil.WithDetails(grpcutil.Error(...), details...)` を使用してください。

---

## 2. 生エラーおよび `grpcError` のサニタイズ

### 挙動の変化

| ケース | 変更前 | 変更後 |
| --- | --- | --- |
| `LogUnaryInterceptors` / `LogUnaryInterceptorConnect` 内でハンドラが生の Go `error` を返却 | `Unknown` + 生の `err.Error()` をクライアントへそのまま返却 | `Internal` + `"internal error"` にサニタイズして返却（元の `err.Error()` はサーバー側ログへ出力） |
| `grpcError` がインターセプター非経由（または登録順誤り）で返却 | `grpcError.Error()`（= `logMsg`）がクライアントへ露出 | `grpcError.Error()` は `grpcMsg` を返すため、クライアントへ `logMsg` は露出しない（インターセプターのサーバー側ログでは引き続き `logMsg` を出力） |

### サービス側での確認事項
* クライアントに返すべき業務エラー・バリデーションエラー等は、生の `errors.New` / `fmt.Errorf` ではなく `grpcutil.Error` / `grpcutil.Errorf`（または明示的な `status.Error` / `connect.NewError`）で返却してください。
* 生エラーを返していた箇所でクライアントが `Unknown` コードやエラー文字列を判定している場合、修正後は `Internal` / `"internal error"` に変わります。

---

## 3. ConnectRPC における Streaming RPC の認証（Fail-Closed 化）

### 挙動の変化
* **変更前**: `AuthUnaryInterceptorConnect` の戻り値型が `connect.UnaryInterceptorFunc` で `WrapStreamingHandler` が no-op のため、`connect.WithInterceptors(...)` に設定しても **Streaming RPC が無認証で通過** していました。
* **変更後**: `AuthUnaryInterceptorConnect` の戻り値型を `connect.Interceptor` へ変更し、Streaming RPC に対してはハンドラを実行せず `connect.CodeUnimplemented` で拒否します（Fail-Closed）。

### サービス側での確認事項
* `connect.WithInterceptors(grpcutil.AuthUnaryInterceptorConnect(...))` で登録している場合はソース修正不要です。戻り値を `connect.UnaryInterceptorFunc` 型として受け取っていたり、関数として直接 `interceptor(next)` のように呼び出していた箇所がある場合は `connect.Interceptor` 型および `.WrapUnary(next)` へ変更してください。
* `AuthUnaryInterceptorConnect` を適用している Connect サービスに Streaming RPC がある場合、未認証のまま利用できていたテストやクライアントは失敗するようになります。必要に応じて Streaming 対応認証を適用するか、インターセプター設定を見直してください。

---

## 4. ConnectRPC における重複 `Authorization` ヘッダーの拒否

### 挙動の変化
* **変更前**: `req.Header().Get("authorization")` を使用していたため、`Authorization` ヘッダーが複数送信されても先頭 1 件のみ評価し 2 件目以降を無視していました。
* **変更後**: gRPC 側（`extractGRPCAuthHeader`）と揃え、複数の `Authorization` ヘッダーを含むリクエストを `Unauthenticated`（`"invalid authorization header"`）で拒否します。

### サービス側での確認事項
* 通常のクライアントには影響ありませんが、プロキシやテストコードで `Header.Add("Authorization", ...)` を重複呼び出ししている箇所がある場合は `Header.Set` に修正してください。

---

## 5. `-tags develop` ビルドタグの廃止と `DevEmailAuthenticator` への移行

### 挙動の変化
* **変更前**: `-tags develop` ビルドタグを指定すると、`AuthUnaryInterceptor` / `AuthUnaryInterceptorConnect` がコンパイル時に暗黙で簡易認証へ差し替わっていました（また `"email "` の空文字や不正形式も通過していました）。
* **変更後**: `//go:build develop` を廃止し、同等の機能を提供する開発・テスト専用ユーティリティ **`grpcutil.DevEmailAuthenticator`**（`grpcutil.NewDevEmailAuthenticator()`）を追加しました。空文字・空白のみ・不正なメールアドレス形式は拒否されます。

### サービス側での確認事項
* `DevEmailAuthenticator` を本番バイナリへ含めないため、サービス側（例: `cmd/server/`）でビルドタグにより `Authenticator` の生成処理を切り替える構成を推奨します。これにより従来どおり `go run -tags develop .` で起動でき、本番ビルドには `DevEmailAuthenticator` が一切リンクされません。

`auth.go`（本番用）:
```go
//go:build !develop

package main

import (
	"context"

	"github.com/taomics/go-pkg/auth"
	"github.com/taomics/go-pkg/grpcutil"
	"github.com/taomics/go-pkg/oidc"
)

func newAuthenticator(ctx context.Context, cfg Config) (grpcutil.Authenticator, func(context.Context) error, error) {
	a, err := auth.NewAuthenticator(ctx,
		auth.WithOIDC(
			oidc.WithGoogle(cfg.GoogleClientID),
		),
	)
	if err != nil {
		return nil, nil, err
	}

	return a, a.Shutdown, nil
}
```

`auth_develop.go`（ローカル開発用）:
```go
//go:build develop

package main

import (
	"context"

	"github.com/taomics/go-pkg/grpcutil"
)

func newAuthenticator(_ context.Context, _ Config) (grpcutil.Authenticator, func(context.Context) error, error) {
	noopShutdown := func(context.Context) error { return nil }

	return grpcutil.NewDevEmailAuthenticator(), noopShutdown, nil
}
```

`main.go`（共通）:
```go
authenticator, shutdownAuth, err := newAuthenticator(ctx, cfg)
if err != nil {
	log.Fatalf("failed to initialize authenticator: %v", err)
}
defer func() { _ = shutdownAuth(ctx) }()

// gRPC / Connect 共通で同じインターセプターを使用
grpcutil.AuthUnaryInterceptor(authenticator)
grpcutil.AuthUnaryInterceptorConnect(authenticator)
```

* 開発用ヘッダーには `Authorization: email user@example.com` のような有効なメールアドレス形式を指定してください。

---

## 6. Panic 時のステータスコード・`DBError` メッセージ・監査ログの変更

### 挙動の変化

| ケース | 変更前 | 変更後 |
| --- | --- | --- |
| `LogUnaryInterceptors` / `LogUnaryInterceptorConnect` での panic recovery | `Aborted` + `"internal error"`（リトライ対象になり得る） | `Internal` + `"internal error"`（`resp = nil` を明示） |
| panic 時のスタックトレース出力先（`go-pkg/log v0.2.0` 対応） | `jsonPayload.labels.stack_trace` | `jsonPayload.stack_trace`（`log.Entry.StackTrace`、Cloud Error Reporting 自動収集対応） |
| `DBError` のクライアント向けメッセージ | `codes.Internal` + `"db error"` | `codes.Internal` + `"internal error"`（内部層を露出しない） |
| `NotFoundError(key, value)` のサーバー側ログ | `value` をそのまま出力 | `key` に `"email"` を含み `value` がメールアドレス文字列の場合はマスクして出力 |
| `LogUnaryInterceptors` の `user` 監査ログ | `AuthUnaryInterceptor` が末尾の場合に `user` が欠落 | 最終 `handler` の `ctx` を記録するよう修正し、`user` が確実に出力される |
| `LogUnaryInterceptorConnect` の監査ログ | `ip`・`user_agent`・`user` を未出力 | `ip`（`x-envoy-external-address` 優先、`x-forwarded-for` 複数ホップ/ポート対応でマスク）・`user_agent`（最大 512 バイト）・`user`（マスク済み）を出力 |

### サービス側での確認事項
* クライアントやテストで panic 時のステータスコード `Aborted` や `DBError` の `"db error"` 文字列に依存している箇所があれば、`Internal` / `"internal error"` へ更新してください。

---

## 7. `ErrorUnaryInterceptor` の削除

### 挙動の変化
* `LogUnaryInterceptors` と責務（インターセプターチェーン・panic recovery・エラーサニタイズ）が重複しており、監査ログを出力しない `ErrorUnaryInterceptor` を削除しました。

### サービス側での確認事項
* `grpcutil.ErrorUnaryInterceptor(...)` を使用している箇所は、同じシグネチャの `grpcutil.LogUnaryInterceptors(...)` へ置き換えてください。
* `LogUnaryInterceptors` は `go-pkg/log` 経由でアクセスログ（`INFO`）・監査ラベル（`ip` / `user_agent` / `user`）・エラー/panic ログ（`stack_trace` 付き）を出力します。`slog` ベースかつエラー時のみのログが必要な場合はサービス側で実装してください。
