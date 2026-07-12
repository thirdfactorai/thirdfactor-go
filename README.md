# ThirdFactor Go

```bash
go get github.com/thirdfactorai/thirdfactor-go@v0.1.0
```

```go
import thirdfactor "github.com/thirdfactorai/thirdfactor-go"

client, err := thirdfactor.New(os.Getenv("THIRDFACTOR_API_KEY"))
session, err := client.CreateSession(ctx, map[string]any{
    "vendor_data": "user-42",
    "callback_url": "https://example.com/kyc/done",
}, "kyc-user-42")
```

Use `thirdfactor.ConstructEvent` with the untouched request bytes to verify and
decode webhooks.
