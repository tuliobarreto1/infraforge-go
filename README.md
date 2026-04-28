# InfraForge — Go SDK

Official Go client for [InfraForge](https://infraforge.digitalforge.ia.br).

## Install

```bash
go get github.com/tuliobarreto1/infraforge-go
```

> O Go usa o caminho do módulo direto do GitHub (subpasta `packages/sdk-go` do monorepo).
> Pra UX mais limpa no futuro (`go get github.com/tuliobarreto1/infraforge-go`), publique
> num repo dedicado e atualize o `module` no `go.mod`.

## Quickstart

```go
package main

import (
    "context"
    "fmt"
    "log"

    "github.com/tuliobarreto1/infraforge-go"
)

func main() {
    c := infraforge.New(infraforge.Config{
        URL:         "https://infraforge.example.com",
        ProjectSlug: "my-app",
        APIKey:      "if_xxxxx",
    })

    ctx := context.Background()

    // Sign in
    if _, err := c.SignIn(ctx, "alice@example.com", "secret"); err != nil {
        log.Fatal(err)
    }

    // Query (RLS enforced)
    rows, err := c.Query(ctx,
        "SELECT id, title FROM posts WHERE author_id = current_user_id()",
        nil,
    )
    if err != nil {
        log.Fatal(err)
    }
    for _, r := range rows {
        fmt.Println(r["title"])
    }

    // Parameterized
    _, _ = c.Query(ctx, "SELECT * FROM posts WHERE id = $1", []interface{}{42})
}
```

## Auth flow

```go
// Register (admin may need to approve)
res, err := c.SignUp(ctx, "alice@example.com", "secret", "Alice")
if err != nil { /* ... */ }
if res.Pending { fmt.Println("pending admin approval") }

// Get fresh user from server
u, err := c.GetUser(ctx)

// Reset password (silent, no enumeration)
_ = c.RequestPasswordReset(ctx, "alice@example.com")

// Sign out (clears in-memory session)
c.SignOut()
```

## Social login (browser flow)

The OAuth dance happens in the browser. Build the start URL and redirect the user:

```go
url, _ := c.SocialLoginURL("google", "https://app.example.com/callback")
// Redirect user to `url`. After auth, they land at `redirect_to#token=<jwt>`.
// Your frontend extracts the fragment and POSTs the token to your Go service:
c.SetToken(jwt)
```

## Error handling

```go
import "errors"

if _, err := c.SignIn(ctx, "a@b.com", "wrong"); err != nil {
    var ae *infraforge.AuthError
    if errors.As(err, &ae) && ae.Pending {
        fmt.Println("waiting admin approval")
    }
}
```

## License

MIT
