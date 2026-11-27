# inthra-go

Go SDK for the Inthra public project API.

The client covers endpoints that accept a project API key. Dashboard and account endpoints that use browser cookies are intentionally not included.

## Install

```bash
go get github.com/InthraAuth/inthra-go@v0.1.0
```

## Usage

```go
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/InthraAuth/inthra-go"
)

func main() {
	client, err := inthra.New(
		os.Getenv("INTHRA_PROJECT_CREDENTIAL"),
		inthra.WithBaseURL("https://inthra.dev/api"),
		inthra.WithProjectID(os.Getenv("INTHRA_PROJECT_ID")),
	)
	if err != nil {
		panic(err)
	}

	methods, err := client.Auth.AuthMethods(context.Background(), os.Getenv("INTHRA_PROJECT_ID"))
	if err != nil {
		panic(err)
	}
	fmt.Println(methods.Methods)
}
```

Keep API keys in server-side environments. Never ship them in client applications.

See [docs/api.md](docs/api.md) for the full service reference.
