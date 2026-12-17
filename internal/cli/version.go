package cli

// Version is the binary version. Release builds set it with:
//
//	go build -ldflags "-X github.com/vuzol-sh/vuzol/internal/cli.Version=v0.1.0" ./cmd/vuzol
var Version = "dev"
