package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	ccrypto "github.com/ondrej-li/comments/internal/crypto"
)

type tokenFile struct {
	Site     string `json:"site"`
	Token    string `json:"token"`
	IssuedAt string `json:"issued_at"`
}

func main() {
	site := flag.String("site", "", "registered site identifier (e.g. ai, kcna, go-blog)")
	keyPath := flag.String("key", "", "path to the blog's EC P-256 private key PEM")
	outPath := flag.String("out", "data/comments_token.json", "output JSON file for Hugo data directory (use '-' for stdout)")
	flag.Parse()

	if *site == "" || *keyPath == "" {
		fmt.Fprintln(os.Stderr, "usage: comments-sign -site <id> -key <ec-private.pem> [-out data/comments_token.json]")
		os.Exit(2)
	}

	priv, err := ccrypto.LoadPrivateKey(*keyPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error loading key %s: %v\n", *keyPath, err)
		os.Exit(1)
	}

	now := time.Now().UTC()
	tok, _, err := ccrypto.SignBuildToken(*site, priv, now)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error signing build token: %v\n", err)
		os.Exit(1)
	}

	payload, err := json.MarshalIndent(tokenFile{
		Site:     *site,
		Token:    tok,
		IssuedAt: now.Format(time.RFC3339),
	}, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "error encoding json: %v\n", err)
		os.Exit(1)
	}
	payload = append(payload, '\n')

	if *outPath == "-" {
		_, _ = os.Stdout.Write(payload)
		return
	}

	if err := os.MkdirAll(filepath.Dir(*outPath), 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "error creating output directory: %v\n", err)
		os.Exit(1)
	}
	tmp := *outPath + ".tmp"
	if err := os.WriteFile(tmp, payload, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "error writing %s: %v\n", tmp, err)
		os.Exit(1)
	}
	if err := os.Rename(tmp, *outPath); err != nil {
		fmt.Fprintf(os.Stderr, "error renaming %s to %s: %v\n", tmp, *outPath, err)
		os.Exit(1)
	}
}
