package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	ccrypto "github.com/ondrej-li/comments/internal/crypto"
)

func main() {
	outDir := flag.String("out", ".", "directory where key files will be created")
	name := flag.String("name", "", "key prefix (creates <name>.ec.key.pem and <name>.ec.pub.pem)")
	force := flag.Bool("force", false, "overwrite existing key files")
	flag.Parse()

	if *name == "" {
		fmt.Fprintln(os.Stderr, "usage: comments-keygen -name <site|magic> [-out /etc/comments/keys] [-force]")
		os.Exit(2)
	}

	privPath := filepath.Join(*outDir, *name+".ec.key.pem")
	pubPath := filepath.Join(*outDir, *name+".ec.pub.pem")

	if !*force {
		for _, p := range []string{privPath, pubPath} {
			if _, err := os.Stat(p); err == nil {
				fmt.Fprintf(os.Stderr, "refusing to overwrite existing file %s (pass -force to replace)\n", p)
				os.Exit(1)
			}
		}
	}

	privPEM, pubPEM, err := ccrypto.GenerateECKeypair()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error generating keypair: %v\n", err)
		os.Exit(1)
	}

	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "error creating directory %s: %v\n", *outDir, err)
		os.Exit(1)
	}
	if err := os.WriteFile(privPath, privPEM, 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "error writing private key %s: %v\n", privPath, err)
		os.Exit(1)
	}
	if err := os.WriteFile(pubPath, pubPEM, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "error writing public key %s: %v\n", pubPath, err)
		os.Exit(1)
	}

	fmt.Printf("Wrote %s (0600) and %s (0644)\n", privPath, pubPath)
}
