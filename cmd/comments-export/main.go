package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ondrej-li/comments/internal/store"
)

type exportedComment struct {
	ID          string `json:"id"`
	Author      string `json:"author"`
	Body        string `json:"body"`
	PublishedAt string `json:"published_at"`
}

type exportFile struct {
	Site        string                       `json:"site"`
	GeneratedAt string                       `json:"generated_at"`
	Revision    int64                        `json:"revision"`
	Posts       map[string][]exportedComment `json:"posts"`
}

func main() {
	site := flag.String("site", "", "registered site identifier (e.g. ai, kcna, go-blog)")
	apiURL := flag.String("api", "http://127.0.0.1:8091", "loopback comments-server base URL (preferred over -db)")
	dbPath := flag.String("db", "", "optional direct SQLite path (used instead of -api when set)")
	outPath := flag.String("out", "data/comments_published.json", "output JSON file for Hugo data directory (use '-' for stdout)")
	revisionOnly := flag.Bool("revision-only", false, "print only the site's numeric revision timestamp and exit")
	flag.Parse()

	if *site == "" {
		fmt.Fprintln(os.Stderr, "usage: comments-export -site <id> [-api http://127.0.0.1:8091 | -db /path/to/comments.db] [-out data/comments_published.json]")
		os.Exit(2)
	}

	var exp exportFile
	var err error
	if *dbPath != "" {
		exp, err = exportFromDB(*site, *dbPath)
	} else {
		exp, err = exportFromAPI(*site, *apiURL)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error exporting comments for %s: %v\n", *site, err)
		os.Exit(1)
	}

	if *revisionOnly {
		fmt.Println(exp.Revision)
		return
	}

	payload, err := json.MarshalIndent(exp, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "error encoding export json: %v\n", err)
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

func exportFromAPI(site, baseURL string) (exportFile, error) {
	u := strings.TrimRight(baseURL, "/") + "/internal/export?site=" + url.QueryEscape(site)
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get(u)
	if err != nil {
		return exportFile{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return exportFile{}, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var exp exportFile
	if err := json.NewDecoder(resp.Body).Decode(&exp); err != nil {
		return exportFile{}, err
	}
	if exp.Posts == nil {
		exp.Posts = map[string][]exportedComment{}
	}
	return exp, nil
}

func exportFromDB(site, dbPath string) (exportFile, error) {
	exp := exportFile{
		Site:        site,
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Posts:       map[string][]exportedComment{},
	}
	if _, err := os.Stat(dbPath); err != nil {
		return exp, nil
	}
	st, err := store.OpenReadOnly(dbPath)
	if err != nil {
		return exportFile{}, err
	}
	defer func() { _ = st.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	byPost, rev, err := st.ExportPublishedBySite(ctx, site)
	if err != nil {
		return exportFile{}, err
	}
	exp.Revision = rev
	for postPath, list := range byPost {
		out := make([]exportedComment, 0, len(list))
		for _, c := range list {
			out = append(out, exportedComment{
				ID:          c.ID,
				Author:      c.Author,
				Body:        c.Body,
				PublishedAt: c.PublishedAt.Format(time.RFC3339),
			})
		}
		exp.Posts[postPath] = out
	}
	return exp, nil
}
