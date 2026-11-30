package main

import (
	"context"
	"flag"
	"log/slog"
	"net/url"
	"os"
	"time"

	"github.com/ondrej-li/comments/internal/config"
	ccrypto "github.com/ondrej-li/comments/internal/crypto"
	"github.com/ondrej-li/comments/internal/mailer"
	"github.com/ondrej-li/comments/internal/moderator"
	"github.com/ondrej-li/comments/internal/store"
)

func main() {
	cfgPath := flag.String("config", "/etc/comments/sites.toml", "path to TOML configuration file")
	batchSize := flag.Int("limit", 20, "maximum verified comments to moderate per run")
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		logger.Error("load config failed", "path", *cfgPath, "err", err)
		os.Exit(1)
	}

	magicPriv, err := ccrypto.LoadPrivateKey(cfg.Server.MagicKeyFile)
	if err != nil {
		logger.Error("load magic key failed", "path", cfg.Server.MagicKeyFile, "err", err)
		os.Exit(1)
	}

	st, err := store.Open(cfg.Server.DBPath)
	if err != nil {
		logger.Error("open sqlite failed", "path", cfg.Server.DBPath, "err", err)
		os.Exit(1)
	}
	defer func() { _ = st.Close() }()

	sender := &mailer.SMTPSender{
		Addr:     cfg.SMTP.Addr,
		Username: cfg.SMTP.Username,
		Password: cfg.SMTP.Password,
		StartTLS: cfg.SMTP.StartTLS,
		Timeout:  10 * time.Second,
		Helo:     cfg.SMTP.Helo,
	}

	classifier := &moderator.LLMClassifier{
		APIURL:        cfg.Moderator.APIURL,
		APIKey:        os.Getenv(cfg.Moderator.APIKeyEnv),
		Model:         cfg.Moderator.Model,
		MinConfidence: cfg.Moderator.MinConfidence,
		MaxURLs:       cfg.Moderator.MaxURLs,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	verified, err := st.ListVerified(ctx, *batchSize)
	if err != nil {
		logger.Error("list verified comments failed", "err", err)
		os.Exit(1)
	}
	if len(verified) == 0 {
		return
	}

	now := time.Now().UTC()
	for _, c := range verified {
		siteCfg, ok := cfg.Sites[c.Site]
		if !ok {
			logger.Warn("skipping verified comment for unknown site", "site", c.Site, "comment_id", c.ID)
			continue
		}

		verdict, err := classifier.Classify(ctx, moderator.Input{
			SiteName: siteCfg.Name,
			SiteNote: siteCfg.ModerationNote,
			PostPath: c.Post,
			Lang:     c.Lang,
			Author:   c.Author,
			Body:     c.Body,
		})
		if err != nil {
			logger.Warn("moderator classifier error; failing closed to escalate", "comment_id", c.ID, "err", err)
			verdict = moderator.Verdict{
				Decision: moderator.DecisionEscalate,
				Reason:   verdict.Reason,
			}
			if verdict.Reason == "" {
				verdict.Reason = "automated classifier unavailable"
			}
		}

		switch verdict.Decision {
		case moderator.DecisionApprove:
			_, err := st.ApplyModeration(ctx, c.ID, c.Site, store.StatusPublished, verdict.Reason, now, store.StatusVerified)
			if err != nil {
				logger.Error("approve update failed", "comment_id", c.ID, "err", err)
				continue
			}
			logger.Info("auto-approved comment", "site", c.Site, "post", c.Post, "comment_id", c.ID, "confidence", verdict.Confidence)

			if cfg.Moderator.NotifyOnApprove && siteCfg.NotifyEmail != "" {
				hideTok, _, err := ccrypto.SignModerationToken("hide", c.ID, c.Site, magicPriv, now)
				if err == nil {
					hideLink := cfg.Server.PublicURL + "/v1/moderate?token=" + url.QueryEscape(hideTok)
					if err := sender.SendPublishedNotice(ctx, mailer.PublishedNoticeEmail{
						From:     siteCfg.FromEmail,
						To:       siteCfg.NotifyEmail,
						SiteName: siteCfg.Name,
						PostURL:  c.PostURL,
						Author:   c.Author,
						Body:     c.Body,
						Reason:   verdict.Reason,
						HideLink: hideLink,
					}); err != nil {
						logger.Error("send published notice failed", "comment_id", c.ID, "err", err)
					}
				}
			}

		case moderator.DecisionReject:
			_, err := st.ApplyModeration(ctx, c.ID, c.Site, store.StatusRejected, verdict.Reason, now, store.StatusVerified)
			if err != nil {
				logger.Error("reject update failed", "comment_id", c.ID, "err", err)
				continue
			}
			logger.Info("auto-rejected comment", "site", c.Site, "post", c.Post, "comment_id", c.ID, "reason", verdict.Reason)

		default:
			_, err := st.ApplyModeration(ctx, c.ID, c.Site, store.StatusEscalated, verdict.Reason, now, store.StatusVerified)
			if err != nil {
				logger.Error("escalate update failed", "comment_id", c.ID, "err", err)
				continue
			}
			logger.Info("escalated comment for owner review", "site", c.Site, "post", c.Post, "comment_id", c.ID, "reason", verdict.Reason)

			if siteCfg.NotifyEmail != "" {
				approveTok, _, err1 := ccrypto.SignModerationToken("approve", c.ID, c.Site, magicPriv, now)
				rejectTok, _, err2 := ccrypto.SignModerationToken("reject", c.ID, c.Site, magicPriv, now)
				if err1 == nil && err2 == nil {
					err = sender.SendEscalation(ctx, mailer.EscalationEmail{
						From:        siteCfg.FromEmail,
						To:          siteCfg.NotifyEmail,
						SiteName:    siteCfg.Name,
						PostURL:     c.PostURL,
						Author:      c.Author,
						Body:        c.Body,
						Reason:      verdict.Reason,
						ApproveLink: cfg.Server.PublicURL + "/v1/moderate?token=" + url.QueryEscape(approveTok),
						RejectLink:  cfg.Server.PublicURL + "/v1/moderate?token=" + url.QueryEscape(rejectTok),
					})
					if err != nil {
						logger.Error("send escalation email failed", "comment_id", c.ID, "err", err)
					}
				}
			}
		}
	}
}
