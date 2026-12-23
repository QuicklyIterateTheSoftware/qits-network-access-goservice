// Command qits-network-access-goservice is the qits-network-access service in Go:
// WireGuard peer & node registry, private-edge gateway API, enrollment doors,
// and direct HTTPS ingress, unified with qits-node-tunnel and qits-access-companion.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"qits.wohlben.eu/qits-eventstream-golib"
	"qits.wohlben.eu/qits-integrations-golib/auth"
	"qits.wohlben.eu/qits-integrations-golib/db"
	"qits.wohlben.eu/qits-integrations-golib/health"
	"qits.wohlben.eu/qits-integrations-golib/httpx"
	"qits.wohlben.eu/qits-integrations-golib/telemetry"
	"qits.wohlben.eu/qits-integrations-golib/tlscert"
	"qits.wohlben.eu/qits-integrations-golib/tlsserve"
	"qits.wohlben.eu/qits-network-access-goservice/internal/api"
	"qits.wohlben.eu/qits-network-access-goservice/internal/bus"
	"qits.wohlben.eu/qits-network-access-goservice/internal/certificate"
	"qits.wohlben.eu/qits-network-access-goservice/internal/config"
	"qits.wohlben.eu/qits-network-access-goservice/internal/domain"
	"qits.wohlben.eu/qits-network-access-goservice/internal/idp"
	"qits.wohlben.eu/qits-network-access-goservice/internal/ingress"
	"qits.wohlben.eu/qits-network-access-goservice/internal/system"
	"qits.wohlben.eu/qits-network-access-goservice/migrations"
)

// Publisher names this service on every event it publishes.
const Publisher = "qits-network-access-goservice"

// version is stamped at image build time via -ldflags "-X main.version=<calver>".
var version = "0.0.0-dev"

func main() { os.Exit(start()) }

func start() int {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	stopHangups := ignoreHangups(slog.Default())
	err := run(ctx, nil)
	stopHangups()
	stop()
	if err != nil {
		slog.Error("qits-network-access-goservice stopped", "error", err)
		return 1
	}
	return 0
}

func ignoreHangups(log *slog.Logger) func() {
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range hup {
			log.Warn("ignored a SIGHUP: only SIGINT and SIGTERM stop this service")
		}
	}()
	return func() {
		signal.Stop(hup)
		close(hup)
		<-done
	}
}

// run serves until ctx ends. listening, when not nil, gets the bound addresses
// once the service listens; secure is nil without TLS.
func run(ctx context.Context, listening func(plain, secure net.Addr)) error {
	cfg, err := config.Load(version)
	if err != nil {
		return err
	}
	network, err := domain.ParseTunnelNetwork(cfg.TunnelCIDR, cfg.TunnelFirstHost)
	if err != nil {
		return err
	}
	tokens, err := auth.FromEnv()
	if err != nil {
		return err
	}
	var certHolder *tlscert.Holder
	if cfg.Ingress.TLS {
		certHolder, err = certificate.FromEnv(tlscert.Options{Tokens: tokens})
		if err != nil {
			return err
		}
	}

	shutdown, err := telemetry.Setup(ctx, telemetry.Options{Tokens: tokens})
	switch {
	case errors.Is(err, telemetry.ErrNoEndpoint):
		shutdown = func(context.Context) error { return nil }
	case err != nil:
		return err
	}
	defer shutdown(context.Background())

	log := telemetry.Logger(Publisher)
	slog.SetDefault(log)

	pool, err := db.OpenFromEnv(ctx)
	if err != nil {
		return err
	}
	defer pool.Close()
	pool.Patience = cfg.DBRetryDeadline
	if _, err := migrations.Apply(ctx, pool, log); err != nil {
		return err
	}

	esCfg, err := db.ConfigFromPrefix("QITS_RESOURCE_EVENTSTREAM")
	if err != nil {
		return err
	}
	esdb, err := db.Open(ctx, esCfg)
	if err != nil {
		return err
	}
	defer esdb.Close()
	esdb.Patience = cfg.DBRetryDeadline
	if _, err := migrations.ApplyEventstream(ctx, esdb, log); err != nil {
		return err
	}

	changes := domain.NewPeerChanges()
	userNames := idp.NewUserNames(cfg.IdpURL, tokens, telemetry.Logger("idp"))
	systemClient := system.New(cfg.SystemURL, tokens, telemetry.Logger("system"))

	registry := &domain.PeerRegistry{
		Pool:      pool,
		Network:   network,
		UserNames: userNames,
		Changes:   changes,
		Log:       log,
	}
	edges := &domain.PrivateEdges{
		Pool: pool,
		Log:  log,
	}

	listeners := bus.Listeners(registry, cfg.Environment, telemetry.Logger("bus"))
	if certHolder != nil {
		listeners = append(listeners, certificate.Listener(certHolder))
	}
	esBus, err := eventstream.New(eventstream.Options{
		Tokens:        tokens,
		Client:        httpx.NewClient(nil),
		DB:            esdb,
		Causation:     func(ctx context.Context) string { return httpx.From(ctx).CausationID },
		WithCausation: httpx.WithCausation,
		OnBehalfOf:    func(ctx context.Context) string { return httpx.From(ctx).OnBehalfOf },
		Logger:        telemetry.Logger("eventstream"),
		Publisher:     Publisher,
		Listeners:     listeners,
	})
	if err != nil {
		return err
	}
	registry.Bus = esBus
	go esBus.Run(ctx)

	var probes health.Registry
	probes.AddReadiness("database", pool.Ping)
	probes.AddReadiness("eventstream database", esdb.Ping)
	if certHolder != nil {
		probes.AddReadiness("public-certificate", func(context.Context) error {
			if !certHolder.Ready() {
				return errors.New("no public certificate yet")
			}
			return nil
		})
	}

	validator := auth.NewValidator()
	srv := api.New(api.Options{
		Environment:           cfg.Environment,
		OnboardingApplication: cfg.OnboardingApplication,
		NodeTunnelPath:        cfg.NodeTunnelPath,
		CompanionImage:        cfg.CompanionImage,
		CompanionEntrypoint:   cfg.CompanionEntrypoint,
		CompanionUser:         cfg.CompanionUser,
		Version:               cfg.Version,
		Registry:              registry,
		Edges:                 edges,
		Changes:               changes,
		Registrations:         systemClient,
		Validator:             validator,
		Health:                &probes,
		Log:                   log,
	})

	var ingressOpts ingress.Options
	if certHolder != nil {
		ingressOpts.CORS = cfg.Ingress.CORS
		ingressOpts.Domain = cfg.Domain
		if cfg.Ingress.Gate {
			ingressOpts.Gate = &auth.Normalizer{
				Validator: validator,
				Client:    tokens,
				Domain:    cfg.Domain,
				Log:       log,
			}
		}
	}
	handler := ingress.Wrap(srv, ingressOpts)

	plain, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		return err
	}
	tlsOpts := tlsserve.Options{
		PlainListener: plain,
		Log:           log,
		Linger:        30 * time.Second,
		ShutdownDelay: -1,
	}
	var secure net.Addr
	if certHolder != nil {
		tl, err := net.Listen("tcp", cfg.TLSAddr)
		if err != nil {
			plain.Close()
			return err
		}
		tlsOpts.Source = certHolder
		tlsOpts.TLSListener = tl
		tlsOpts.ShutdownDelay = 0
		secure = tl.Addr()
	}
	log.Info("qits-network-access-goservice listening",
		"addr", plain.Addr().String(),
		"tls", secure != nil,
		"gate", certHolder != nil && cfg.Ingress.Gate,
		"version", cfg.Version,
	)
	if listening != nil {
		listening(plain.Addr(), secure)
	}
	return tlsserve.Serve(ctx, handler, tlsOpts)
}
