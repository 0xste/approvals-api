package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"time"

	"github.com/0xste/approvals-api/cmd/approvals/config"
	proto "github.com/0xste/approvals-api/proto/gen"
	grpcprom "github.com/grpc-ecosystem/go-grpc-middleware/providers/prometheus"
	"github.com/grpc-ecosystem/go-grpc-middleware/v2/interceptors/recovery"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/spf13/pflag"
	"google.golang.org/grpc/status"

	apiGrpc "github.com/0xste/approvals-api/cmd/approvals/grpc"

	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"github.com/spf13/viper"
	"go.uber.org/zap"
	"golang.org/x/sync/errgroup"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/keepalive"
)

// readHeaderTimeout stops slow clients holding connections open.
const readHeaderTimeout = 5 * time.Second

func main() {
	dev := pflag.Bool("dev", true, "Development mode")
	envFile := pflag.String("env-file", "", "Load environment variables from file")
	pflag.Parse()
	err := viper.BindPFlags(pflag.CommandLine)
	if err != nil {
		log.Fatal(err)
	}

	//get config
	cfg, err := config.GetConfig(*dev, *envFile)
	if err != nil {
		log.Fatalf("error on getting config: %s", err)
	}

	logger, err := zap.NewDevelopment()
	if err != nil {
		log.Fatal(err)
	}

	if err = run(logger, cfg); err != nil {
		logger.Fatal(err.Error())
	}
}

func run(logger *zap.Logger, cfg *config.Config) error {
	registry := prometheus.NewRegistry()
	apiServer, err := apiGrpc.New(
		apiGrpc.WithLogger(logger),
		apiGrpc.WithMetricsRegistry(registry),
	)
	if err != nil {
		return fmt.Errorf("failed to create api server %s", err.Error())
	}

	grpcMetrics := grpcprom.NewServerMetrics()
	registry.MustRegister(grpcMetrics)

	grpcServer := grpc.NewServer(
		grpc.ChainUnaryInterceptor(
			grpcMetrics.UnaryServerInterceptor(),
			recovery.UnaryServerInterceptor(),
			apiGrpc.RequestTimeout(cfg.Server.RequestTimeout),
			apiGrpc.Errors(logger),
		),
		grpc.KeepaliveParams(keepalive.ServerParameters{
			MaxConnectionAge: time.Minute * 5,
		}),
		grpc.StreamInterceptor(grpcMetrics.StreamServerInterceptor()),
	)
	grpcMetrics.InitializeMetrics(grpcServer)

	proto.RegisterApprovalServiceServer(grpcServer, apiServer)

	grpcListener, err := net.Listen("tcp", cfg.Server.GRPCPort)
	if err != nil {
		return err
	}

	var group errgroup.Group
	group.Go(func() error {
		logger.Info("starting grpc server on port: " + cfg.Server.GRPCPort)
		return grpcServer.Serve(grpcListener)
	})
	group.Go(func() error {
		mux := runtime.NewServeMux(
			runtime.WithErrorHandler(CustomHTTPError),
		)

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		opts := []grpc.DialOption{
			grpc.WithTransportCredentials(insecure.NewCredentials()),
		}

		if err := proto.RegisterApprovalServiceHandlerFromEndpoint(ctx, mux, cfg.Server.GRPCPort, opts); err != nil {
			return err
		}

		httpListener, err := net.Listen("tcp", cfg.Server.HTTPPort)
		if err != nil {
			return err
		}

		logger.Info("Starting http gateway server on port: " + cfg.Server.HTTPPort)
		gateway := &http.Server{Handler: mux, ReadHeaderTimeout: readHeaderTimeout}
		return gateway.Serve(httpListener)
	})
	group.Go(func() error {
		httpServer := &http.Server{Handler: promhttp.HandlerFor(registry, promhttp.HandlerOpts{}), Addr: cfg.Server.PromPort, ReadHeaderTimeout: readHeaderTimeout}
		logger.Info("starting prometheus metric server on port: " + cfg.Server.PromPort)
		return httpServer.ListenAndServe()
	})

	return group.Wait()
}

type newError struct {
	Error errorBody `json:"error,omitempty"`
}

type errorBody struct {
	Message string `json:"message,omitempty"`
}

func CustomHTTPError(_ context.Context, _ *runtime.ServeMux, _ runtime.Marshaler, w http.ResponseWriter, _ *http.Request, err error) {
	const fallback = `{"error": {"message":"failed to marshal error message"}}`
	w.Header().Set("Content-type", "application/json")
	w.WriteHeader(runtime.HTTPStatusFromCode(status.Code(err)))
	jErr := json.NewEncoder(w).Encode(newError{
		Error: errorBody{
			Message: status.Convert(err).Message(),
		},
	})
	if jErr != nil {
		_, _ = w.Write([]byte(fallback))
	}
}
