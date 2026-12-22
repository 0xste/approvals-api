package grpc

import (
	"context"
	"errors"
	"time"

	validation "github.com/go-ozzo/ozzo-validation/v4"

	"go.uber.org/zap"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func RequestTimeout(timeout time.Duration) grpc.UnaryServerInterceptor {
	return func(
		ctx context.Context,
		req interface{},
		info *grpc.UnaryServerInfo,
		handler grpc.UnaryHandler,
	) (resp interface{}, err error) {
		nextCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()

		return handler(nextCtx, req)
	}
}

type notFoundError interface {
	Error() string
	NotFound()
}

func Errors(log *zap.Logger) grpc.UnaryServerInterceptor {
	m := func(ctx context.Context, req interface{}, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (interface{}, error) {
		// Run the next handler and catch any propagated error
		resp, err := handler(ctx, req)
		if err == nil {
			// no error, nothing to do here
			return resp, nil
		}

		// Check if the error is a gRPC one
		if _, ok := status.FromError(err); ok {
			return nil, err
		}

		var validationErrs validation.Errors
		if errors.As(err, &validationErrs) {
			st := status.New(codes.InvalidArgument, validationErrs.Error())
			return nil, st.Err()
		}

		var notFound notFoundError
		if errors.As(err, &notFound) {
			return nil, status.Error(codes.NotFound, notFound.Error())
		}

		log.Error(err.Error())

		return nil, status.Error(codes.Internal, "internal error")
	}

	return m
}
