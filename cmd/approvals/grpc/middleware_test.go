package grpc

import (
	"context"
	"errors"
	"testing"

	validation "github.com/go-ozzo/ozzo-validation/v4"
	pkgerrors "github.com/pkg/errors"
	"go.uber.org/zap"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type missing struct{}

func (missing) Error() string { return "missing" }
func (missing) NotFound()     {}

func TestErrors(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want codes.Code
	}{
		{name: "none", err: nil, want: codes.OK},
		{name: "validation", err: pkgerrors.Wrap(validation.Errors{"name": errors.New("required")}, "create"), want: codes.InvalidArgument},
		{name: "not found", err: pkgerrors.Wrap(missing{}, "get"), want: codes.NotFound},
		{name: "status", err: status.Error(codes.Unimplemented, "later"), want: codes.Unimplemented},
		{name: "other", err: errors.New("database password rejected"), want: codes.Internal},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			handler := func(context.Context, any) (any, error) { return nil, tt.err }
			_, err := Errors(zap.NewNop())(context.Background(), nil, nil, handler)
			if got := status.Code(err); got != tt.want {
				t.Errorf("Errors() code = %v, want %v (error %v)", got, tt.want, err)
			}
		})
	}
}
