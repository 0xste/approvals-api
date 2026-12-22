package grpc

import (
	"context"
	"strings"
	"testing"

	proto "github.com/0xste/approvals-api/proto/gen"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestUnimplementedMethods(t *testing.T) {
	registry := prometheus.NewRegistry()
	server, err := New(WithMetricsRegistry(registry))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	tests := []struct {
		method string
		call   func() error
	}{
		{"GetUser", func() error { _, err := server.GetUser(ctx, &proto.GetUserRequest{}); return err }},
		{"CreateApproval", func() error { _, err := server.CreateApproval(ctx, &proto.CreateApprovalRequest{}); return err }},
	}
	for _, tt := range tests {
		t.Run(tt.method, func(t *testing.T) {
			err := tt.call()
			if got := status.Code(err); got != codes.Unimplemented {
				t.Errorf("%s() code = %v, want %v", tt.method, got, codes.Unimplemented)
			}
			if got := status.Convert(err).Message(); !strings.Contains(got, tt.method) {
				t.Errorf("%s() message = %q, want it to name the method", tt.method, got)
			}
		})
	}
}
