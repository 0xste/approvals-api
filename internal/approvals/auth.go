package approvals

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	proto "github.com/0xste/approvals-api/proto/gen/approvals/v1"
)

// Caller is who the request's token says it is from.
type Caller struct {
	ID string
	// Person is false for machines, which can ask for and accept approvals but never give them.
	Person bool
	Roles  []string
}

type callerKey struct{}

// Authenticate checks the bearer token of every call to this service against the issuer's published
// keys. Clerk is the issuer this is written for (https://clerk.com/docs).
func Authenticate(ctx context.Context, issuer string) (grpc.UnaryServerInterceptor, error) {
	u, err := url.Parse(issuer)
	if err != nil {
		return nil, fmt.Errorf("issuer: %w", err)
	}
	// Keys fetched over plain HTTP could be swapped in transit, so only loopback may do that.
	if ip := net.ParseIP(u.Hostname()); u.Scheme != "https" && (u.Scheme != "http" || ip == nil || !ip.IsLoopback()) {
		return nil, fmt.Errorf("issuer %q must use https", issuer)
	}
	keys := oidc.NewRemoteKeySet(ctx, strings.TrimSuffix(issuer, "/")+"/.well-known/jwks.json")
	verifier := oidc.NewVerifier(issuer, keys, &oidc.Config{SkipClientIDCheck: true, SupportedSigningAlgs: []string{oidc.RS256}})

	// Public keys and checkpoints are meant for anyone to check.
	open := map[string]bool{
		proto.ApprovalService_GetKeys_FullMethodName:       true,
		proto.ApprovalService_GetCheckpoint_FullMethodName: true,
	}
	prefix := "/" + proto.ApprovalService_ServiceDesc.ServiceName + "/"

	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		if !strings.HasPrefix(info.FullMethod, prefix) || open[info.FullMethod] {
			return handler(ctx, req)
		}
		caller, err := verify(ctx, verifier)
		if err != nil {
			return nil, status.Error(codes.Unauthenticated, "a valid bearer token is required")
		}
		return handler(context.WithValue(ctx, callerKey{}, caller), req)
	}, nil
}

func verify(ctx context.Context, verifier *oidc.IDTokenVerifier) (Caller, error) {
	values := metadata.ValueFromIncomingContext(ctx, "authorization")
	if len(values) != 1 {
		return Caller{}, fmt.Errorf("want one authorization header, got %d", len(values))
	}
	raw, ok := strings.CutPrefix(values[0], "Bearer ")
	if !ok {
		return Caller{}, fmt.Errorf("not a bearer token")
	}
	token, err := verifier.Verify(ctx, raw)
	if err != nil {
		return Caller{}, err
	}
	var claims struct {
		Roles any `json:"roles"`
	}
	if err := token.Claims(&claims); err != nil || token.Subject == "" {
		return Caller{}, fmt.Errorf("unusable claims")
	}
	// Clerk user ids start "user_". Machine tokens take custom claims from whoever creates them, so
	// only a person's roles are believed.
	caller := Caller{ID: token.Subject, Person: strings.HasPrefix(token.Subject, "user_")}
	if list, ok := claims.Roles.([]any); ok && caller.Person {
		for _, v := range list {
			if role, ok := v.(string); ok {
				caller.Roles = append(caller.Roles, role)
			}
		}
	}
	return caller, nil
}
