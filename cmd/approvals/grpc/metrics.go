package grpc

import (
	"runtime"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"google.golang.org/grpc/codes"
)

const (
	labelPath   = "path"
	labelStatus = "status_code"
)

// Metrics stores the pointers to server metricOpts
type Metrics struct {
	requestCount     *prometheus.CounterVec
	requestHistogram *prometheus.HistogramVec
}

// NewMetrics takes in a prometheus metrics and initializes
// and registers metrics.
func NewMetrics(r prometheus.Registerer) *Metrics {
	return &Metrics{
		requestCount: promauto.With(r).NewCounterVec(
			prometheus.CounterOpts{
				Name: "approvals_api_request_count",
				Help: "the count of api requests",
			}, []string{labelPath, labelStatus},
		),
		requestHistogram: promauto.With(r).NewHistogramVec(
			prometheus.HistogramOpts{
				Name:    "approvals_api_request_latency_ms",
				Help:    "the latency measurements",
				Buckets: []float64{100, 250, 500, 1000, 2000, 5000},
			}, []string{labelPath},
		),
	}
}

// entryMetrics returns the start time and the name of the calling method.
func (s *Server) entryMetrics() (time.Time, string) {
	return time.Now(), callerName()
}

func (s *Server) exitMetrics(start time.Time, method string) {
	s.metrics.requestCount.WithLabelValues(method, codes.Unimplemented.String()).Inc()
	s.metrics.requestHistogram.WithLabelValues(method).Observe(float64(time.Since(start).Milliseconds()))
}

// callerName returns the method name of the function that called its caller.
func callerName() string {
	counter, _, _, ok := runtime.Caller(2)
	if !ok {
		return ""
	}
	name := runtime.FuncForPC(counter).Name()
	return name[strings.LastIndex(name, ".")+1:]
}
