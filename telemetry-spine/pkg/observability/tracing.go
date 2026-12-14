package observability

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
)

const TraceParentHeader = "traceparent"

// RecordedSpan captures a finished OpenTelemetry span for end-to-end trace lineage assertions.
type RecordedSpan struct {
	Name         string
	TraceID      string
	SpanID       string
	ParentSpanID string
	ServiceName  string
	Attributes   map[string]string
}

// SpanRecorder is a thread-safe OpenTelemetry SpanExporter that stores exported spans in memory
// and optionally delegates to an external OTLP exporter.
type SpanRecorder struct {
	serviceName string
	downstream  sdktrace.SpanExporter

	mu    sync.RWMutex
	spans []RecordedSpan
}

// NewSpanRecorder creates a thread-safe OpenTelemetry span recorder.
func NewSpanRecorder(serviceName string, downstream sdktrace.SpanExporter) *SpanRecorder {
	return &SpanRecorder{
		serviceName: serviceName,
		downstream:  downstream,
	}
}

// ExportSpans implements sdktrace.SpanExporter with a bounded 4,096-span retention window.
func (r *SpanRecorder) ExportSpans(ctx context.Context, spans []sdktrace.ReadOnlySpan) error {
	r.mu.Lock()
	if len(r.spans)+len(spans) > 4096 {
		keep := 2048
		if len(r.spans) > keep {
			copy(r.spans, r.spans[len(r.spans)-keep:])
			r.spans = r.spans[:keep]
		} else {
			r.spans = r.spans[:0]
		}
	}
	for _, s := range spans {
		attrs := make(map[string]string, len(s.Attributes()))
		for _, kv := range s.Attributes() {
			attrs[string(kv.Key)] = kv.Value.Emit()
		}
		var parentID string
		if s.Parent().SpanID().IsValid() {
			parentID = s.Parent().SpanID().String()
		}
		r.spans = append(r.spans, RecordedSpan{
			Name:         s.Name(),
			TraceID:      s.SpanContext().TraceID().String(),
			SpanID:       s.SpanContext().SpanID().String(),
			ParentSpanID: parentID,
			ServiceName:  r.serviceName,
			Attributes:   attrs,
		})
	}
	r.mu.Unlock()

	if r.downstream != nil {
		return r.downstream.ExportSpans(ctx, spans)
	}
	return nil
}

// Shutdown implements sdktrace.SpanExporter.
func (r *SpanRecorder) Shutdown(ctx context.Context) error {
	if r.downstream != nil {
		return r.downstream.Shutdown(ctx)
	}
	return nil
}

// Spans returns a snapshot of all recorded OpenTelemetry spans.
func (r *SpanRecorder) Spans() []RecordedSpan {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]RecordedSpan, len(r.spans))
	copy(out, r.spans)
	return out
}

// TracingProvider bundles an OpenTelemetry TracerProvider, Tracer, W3C propagator, and SpanRecorder.
type TracingProvider struct {
	Provider   *sdktrace.TracerProvider
	Tracer     trace.Tracer
	Propagator propagation.TextMapPropagator
	Recorder   *SpanRecorder
}

// NewTracingProvider initializes an OpenTelemetry SDK TracerProvider using W3C TraceContext propagation.
func NewTracingProvider(serviceName string) *TracingProvider {
	rec := NewSpanRecorder(serviceName, nil)
	res := resource.NewSchemaless(attribute.String("service.name", serviceName))
	tp := sdktrace.NewTracerProvider(
		sdktrace.WithSyncer(rec),
		sdktrace.WithResource(res),
		sdktrace.WithSampler(sdktrace.AlwaysSample()),
	)
	prop := propagation.NewCompositeTextMapPropagator(propagation.TraceContext{}, propagation.Baggage{})
	return &TracingProvider{
		Provider:   tp,
		Tracer:     tp.Tracer(serviceName),
		Propagator: prop,
		Recorder:   rec,
	}
}

// Shutdown flushes and closes the TracerProvider cleanly.
func (t *TracingProvider) Shutdown(ctx context.Context) error {
	if t == nil || t.Provider == nil {
		return nil
	}
	return t.Provider.Shutdown(ctx)
}

// UnaryServerInterceptor extracts W3C traceparent from incoming gRPC metadata and starts a server span.
func (t *TracingProvider) UnaryServerInterceptor() grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		ctx = t.extractGRPCContext(ctx)
		ctx, span := t.Tracer.Start(ctx, info.FullMethod, trace.WithSpanKind(trace.SpanKindServer))
		defer span.End()
		return handler(ctx, req)
	}
}

// StreamServerInterceptor extracts W3C traceparent from incoming gRPC stream metadata and starts a stream span.
func (t *TracingProvider) StreamServerInterceptor() grpc.StreamServerInterceptor {
	return func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		ctx := t.extractGRPCContext(ss.Context())
		ctx, span := t.Tracer.Start(ctx, info.FullMethod, trace.WithSpanKind(trace.SpanKindServer))
		defer span.End()
		return handler(srv, &tracedServerStream{ServerStream: ss, ctx: ctx})
	}
}

// UnaryClientInterceptor injects W3C traceparent from ctx into outgoing gRPC calls.
func (t *TracingProvider) UnaryClientInterceptor() grpc.UnaryClientInterceptor {
	return func(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, invoker grpc.UnaryInvoker, opts ...grpc.CallOption) error {
		ctx, span := t.Tracer.Start(ctx, method, trace.WithSpanKind(trace.SpanKindClient))
		defer span.End()
		ctx = t.injectGRPCContext(ctx)
		return invoker(ctx, method, req, reply, cc, opts...)
	}
}

// InjectHeaders writes the current span's W3C traceparent into an arbitrary string map (e.g., NATS headers).
func (t *TracingProvider) InjectHeaders(ctx context.Context, dst map[string]string) {
	if t == nil || dst == nil {
		return
	}
	t.Propagator.Inject(ctx, propagation.MapCarrier(dst))
}

// ExtractHeaders extracts W3C traceparent from a string map (e.g., NATS headers) into ctx.
func (t *TracingProvider) ExtractHeaders(ctx context.Context, src map[string]string) context.Context {
	if t == nil || len(src) == 0 {
		return ctx
	}
	return t.Propagator.Extract(ctx, propagation.MapCarrier(src))
}

// TraceIDFromContext returns the active 32-hex W3C TraceID in ctx, or empty string if none.
func TraceIDFromContext(ctx context.Context) string {
	sc := trace.SpanContextFromContext(ctx)
	if sc.IsValid() {
		return sc.TraceID().String()
	}
	return ""
}

// NewW3CTraceParent generates a fresh valid W3C traceparent header value ("00-<traceID>-<spanID>-01").
func NewW3CTraceParent() (traceParent, traceID, spanID string) {
	var tb [16]byte
	var sb [8]byte
	_, _ = rand.Read(tb[:])
	_, _ = rand.Read(sb[:])
	// Ensure non-zero per W3C spec
	tb[0] |= 0x01
	sb[0] |= 0x01
	traceID = hex.EncodeToString(tb[:])
	spanID = hex.EncodeToString(sb[:])
	traceParent = fmt.Sprintf("00-%s-%s-01", traceID, spanID)
	return traceParent, traceID, spanID
}

func (t *TracingProvider) extractGRPCContext(ctx context.Context) context.Context {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return ctx
	}
	return t.Propagator.Extract(ctx, grpcMetadataCarrier(md))
}

func (t *TracingProvider) injectGRPCContext(ctx context.Context) context.Context {
	md, ok := metadata.FromOutgoingContext(ctx)
	if !ok {
		md = metadata.New(nil)
	} else {
		md = md.Copy()
	}
	t.Propagator.Inject(ctx, grpcMetadataCarrier(md))
	return metadata.NewOutgoingContext(ctx, md)
}

type tracedServerStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s *tracedServerStream) Context() context.Context { return s.ctx }

type grpcMetadataCarrier metadata.MD

func (c grpcMetadataCarrier) Get(key string) string {
	vals := metadata.MD(c).Get(strings.ToLower(key))
	if len(vals) == 0 {
		return ""
	}
	return vals[0]
}

func (c grpcMetadataCarrier) Set(key, val string) {
	metadata.MD(c).Set(strings.ToLower(key), val)
}

func (c grpcMetadataCarrier) Keys() []string {
	keys := make([]string, 0, len(c))
	for k := range c {
		keys = append(keys, k)
	}
	return keys
}
