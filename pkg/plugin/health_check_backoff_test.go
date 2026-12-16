/*
Copyright 2026 The Kubernetes Authors.
Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at
    http://www.apache.org/licenses/LICENSE-2.0
Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package plugin

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws/retry"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"go.uber.org/zap"
	pbv1 "k8s.io/kms/apis/v1beta1"
	pb "k8s.io/kms/apis/v2"
	"sigs.k8s.io/aws-encryption-provider/pkg/cloud"
)

func TestHealthCheckKMSOptionsFixedDelay(t *testing.T) {
	// Start from a non-default attempt count to check that it is overridden.
	o := kms.Options{Retryer: retry.NewStandard(func(so *retry.StandardOptions) {
		so.MaxAttempts = 5
	})}
	healthCheckKMSOptions(&o)

	if got := o.Retryer.MaxAttempts(); got != healthCheckMaxAttempts {
		t.Fatalf("MaxAttempts() = %d, want %d", got, healthCheckMaxAttempts)
	}
	// The default backoff is random, so check many times to catch any jitter.
	for i := 0; i < 100; i++ {
		for _, attempt := range []int{1, 2} {
			d, err := o.Retryer.RetryDelay(attempt, errors.New("x"))
			if err != nil {
				t.Fatalf("RetryDelay(%d) returned error: %v", attempt, err)
			}
			if d != healthCheckMaxBackoff {
				t.Fatalf("RetryDelay(%d) = %v, want %v", attempt, d, healthCheckMaxBackoff)
			}
		}
	}
}

// recordingKMS wraps a KMS client and records the per-call options of each call.
type recordingKMS struct {
	cloud.AWSKMSv2
	mu         sync.Mutex
	encryptOpt [][]func(*kms.Options)
	decryptOpt [][]func(*kms.Options)
}

func (r *recordingKMS) Encrypt(ctx context.Context, in *kms.EncryptInput, optFns ...func(*kms.Options)) (*kms.EncryptOutput, error) {
	r.mu.Lock()
	r.encryptOpt = append(r.encryptOpt, optFns)
	r.mu.Unlock()
	return r.AWSKMSv2.Encrypt(ctx, in, optFns...)
}

func (r *recordingKMS) Decrypt(ctx context.Context, in *kms.DecryptInput, optFns ...func(*kms.Options)) (*kms.DecryptOutput, error) {
	r.mu.Lock()
	r.decryptOpt = append(r.decryptOpt, optFns)
	r.mu.Unlock()
	return r.AWSKMSv2.Decrypt(ctx, in, optFns...)
}

// assertHealthCheckOpts checks that optFns set the fixed health-check backoff.
func assertHealthCheckOpts(t *testing.T, name string, optFns []func(*kms.Options)) {
	t.Helper()
	if len(optFns) == 0 {
		t.Fatalf("%s: no KMS options passed, want health-check options", name)
	}
	o := kms.Options{Retryer: retry.NewStandard()}
	for _, fn := range optFns {
		fn(&o)
	}
	d, err := o.Retryer.RetryDelay(2, errors.New("x"))
	if err != nil || d != healthCheckMaxBackoff {
		t.Fatalf("%s: RetryDelay(2) = %v, %v; want %v, nil", name, d, err, healthCheckMaxBackoff)
	}
}

func newRecordingMock() *recordingKMS {
	c := &cloud.KMSMock{}
	c.SetEncryptResp("foo", nil)
	c.SetDecryptResp("foo", nil)
	return &recordingKMS{AWSKMSv2: c}
}

func TestHealthCheckOptionsOnlyOnHealthCallsV2(t *testing.T) {
	zap.ReplaceGlobals(zap.NewExample())
	r := newRecordingMock()
	h := NewSharedHealthCheck(DefaultHealthCheckPeriod, DefaultErrcBufSize)
	go h.Start()
	defer h.Stop()
	p := NewV2(key, r, nil, h)

	if err := p.Health(); err != nil {
		t.Fatalf("Health() = %v", err)
	}
	if len(r.encryptOpt) != 1 || len(r.decryptOpt) != 1 {
		t.Fatalf("got %d Encrypt and %d Decrypt calls, want 1 each", len(r.encryptOpt), len(r.decryptOpt))
	}
	assertHealthCheckOpts(t, "Health Encrypt", r.encryptOpt[0])
	assertHealthCheckOpts(t, "Health Decrypt", r.decryptOpt[0])

	// apiserver traffic must keep the client's default retry behaviour.
	ctx := context.Background()
	enc, err := p.Encrypt(ctx, &pb.EncryptRequest{Plaintext: []byte("foo")})
	if err != nil {
		t.Fatalf("Encrypt() = %v", err)
	}
	if _, err := p.Decrypt(ctx, &pb.DecryptRequest{Ciphertext: enc.Ciphertext}); err != nil {
		t.Fatalf("Decrypt() = %v", err)
	}
	if n := len(r.encryptOpt[1]); n != 0 {
		t.Fatalf("apiserver Encrypt passed %d KMS options, want 0", n)
	}
	if n := len(r.decryptOpt[1]); n != 0 {
		t.Fatalf("apiserver Decrypt passed %d KMS options, want 0", n)
	}
}

func TestHealthCheckOptionsOnlyOnHealthCallsV1(t *testing.T) {
	zap.ReplaceGlobals(zap.NewExample())
	r := newRecordingMock()
	h := NewSharedHealthCheck(DefaultHealthCheckPeriod, DefaultErrcBufSize)
	go h.Start()
	defer h.Stop()
	p := New(key, r, nil, h)

	if err := p.Health(); err != nil {
		t.Fatalf("Health() = %v", err)
	}
	if len(r.encryptOpt) != 1 {
		t.Fatalf("got %d Encrypt calls, want 1", len(r.encryptOpt))
	}
	assertHealthCheckOpts(t, "Health Encrypt", r.encryptOpt[0])

	if _, err := p.Encrypt(context.Background(), &pbv1.EncryptRequest{Plain: []byte("foo")}); err != nil {
		t.Fatalf("Encrypt() = %v", err)
	}
	if n := len(r.encryptOpt[1]); n != 0 {
		t.Fatalf("apiserver Encrypt passed %d KMS options, want 0", n)
	}
}

// TestHealthXKSUnreachableV2 runs a real KMS client against a server that always
// returns the retryable 500 KMS sends while an external key store proxy is
// unreachable. Each response takes 500ms, the time KMS spends on the proxy before
// giving up (250ms timeout plus one retry). The health check must finish its 3
// attempts inside the 5s deadline and report the KMS error, which livez treats as
// user-induced.
func TestHealthXKSUnreachableV2(t *testing.T) {
	zap.ReplaceGlobals(zap.NewExample())

	const serverLatency = 500 * time.Millisecond
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		time.Sleep(serverLatency)
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"__type":"KMSInternalException","message":"AWS KMS cannot communicate with the external key store proxy. This might be a transient network issue."}`))
	}))
	defer srv.Close()

	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "secret")
	t.Setenv("AWS_SESSION_TOKEN", "")
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_CONFIG_FILE", "/dev/null")
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", "/dev/null")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	// Health checks must ignore a client-wide attempt count.
	t.Setenv("AWS_MAX_ATTEMPTS", "5")

	svc, err := cloud.New("us-west-2", srv.URL, 0, 0, 0, "")
	if err != nil {
		t.Fatalf("cloud.New() = %v", err)
	}
	h := NewSharedHealthCheck(DefaultHealthCheckPeriod, DefaultErrcBufSize)
	go h.Start()
	defer h.Stop()
	p := NewV2(key, svc, nil, h)

	start := time.Now()
	err = p.Health()
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("Health() = nil, want KMS error")
	}
	// 3 attempts x 500ms + 2 delays x 500ms = 2.5s; allow slack for slow CI.
	if elapsed > 4*time.Second {
		t.Fatalf("Health() took %v, want <= 4s", elapsed)
	}
	var maxAttemptsErr *retry.MaxAttemptsError
	if !errors.As(err, &maxAttemptsErr) {
		t.Fatalf("Health() = %v, want a retry.MaxAttemptsError", err)
	}
	if maxAttemptsErr.Attempt != healthCheckMaxAttempts {
		t.Fatalf("Health() gave up after %d attempts, want %d", maxAttemptsErr.Attempt, healthCheckMaxAttempts)
	}
	var kmsErr *kmstypes.KMSInternalException
	if !errors.As(err, &kmsErr) {
		t.Fatalf("Health() = %v, want a KMSInternalException", err)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Health() = %v, want KMS error, not a deadline", err)
	}
	if n := requests.Load(); n != healthCheckMaxAttempts {
		t.Fatalf("server got %d requests, want %d", n, healthCheckMaxAttempts)
	}

	// Force a fresh check so Live() runs Health() again instead of using the cached result.
	h.lastMu.Lock()
	h.lastTs = time.Time{}
	h.lastErr = nil
	h.lastMu.Unlock()
	if err := p.Live(); err != nil {
		t.Fatalf("Live() = %v, want nil (XKS error is user-induced)", err)
	}
}
