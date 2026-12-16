/*
Copyright 2020 The Kubernetes Authors.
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
	"fmt"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"go.uber.org/zap"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	pb "k8s.io/kms/apis/v2"
	"sigs.k8s.io/aws-encryption-provider/pkg/cloud"
	"sigs.k8s.io/aws-encryption-provider/pkg/kmsplugin"
)

var _ pb.KeyManagementServiceServer = &V2Plugin{}

const (
	GRPC_V2 = "v2"
)

// Plugin implements the KeyManagementServiceServer
type V2Plugin struct {
	pb.UnimplementedKeyManagementServiceServer
	svc           cloud.AWSKMSv2
	keyID         string
	encryptionCtx map[string]string
	healthCheck   *SharedHealthCheck
}

// New returns a new *V2Plugin
func NewV2(key string, svc cloud.AWSKMSv2, encryptionCtx map[string]string, healthCheck *SharedHealthCheck) *V2Plugin {
	return newPluginV2(
		key,
		svc,
		encryptionCtx,
		healthCheck,
	)
}

func newPluginV2(
	key string,
	svc cloud.AWSKMSv2,
	encryptionCtx map[string]string,
	healthCheck *SharedHealthCheck,
) *V2Plugin {
	p := &V2Plugin{
		svc:         svc,
		keyID:       key,
		healthCheck: healthCheck,
	}
	if len(encryptionCtx) > 0 {
		p.encryptionCtx = make(map[string]string)
	}
	for k, v := range encryptionCtx {
		p.encryptionCtx[k] = v
	}
	return p
}

// Health checks KMS API availability.
//
// The goal is to:
//  1. not incur extra KMS API call if V2Plugin "Encrypt" method has already
//  2. return latest health status (cached KMS status must reflect the current)
//
// The error is sent via channel and consumed by goroutine.
// The error channel may be full and block, when there are too many failures.
// The error channel may be empty and block, when there's no failure.
// To handle those two cases, keep track latest health check timestamps.
//
// Call KMS "Encrypt" API call iff:
//  1. there was never a health check done
//  2. there was no health check done for the last "healthCheckPeriod"
//     (only use the cached error if the error is from recent API call)
func (p *V2Plugin) Health() error {
	recent, err := p.healthCheck.isRecentlyChecked()
	if !recent {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		encResult, err := p.encrypt(ctx, &pb.EncryptRequest{Plaintext: []byte("foo")}, healthCheckKMSOptions)
		p.healthCheck.RecordErr(err)
		if err != nil {
			zap.L().Warn("health check failed at encryption", zap.Error(err))
			return err
		}
		_, err = p.decrypt(ctx, &pb.DecryptRequest{Ciphertext: encResult.Ciphertext}, healthCheckKMSOptions)
		p.healthCheck.RecordErr(err)
		if err != nil {
			zap.L().Warn("health check failed at decryption", zap.Error(err))
		}
		return err
	}
	if err != nil {
		zap.L().Warn("cached health check failed", zap.Error(err))
	} else {
		zap.L().Debug("health check success")
	}
	return err
}

// Live checks the liveness of KMS API.
// If the error is user-induced (e.g., revoke CMK) or throttled, the function returns NO error.
// If the error is due to KMS availability, the function returns the error.
func (p *V2Plugin) Live() error {
	if err := p.Health(); err != nil {
		errType := kmsplugin.ParseError(err)
		if errType != kmsplugin.KMSErrorTypeUserInduced && errType != kmsplugin.KMSErrorTypeThrottled {
			return err
		}
	}
	return nil
}

// Status returns the V2Plugin server status
//
// If the KMS key is disabled or deleted, Status returns an error instead of a response,
// so the kube-apiserver stops using the key for new data. Status returns to normal once
// the key is usable again.
func (p *V2Plugin) Status(ctx context.Context, request *pb.StatusRequest) (*pb.StatusResponse, error) {
	healthz := "ok"
	if err := p.Health(); err != nil {
		if p.healthCheck.isKeyRevoked() {
			zap.L().Error("KMS key revoked, failing status", zap.Error(err))
			return nil, status.Errorf(codes.FailedPrecondition, "KMS key revoked: %v", err)
		}
		healthz = "err"
	}
	return &pb.StatusResponse{
		Version: "v2beta1",
		Healthz: healthz,
		KeyId:   p.keyID,
	}, nil
}

// Encrypt executes the encryption operation using AWS KMS
func (p *V2Plugin) Encrypt(ctx context.Context, request *pb.EncryptRequest) (*pb.EncryptResponse, error) {
	return p.encrypt(ctx, request)
}

// encrypt calls KMS Encrypt. optFns override the KMS client options for this call only.
func (p *V2Plugin) encrypt(ctx context.Context, request *pb.EncryptRequest, optFns ...func(*kms.Options)) (*pb.EncryptResponse, error) {
	zap.L().Debug("starting encrypt operation")

	startTime := time.Now()
	input := &kms.EncryptInput{
		Plaintext: request.Plaintext,
		KeyId:     aws.String(p.keyID),
	}
	if len(p.encryptionCtx) > 0 {
		zap.L().Debug("configuring encryption context", zap.String("ctx", fmt.Sprintf("%v", p.encryptionCtx)))
		input.EncryptionContext = p.encryptionCtx
	}

	result, err := p.svc.Encrypt(ctx, input, optFns...)
	if err != nil {
		select {
		case p.healthCheck.healthCheckErrc <- err:
		default:
		}
		errorType := kmsplugin.ParseError(err).String()
		zap.L().Error("request to encrypt failed", zap.String("error-type", errorType), zap.Error(err))
		failLabel := kmsplugin.GetStatusLabel(err, errorType)
		kmsLatencyMetric.WithLabelValues(p.keyID, failLabel, kmsplugin.OperationEncrypt, GRPC_V2).Observe(kmsplugin.GetMillisecondsSince(startTime))
		kmsOperationCounter.WithLabelValues(p.keyID, failLabel, kmsplugin.OperationEncrypt, GRPC_V2).Inc()
		return nil, fmt.Errorf("failed to encrypt %w", err)
	}

	zap.L().Debug("encrypt operation successful")
	kmsLatencyMetric.WithLabelValues(p.keyID, kmsplugin.StatusSuccess, kmsplugin.OperationEncrypt, GRPC_V2).Observe(kmsplugin.GetMillisecondsSince(startTime))
	kmsOperationCounter.WithLabelValues(p.keyID, kmsplugin.StatusSuccess, kmsplugin.OperationEncrypt, GRPC_V2).Inc()
	return &pb.EncryptResponse{
		Ciphertext: append([]byte(kmsplugin.KMSStorageVersionV2), result.CiphertextBlob...),
		KeyId:      p.keyID,
	}, nil
}

// Decrypt executes the decrypt operation using AWS KMS
func (p *V2Plugin) Decrypt(ctx context.Context, request *pb.DecryptRequest) (*pb.DecryptResponse, error) {
	return p.decrypt(ctx, request)
}

// decrypt calls KMS Decrypt. optFns override the KMS client options for this call only.
func (p *V2Plugin) decrypt(ctx context.Context, request *pb.DecryptRequest, optFns ...func(*kms.Options)) (*pb.DecryptResponse, error) {
	zap.L().Debug("starting decrypt operation")

	startTime := time.Now()

	if len(request.Ciphertext) == 0 {
		return nil, errors.New("invalid empty ciphertext")
	}
	storageVersion := kmsplugin.KMSStorageVersion(request.Ciphertext[0])
	switch storageVersion {
	case kmsplugin.KMSStorageVersionV2:
		request.Ciphertext = request.Ciphertext[1:]
	default:
		// enforce the kmsplugin.StorageVersion in v2
		return nil, fmt.Errorf("version %s in Ciphertext doesn't match kmsplugin", storageVersion)
	}
	input := &kms.DecryptInput{
		CiphertextBlob: request.Ciphertext,
	}
	if len(p.encryptionCtx) > 0 {
		zap.L().Debug("configuring encryption context", zap.String("ctx", fmt.Sprintf("%v", p.encryptionCtx)))
		input.EncryptionContext = p.encryptionCtx
	}

	result, err := p.svc.Decrypt(ctx, input, optFns...)
	if err != nil {
		errorType := kmsplugin.ParseError(err).String()
		if errorType != kmsplugin.KMSErrorTypeCorruption.String() {
			select {
			case p.healthCheck.healthCheckErrc <- err:
			default:
			}
		}
		zap.L().Error("request to decrypt failed", zap.String("error-type", errorType), zap.Error(err))
		failLabel := kmsplugin.GetStatusLabel(err, errorType)
		kmsLatencyMetric.WithLabelValues(p.keyID, failLabel, kmsplugin.OperationDecrypt, GRPC_V2).Observe(kmsplugin.GetMillisecondsSince(startTime))
		kmsOperationCounter.WithLabelValues(p.keyID, failLabel, kmsplugin.OperationDecrypt, GRPC_V2).Inc()
		return nil, fmt.Errorf("failed to decrypt %w", err)
	}

	zap.L().Debug("decrypt operation successful")
	kmsLatencyMetric.WithLabelValues(p.keyID, kmsplugin.StatusSuccess, kmsplugin.OperationDecrypt, GRPC_V2).Observe(kmsplugin.GetMillisecondsSince(startTime))
	kmsOperationCounter.WithLabelValues(p.keyID, kmsplugin.StatusSuccess, kmsplugin.OperationDecrypt, GRPC_V2).Inc()
	return &pb.DecryptResponse{Plaintext: result.Plaintext}, nil
}

// Register registers the V2Plugin with the grpc server
func (p *V2Plugin) Register(s *grpc.Server) {
	zap.L().Info("registering the kmsplugin plugin with grpc server")
	pb.RegisterKeyManagementServiceServer(s, p)
}
