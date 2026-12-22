package utils

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"time"

	"github.com/Gpay-Remit/gpay-remit/metrics"
	"github.com/sirupsen/logrus"
	"github.com/stellar/go/clients/horizonclient"
	"github.com/stellar/go/keypair"
	"github.com/stellar/go/strkey"
	"github.com/stellar/go/txnbuild"
	"github.com/stellar/go/xdr"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

const stellarInstrumentationName = "github.com/Gpay-Remit/gpay-remit"

type ctxKey string

const (
	ctxRequestIDKey ctxKey = "requestID"
	ctxUserIDKey    ctxKey = "userID"
)

type AccountBalance struct {
	AssetCode   string `json:"asset_code"`
	AssetIssuer string `json:"asset_issuer,omitempty"`
	Balance     string `json:"balance"`
}

type StellarClientInterface interface {
	SubmitPayment(ctx context.Context, sourceSecret string, destination string, assetCode string, issuer string, amount string) (string, error)
	ValidateAccount(ctx context.Context, accountID string) error
	BuildEscrowTx(ctx context.Context, sender string, recipient string, assetCode string, issuer string, amount string) (string, error)
	BuildPaymentTx(ctx context.Context, sourceAccount txnbuild.Account, destination string, assetCode string, issuer string, amount string) (*txnbuild.Transaction, error)
	SignTx(ctx context.Context, envelopeXDR string, secretKey string) (string, error)
	GetAccountBalances(ctx context.Context, accountID string) ([]AccountBalance, error)
}

type StellarClient struct {
	client            *horizonclient.Client
	networkPassphrase string
}

func NewStellarClient(horizonURL, networkPassphrase string) StellarClientInterface {
	return &StellarClient{
		client:            &horizonclient.Client{HorizonURL: strings.TrimRight(strings.TrimSpace(horizonURL), "/")},
		networkPassphrase: strings.TrimSpace(networkPassphrase),
	}
}

func (s *StellarClient) HorizonURL() string {
	return s.client.HorizonURL
}

func (s *StellarClient) NetworkPassphrase() string {
	return s.networkPassphrase
}

func WithRequestContext(ctx context.Context, requestID string, userID interface{}) context.Context {
	ctx = context.WithValue(ctx, ctxRequestIDKey, requestID)
	if userID != nil {
		ctx = context.WithValue(ctx, ctxUserIDKey, userID)
	}
	return ctx
}

func requestContextFields(ctx context.Context) logrus.Fields {
	fields := logrus.Fields{}
	if requestID, ok := ctx.Value(ctxRequestIDKey).(string); ok && requestID != "" {
		fields["request_id"] = requestID
	}
	if userID := ctx.Value(ctxUserIDKey); userID != nil {
		fields["user_id"] = userID
	}
	return fields
}

func logWithContext(ctx context.Context, operation string) *logrus.Entry {
	return logrus.WithFields(requestContextFields(ctx)).WithField("stellar_operation", operation)
}

func startStellarSpan(ctx context.Context, operation string) (context.Context, trace.Span) {
	ctx, span := otel.Tracer(stellarInstrumentationName).Start(
		ctx,
		"stellar."+operation,
		trace.WithSpanKind(trace.SpanKindClient),
	)
	span.SetAttributes(attribute.String("rpc.system", "stellar"), attribute.String("stellar.operation", operation))
	return ctx, span
}

func finishStellarSpan(span trace.Span, err error) {
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, "Stellar operation failed")
	}
	span.End()
}

// SignTx signs a transaction envelope XDR with the provided secret key.
// It returns the signed XDR string. If signing fails, it returns the original XDR and an error.
func SignTx(ctx context.Context, envelopeXDR string, secretKey string, networkPassphrase string) (signedXDR string, returnErr error) {
	ctx, span := startStellarSpan(ctx, "sign_transaction")
	defer func() { finishStellarSpan(span, returnErr) }()
	fields := requestContextFields(ctx)
	maskedKey := "REDACTED"
	if len(secretKey) > 8 {
		maskedKey = secretKey[:4] + "..." + secretKey[len(secretKey)-4:]
	}
	fields["network_passphrase"] = networkPassphrase
	fields["secret_key_masked"] = maskedKey
	logrus.WithFields(fields).Info("Signing Stellar transaction")

	genericTx, err := txnbuild.TransactionFromXDR(envelopeXDR)
	if err != nil {
		logrus.WithFields(fields).WithError(err).Error("Failed to parse envelope XDR")
		return envelopeXDR, fmt.Errorf("failed to parse envelope XDR: %w", err)
	}

	tx, ok := genericTx.Transaction()
	if !ok {
		logrus.WithFields(fields).Error("XDR is not a transaction envelope")
		return envelopeXDR, fmt.Errorf("XDR is not a transaction envelope")
	}

	kp, err := keypair.ParseFull(secretKey)
	if err != nil {
		logrus.WithFields(fields).WithError(err).Error("Invalid secret key")
		return envelopeXDR, fmt.Errorf("invalid secret key: %w", err)
	}

	signedTx, err := tx.Sign(networkPassphrase, kp)
	if err != nil {
		logrus.WithFields(fields).WithError(err).Error("Failed to sign transaction")
		return envelopeXDR, fmt.Errorf("failed to sign transaction: %w", err)
	}

	signedXDR, err = signedTx.Base64()
	if err != nil {
		logrus.WithFields(fields).WithError(err).Error("Failed to encode signed transaction")
		return envelopeXDR, fmt.Errorf("failed to encode signed transaction: %w", err)
	}

	logrus.WithFields(fields).Info("Transaction signed successfully")
	return signedXDR, nil
}

// SignTx is a wrapper that uses the client's network passphrase.
func (s *StellarClient) SignTx(ctx context.Context, envelopeXDR string, secretKey string) (string, error) {
	return SignTx(ctx, envelopeXDR, secretKey, s.networkPassphrase)
}

// BuildPaymentTx creates an unsigned payment transaction.
func (s *StellarClient) BuildPaymentTx(ctx context.Context, sourceAccount txnbuild.Account, destination string, assetCode string, issuer string, amount string) (paymentTx *txnbuild.Transaction, returnErr error) {
	ctx, span := startStellarSpan(ctx, "build_payment_transaction")
	defer func() { finishStellarSpan(span, returnErr) }()
	logWithContext(ctx, "build_payment_tx").Info("Building payment transaction")

	var asset txnbuild.Asset
	if strings.ToUpper(assetCode) == "XLM" || assetCode == "" {
		asset = txnbuild.NativeAsset{}
	} else {
		asset = txnbuild.CreditAsset{Code: assetCode, Issuer: issuer}
	}

	tx, err := txnbuild.NewTransaction(
		txnbuild.TransactionParams{
			SourceAccount:        sourceAccount,
			IncrementSequenceNum: true,
			BaseFee:              txnbuild.MinBaseFee,
			Preconditions:        txnbuild.Preconditions{TimeBounds: txnbuild.NewInfiniteTimeout()},
			Operations: []txnbuild.Operation{
				&txnbuild.Payment{
					Destination: destination,
					Amount:      amount,
					Asset:       asset,
				},
			},
		},
	)
	if err != nil {
		logWithContext(ctx, "build_payment_tx").WithError(err).Error("Failed to build payment transaction")
		return nil, fmt.Errorf("failed to build payment transaction: %w", err)
	}
	return tx, nil
}

// SubmitPayment builds, signs, and submits a payment transaction in one go.
func (s *StellarClient) SubmitPayment(ctx context.Context, sourceSecret string, destination string, assetCode string, issuer string, amount string) (txHash string, returnErr error) {
	ctx, span := startStellarSpan(ctx, "submit_payment")
	span.SetAttributes(attribute.String("server.address", s.client.HorizonURL))
	defer func() { finishStellarSpan(span, returnErr) }()
	logWithContext(ctx, "submit_payment").Info("Starting submit payment flow")

	sourceKP, err := keypair.ParseFull(sourceSecret)
	if err != nil {
		logWithContext(ctx, "submit_payment").WithError(err).Error("Invalid source secret")
		return "", fmt.Errorf("invalid source secret: %w", err)
	}

	logWithContext(ctx, "submit_payment").WithField("source_account", sourceKP.Address()).Info("Loading source account")
	sourceAccount, err := s.client.AccountDetail(horizonclient.AccountRequest{
		AccountID: sourceKP.Address(),
	})
	if err != nil {
		logWithContext(ctx, "submit_payment").WithError(err).Error("Failed to load source account")
		return "", fmt.Errorf("failed to load source account: %w", err)
	}

	logWithContext(ctx, "submit_payment").Info("Building payment transaction")
	tx, err := s.BuildPaymentTx(ctx, &sourceAccount, destination, assetCode, issuer, amount)
	if err != nil {
		return "", err
	}

	xdr, err := tx.Base64()
	if err != nil {
		logWithContext(ctx, "submit_payment").WithError(err).Error("Failed to encode transaction")
		return "", fmt.Errorf("failed to encode transaction: %w", err)
	}

	logWithContext(ctx, "submit_payment").Info("Signing transaction")
	signedXDR, err := s.SignTx(ctx, xdr, sourceSecret)
	if err != nil {
		return "", err
	}

	// Re-parse signed XDR to submit
	genericTx, err := txnbuild.TransactionFromXDR(signedXDR)
	if err != nil {
		logWithContext(ctx, "submit_payment").WithError(err).Error("Failed to parse signed XDR")
		return "", fmt.Errorf("failed to parse signed XDR: %w", err)
	}
	signedTx, _ := genericTx.Transaction()

	logWithContext(ctx, "submit_payment").Info("Submitting transaction to Horizon")
	txResp, err := s.client.SubmitTransaction(signedTx)
	if err != nil {
		logWithContext(ctx, "submit_payment").WithError(err).Error("Failed to submit transaction")
		return "", fmt.Errorf("failed to submit transaction: %w", err)
	}

	logWithContext(ctx, "submit_payment").WithField("tx_hash", txResp.Hash).Info("Transaction submitted successfully")
	return txResp.Hash, nil
}

func (s *StellarClient) ValidateAccount(ctx context.Context, accountID string) (returnErr error) {
	ctx, span := startStellarSpan(ctx, "validate_account")
	span.SetAttributes(attribute.String("server.address", s.client.HorizonURL))
	defer func() { finishStellarSpan(span, returnErr) }()
	logWithContext(ctx, "validate_account").WithField("account_id", accountID).Info("Validating Stellar account")
	_, err := s.client.AccountDetail(horizonclient.AccountRequest{AccountID: accountID})
	if err != nil {
		logWithContext(ctx, "validate_account").WithError(err).Error("Invalid or non-existent account")
		return fmt.Errorf("invalid or non-existent account: %w", err)
	}
	return nil
}

func (s *StellarClient) BuildEscrowTx(ctx context.Context, sender string, recipient string, assetCode string, issuer string, amount string) (envelope string, returnErr error) {
	ctx, span := startStellarSpan(ctx, "build_escrow_transaction")
	span.SetAttributes(attribute.String("server.address", s.client.HorizonURL))
	defer func() { finishStellarSpan(span, returnErr) }()
	logWithContext(ctx, "build_escrow_tx").WithFields(logrus.Fields{
		"sender":     sender,
		"recipient":  recipient,
		"asset_code": assetCode,
	}).Info("Building escrow transaction envelope")

	sourceAccount, err := s.client.AccountDetail(horizonclient.AccountRequest{AccountID: sender})
	if err != nil {
		logWithContext(ctx, "build_escrow_tx").WithError(err).Error("Failed to load source account")
		return "", fmt.Errorf("failed to load source account: %w", err)
	}

	var asset txnbuild.Asset
	if assetCode == "XLM" {
		asset = txnbuild.NativeAsset{}
	} else {
		asset = txnbuild.CreditAsset{Code: assetCode, Issuer: issuer}
	}

	// This is a simplified version of escrow creation.
	// In a real scenario, this would likely involve a Soroban contract call
	// or a multi-sig escrow account setup.
	// For this task, we'll build a simple payment transaction that can be used
	// as a placeholder for the escrow transaction envelope.
	tx, err := txnbuild.NewTransaction(
		txnbuild.TransactionParams{
			SourceAccount:        &sourceAccount,
			IncrementSequenceNum: true,
			BaseFee:              txnbuild.MinBaseFee,
			Preconditions:        txnbuild.Preconditions{TimeBounds: txnbuild.NewInfiniteTimeout()},
			Operations: []txnbuild.Operation{
				&txnbuild.Payment{
					Destination: recipient,
					Amount:      amount,
					Asset:       asset,
				},
			},
		},
	)
	if err != nil {
		logWithContext(ctx, "build_escrow_tx").WithError(err).Error("Failed to build escrow transaction")
		return "", fmt.Errorf("failed to build escrow transaction: %w", err)
	}

	xdr, err := tx.Base64()
	if err != nil {
		logWithContext(ctx, "build_escrow_tx").WithError(err).Error("Failed to encode transaction to XDR")
		return "", fmt.Errorf("failed to encode transaction to XDR: %w", err)
	}

	logWithContext(ctx, "build_escrow_tx").Info("Escrow transaction envelope built successfully")
	return xdr, nil
}

func (s *StellarClient) GetAccountBalances(ctx context.Context, accountID string) (balances []AccountBalance, returnErr error) {
	ctx, span := startStellarSpan(ctx, "get_account_balances")
	span.SetAttributes(attribute.String("server.address", s.client.HorizonURL))
	defer func() { finishStellarSpan(span, returnErr) }()
	logWithContext(ctx, "get_account_balances").WithField("account_id", accountID).Info("Fetching Stellar account balances")
	account, err := s.client.AccountDetail(horizonclient.AccountRequest{AccountID: accountID})
	if err != nil {
		logWithContext(ctx, "get_account_balances").WithError(err).Error("Failed to fetch account balances")
		return nil, fmt.Errorf("failed to fetch account balances: %w", err)
	}

	balances = make([]AccountBalance, 0, len(account.Balances))
	for _, b := range account.Balances {
		code := b.Asset.Code
		if b.Asset.Type == "native" || code == "" {
			code = "XLM"
		}
		balances = append(balances, AccountBalance{
			AssetCode:   code,
			AssetIssuer: b.Asset.Issuer,
			Balance:     b.Balance,
		})
	}
	return balances, nil
}

// CheckHorizon pings the Horizon root endpoint. It returns an error when Horizon
// cannot be reached or answers with a 5xx status. Callers bound it through ctx.
func CheckHorizon(ctx context.Context, horizonURL string) error {
	url := strings.TrimSpace(horizonURL)
	if url == "" {
		return errors.New("horizon URL not configured")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= http.StatusInternalServerError {
		return fmt.Errorf("horizon returned %s", resp.Status)
	}
	return nil
}

// StartHorizonMonitor probes the Horizon root every interval (10s by default)
// and keeps stellar_horizon_up current, so an outage is visible between health
// probes. The alert in monitoring/stellar-horizon-alerts.yml fires after 1 minute down.
func StartHorizonMonitor(ctx context.Context, horizonURL string, interval time.Duration) {
	if interval <= 0 {
		interval = 10 * time.Second
	}
	probe := func() {
		probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		if err := CheckHorizon(probeCtx, horizonURL); err != nil {
			metrics.StellarHorizonUp.Set(0)
			return
		}
		metrics.StellarHorizonUp.Set(1)
	}
	go func() {
		probe()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				probe()
			}
		}
	}()
}

// ── Read-only Soroban contract calls (#513) ──────────────────────────────

// simulationSourceAccount is the all-zero account. simulateTransaction does
// not load or charge the source of a read-only call, so any well-formed
// account works; the Stellar CLI uses this same one for read-only simulations.
const simulationSourceAccount = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF"

// ContractViewCaller invokes a zero-argument, read-only contract function and
// returns its result.
type ContractViewCaller interface {
	CallView(ctx context.Context, contractID, function string) (xdr.ScVal, error)
}

// SorobanContractReader calls contract view functions through Soroban RPC
// simulateTransaction. Nothing is signed or submitted, so it needs no keys and
// costs no fees.
type SorobanContractReader struct {
	rpcURL            string
	networkPassphrase string
	client            *http.Client
}

func NewSorobanContractReader(rpcURL, networkPassphrase string) *SorobanContractReader {
	return &SorobanContractReader{
		rpcURL:            strings.TrimSpace(rpcURL),
		networkPassphrase: networkPassphrase,
		client:            &http.Client{Timeout: 5 * time.Second},
	}
}

type sorobanRPCRequest struct {
	JSONRPC string      `json:"jsonrpc"`
	ID      int         `json:"id"`
	Method  string      `json:"method"`
	Params  interface{} `json:"params"`
}

type sorobanRPCResponse struct {
	Result *struct {
		Error   string `json:"error"`
		Results []struct {
			XDR string `json:"xdr"`
		} `json:"results"`
	} `json:"result"`
	Error *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// BuildViewCallEnvelope returns the unsigned base64 transaction envelope that
// invokes function on contractID with no arguments.
func BuildViewCallEnvelope(contractID, function, networkPassphrase string) (string, error) {
	raw, err := strkey.Decode(strkey.VersionByteContract, contractID)
	if err != nil {
		return "", fmt.Errorf("invalid contract id %q: %w", contractID, err)
	}
	var cid xdr.ContractId
	copy(cid[:], raw)

	op := &txnbuild.InvokeHostFunction{
		HostFunction: xdr.HostFunction{
			Type: xdr.HostFunctionTypeHostFunctionTypeInvokeContract,
			InvokeContract: &xdr.InvokeContractArgs{
				ContractAddress: xdr.ScAddress{Type: xdr.ScAddressTypeScAddressTypeContract, ContractId: &cid},
				FunctionName:    xdr.ScSymbol(function),
				Args:            xdr.ScVec{},
			},
		},
	}
	tx, err := txnbuild.NewTransaction(txnbuild.TransactionParams{
		SourceAccount:        &txnbuild.SimpleAccount{AccountID: simulationSourceAccount, Sequence: 0},
		IncrementSequenceNum: true,
		Operations:           []txnbuild.Operation{op},
		BaseFee:              txnbuild.MinBaseFee,
		Preconditions:        txnbuild.Preconditions{TimeBounds: txnbuild.NewInfiniteTimeout()},
	})
	if err != nil {
		return "", fmt.Errorf("build %s call: %w", function, err)
	}
	return tx.Base64()
}

// CallView simulates a call to a zero-argument contract function and returns
// the decoded return value.
func (r *SorobanContractReader) CallView(ctx context.Context, contractID, function string) (xdr.ScVal, error) {
	if r.rpcURL == "" {
		return xdr.ScVal{}, fmt.Errorf("soroban rpc url not configured")
	}
	envelope, err := BuildViewCallEnvelope(contractID, function, r.networkPassphrase)
	if err != nil {
		return xdr.ScVal{}, err
	}
	body, err := json.Marshal(sorobanRPCRequest{
		JSONRPC: "2.0", ID: 1, Method: "simulateTransaction",
		Params: map[string]string{"transaction": envelope},
	})
	if err != nil {
		return xdr.ScVal{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.rpcURL, bytes.NewReader(body))
	if err != nil {
		return xdr.ScVal{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := r.client.Do(req)
	if err != nil {
		return xdr.ScVal{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return xdr.ScVal{}, fmt.Errorf("soroban rpc returned HTTP %d", resp.StatusCode)
	}
	var out sorobanRPCResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return xdr.ScVal{}, fmt.Errorf("decode soroban rpc response: %w", err)
	}
	if out.Error != nil {
		return xdr.ScVal{}, fmt.Errorf("soroban rpc: %s", out.Error.Message)
	}
	if out.Result == nil {
		return xdr.ScVal{}, fmt.Errorf("soroban rpc: empty result")
	}
	if out.Result.Error != "" {
		return xdr.ScVal{}, fmt.Errorf("%s failed: %s", function, firstLine(out.Result.Error))
	}
	if len(out.Result.Results) == 0 {
		return xdr.ScVal{}, fmt.Errorf("%s returned no result", function)
	}
	var val xdr.ScVal
	if err := xdr.SafeUnmarshalBase64(out.Result.Results[0].XDR, &val); err != nil {
		return xdr.ScVal{}, fmt.Errorf("decode %s result: %w", function, err)
	}
	return val, nil
}

// firstLine trims a simulation error, which carries a multi-line diagnostic
// event dump, down to its summary.
func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}

// ScValToNative converts a contract return value into plain JSON-friendly Go
// values. A #[contracttype] struct becomes a map keyed by field name, an
// Option::None becomes nil, an address becomes its G…/C… string and 128-bit
// integers become decimal strings so no precision is lost in JSON.
func ScValToNative(v xdr.ScVal) interface{} {
	switch v.Type {
	case xdr.ScValTypeScvVoid:
		return nil
	case xdr.ScValTypeScvBool:
		// The zero ScVal has type Bool and no value; return nil, not a panic.
		if v.B == nil {
			return nil
		}
		return *v.B
	case xdr.ScValTypeScvU32:
		return uint32(*v.U32)
	case xdr.ScValTypeScvI32:
		return int32(*v.I32)
	case xdr.ScValTypeScvU64:
		return uint64(*v.U64)
	case xdr.ScValTypeScvI64:
		return int64(*v.I64)
	case xdr.ScValTypeScvTimepoint:
		return uint64(*v.Timepoint)
	case xdr.ScValTypeScvDuration:
		return uint64(*v.Duration)
	case xdr.ScValTypeScvU128:
		n := new(big.Int).Lsh(new(big.Int).SetUint64(uint64(v.U128.Hi)), 64)
		return n.Or(n, new(big.Int).SetUint64(uint64(v.U128.Lo))).String()
	case xdr.ScValTypeScvI128:
		n := new(big.Int).Lsh(big.NewInt(int64(v.I128.Hi)), 64)
		return n.Add(n, new(big.Int).SetUint64(uint64(v.I128.Lo))).String()
	case xdr.ScValTypeScvBytes:
		return hex.EncodeToString(*v.Bytes)
	case xdr.ScValTypeScvString:
		return string(*v.Str)
	case xdr.ScValTypeScvSymbol:
		return string(*v.Sym)
	case xdr.ScValTypeScvAddress:
		s, err := v.Address.String()
		if err != nil {
			return nil
		}
		return s
	case xdr.ScValTypeScvVec:
		if v.Vec == nil || *v.Vec == nil {
			return []interface{}{}
		}
		out := make([]interface{}, 0, len(**v.Vec))
		for _, item := range **v.Vec {
			out = append(out, ScValToNative(item))
		}
		return out
	case xdr.ScValTypeScvMap:
		if v.Map == nil || *v.Map == nil {
			return map[string]interface{}{}
		}
		out := make(map[string]interface{}, len(**v.Map))
		for _, entry := range **v.Map {
			key := ScValToNative(entry.Key)
			out[fmt.Sprint(key)] = ScValToNative(entry.Val)
		}
		return out
	default:
		return v.Type.String()
	}
}
