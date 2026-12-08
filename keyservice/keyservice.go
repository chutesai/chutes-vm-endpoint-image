// Package keyservice is the REFERENCE key service: reference only, replace
// it with yours. It releases the app partition's key to a VM that proves, over the same TLS
// connection that will carry the key:
//
//   - a fresh, single-use nonce this service issued on this connection (60 s);
//   - its endpoint id is in this service's list of the owner's own endpoints (a copy of the image
//     booted under another account's endpoint gets nothing);
//   - a TDX quote whose REPORTDATA is keyrel.ReportData(tag, nonce, this connection's exporter,
//     endpoint id), verified by `chutes-tdx-measure verify-quote` with every row passing: Intel's
//     collateral and debug off (quote), the REPORTDATA (binding), the project pinned to Chutes'
//     customer-VM project (platform), the owner's signed measurement documents with the firmware
//     floor (measurements), and Google's provenance of the instance the VM names (provider_root:
//     MR_OWNER is the PZID of that instance, its host in Google's registry, MRCONFIGID and
//     MROWNERCONFIG zero). Provenance is mandatory.
//
// It logs the endpoint, the outcome and the failing rows: never the key.
//
// It bounds what any client of its public port can make it hold or run, with no state shared
// between connections that one client could fill: a nonce belongs to its connection (one at a
// time, gone with the connection, used once, expired after nonce_ttl_s); a release's quote must
// have the TDX v4 shape and the REPORTDATA this connection expects before it may wait for a
// verification; at most MaxVerifies verify-quote processes run at once, at most MaxQueued
// releases wait for one, each at most QueueWait (beyond either: 503 verifier_busy, which the VM
// asks again on the same connection).
package keyservice

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"sync"
	"time"

	"github.com/chutesai/chutes-tdx-image/internal/keyrel"
)

// ConfigSchema names the configuration.
const ConfigSchema = "chutes.reference-key-service-config.v1"

// VerifyConfig is what verify-quote needs besides the VM's own inputs.
type VerifyConfig struct {
	Command        []string `json:"command"`
	Documents      []string `json:"documents"`
	Signatures     []string `json:"signatures"`
	MeasurementKey string   `json:"measurement_key"`
	ImageSHA256    string   `json:"image_sha256"`
	MachineType    string   `json:"machine_type"`
	GCEProject     string   `json:"gce_project"`
	Floor          string   `json:"floor"`
	Platform       string   `json:"platform"`
	// FirmwareDir is verify-quote's firmware index (Google's endorsements and binaries by MRTD);
	// kept between verifications, so only a new firmware build is fetched during a window.
	FirmwareDir string `json:"firmware_dir"`
}

// Config is chutes.reference-key-service-config.v1.
type Config struct {
	Schema    string       `json:"schema"`
	Listen    string       `json:"listen"`
	TLSCert   string       `json:"tls_cert"`
	TLSKey    string       `json:"tls_key"`
	Tag       string       `json:"tag"`
	Endpoints []string     `json:"endpoints"`
	KeyFile   string       `json:"key_file"`
	NonceTTLS int          `json:"nonce_ttl_s"`
	Verify    VerifyConfig `json:"verify"`
}

var (
	hex64     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	gceID     = regexp.MustCompile(`^[1-9][0-9]{0,19}$`)
	zoneRe    = regexp.MustCompile(`^[a-z]+(-[a-z]+)+[0-9]+-[a-z]$`)
	machineRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
)

func strictDecode(raw []byte, into any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing data")
	}
	return nil
}

// LoadConfig reads and checks the configuration.
func LoadConfig(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := strictDecode(raw, &c); err != nil {
		return nil, fmt.Errorf("keyservice: configuration: %w", err)
	}
	if c.Schema != ConfigSchema {
		return nil, fmt.Errorf("keyservice: schema must be %s", ConfigSchema)
	}
	if err := keyrel.CheckTag(c.Tag); err != nil {
		return nil, err
	}
	if len(c.Endpoints) == 0 {
		return nil, errors.New("keyservice: endpoints must list the owner's own endpoint ids")
	}
	for _, e := range c.Endpoints {
		if !keyrel.ValidEndpointID(e) {
			return nil, fmt.Errorf("keyservice: %q is not an endpoint id", e)
		}
	}
	v := c.Verify
	if len(v.Command) == 0 || len(v.Documents) == 0 || len(v.Documents) != len(v.Signatures) ||
		!hex64.MatchString(v.ImageSHA256) || !machineRe.MatchString(v.MachineType) || !gceID.MatchString(v.GCEProject) || v.MeasurementKey == "" {
		return nil, errors.New("keyservice: verify needs a command, documents with signatures, the measurement key, image_sha256, machine_type and gce_project")
	}
	if c.NonceTTLS <= 0 || c.NonceTTLS > 300 {
		return nil, errors.New("keyservice: nonce_ttl_s must be 1..300")
	}
	return &c, nil
}

// Rows are verify-quote's answer.
type Rows struct {
	Pass bool `json:"pass"`
	Rows []struct {
		Row    string `json:"row"`
		Status string `json:"status"`
		Code   string `json:"code"`
	} `json:"rows"`
}

// VerifyTimeout bounds one verify-quote run (a cold firmware index fetches Google's endorsement and
// binary, Intel's collateral and Google's registry). The VM waits longer per attempt
// (keyfetch.AttemptTimeout).
const VerifyTimeout = 120 * time.Second

// RequiredRows must each pass: provenance (provider_root) is mandatory.
var RequiredRows = []string{"quote", "binding", "platform", "measurements", "provider_root"}

// Verifier checks one quote.
type Verifier func(ctx context.Context, quote []byte, reportData [64]byte, inst keyrel.Instance) (Rows, error)

// CommandVerifier runs `verify-quote` with the configuration's inputs; the quote goes on stdin.
func CommandVerifier(v VerifyConfig) Verifier {
	return func(ctx context.Context, quote []byte, rd [64]byte, inst keyrel.Instance) (Rows, error) {
		args := append([]string(nil), v.Command[1:]...)
		args = append(args, "--quote", "-", "--report-data", hex.EncodeToString(rd[:]), "--documents")
		args = append(args, v.Documents...)
		args = append(args, "--signatures")
		args = append(args, v.Signatures...)
		args = append(args, "--measurement-key", v.MeasurementKey, "--image-sha256", v.ImageSHA256,
			"--machine-type", v.MachineType, "--gce-project", inst.ProjectNumber, "--allowed-project", v.GCEProject,
			"--zone", inst.Zone, "--instance-id", inst.InstanceID, "--json")
		if v.Floor != "" {
			args = append(args, "--floor", v.Floor)
		}
		if v.Platform != "" {
			args = append(args, "--platform", v.Platform)
		}
		if v.FirmwareDir != "" {
			args = append(args, "--firmware-dir", v.FirmwareDir)
		}
		ctx, cancel := context.WithTimeout(ctx, VerifyTimeout)
		defer cancel()
		cmd := exec.CommandContext(ctx, v.Command[0], args...)
		cmd.Stdin = bytes.NewReader([]byte(base64.StdEncoding.EncodeToString(quote)))
		out, err := cmd.Output()
		var rows Rows
		if jerr := json.Unmarshal(out, &rows); jerr != nil {
			if err == nil {
				err = jerr
			}
			return Rows{}, fmt.Errorf("verify-quote: %v", err)
		}
		return rows, nil
	}
}

// MaxVerifies is how many verify-quote processes run at once.
const MaxVerifies = 4

// MaxQueued is how many releases wait for a verify-quote slot at once; one more is refused at
// once (503 verifier_busy).
const MaxQueued = 16

// QueueWait bounds a release's wait for a verify-quote slot (then 503 verifier_busy). With
// VerifyTimeout it stays within the VM's attempt (keyfetch.AttemptTimeout).
const QueueWait = 30 * time.Second

// connKey keys a connection's state in its context.
type connKey struct{}

// conn is one TLS connection's state: the nonce it was last given, if still unused.
type conn struct {
	mu     sync.Mutex
	nonce  [32]byte
	at     time.Time
	issued bool
}

// Service is the reference key service's HTTP handler. Serve it with ConnContext as the
// http.Server's ConnContext.
type Service struct {
	cfg       *Config
	key       []byte
	verify    Verifier
	endpoints map[string]bool
	admitted  chan struct{} // MaxVerifies + MaxQueued: running or waiting
	verifies  chan struct{} // MaxVerifies slots
	queueWait time.Duration
	now       func() time.Time
	log       *log.Logger
}

// New builds the service with the key (64 bytes) and a verifier.
func New(cfg *Config, key []byte, verify Verifier, logger *log.Logger) (*Service, error) {
	if len(key) != keyrel.KeySize {
		return nil, errors.New("keyservice: the key file must hold 64 bytes")
	}
	s := &Service{cfg: cfg, key: key, verify: verify, endpoints: map[string]bool{},
		admitted: make(chan struct{}, MaxVerifies+MaxQueued), verifies: make(chan struct{}, MaxVerifies),
		queueWait: QueueWait, now: time.Now, log: logger}
	for _, e := range cfg.Endpoints {
		s.endpoints[e] = true
	}
	return s, nil
}

// ConnContext gives each connection its own nonce state. The service refuses every request on a
// connection without it.
func (s *Service) ConnContext(ctx context.Context, _ net.Conn) context.Context {
	return context.WithValue(ctx, connKey{}, &conn{})
}

func answer(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func refuse(w http.ResponseWriter, status int, code string) {
	answer(w, status, map[string]string{"error": code})
}

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil {
		refuse(w, http.StatusBadRequest, "tls_required")
		return
	}
	exporter, err := keyrel.Exporter(*r.TLS)
	if err != nil {
		refuse(w, http.StatusBadRequest, "tls13_required")
		return
	}
	c, _ := r.Context().Value(connKey{}).(*conn)
	if c == nil {
		refuse(w, http.StatusInternalServerError, "no_connection_state")
		return
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/v1/nonce":
		var n [32]byte
		if _, err := rand.Read(n[:]); err != nil {
			refuse(w, http.StatusInternalServerError, "nonce")
			return
		}
		// The connection's nonce (replacing any earlier one of the same connection).
		c.mu.Lock()
		c.nonce, c.at, c.issued = n, s.now(), true
		c.mu.Unlock()
		answer(w, http.StatusOK, keyrel.NonceAnswer{Nonce: hex.EncodeToString(n[:])})
	case r.Method == http.MethodPost && r.URL.Path == "/v1/release":
		s.release(w, r, c, exporter)
	default:
		refuse(w, http.StatusNotFound, "not_found")
	}
}

// SetClock replaces the clock (tests).
func (s *Service) SetClock(now func() time.Time) { s.now = now }

// slot waits for a verify-quote slot: false when MaxQueued releases already wait, after
// QueueWait, or when the client leaves. A true is followed by unslot.
func (s *Service) slot(ctx context.Context) bool {
	select {
	case s.admitted <- struct{}{}:
	default:
		return false
	}
	timer := time.NewTimer(s.queueWait)
	defer timer.Stop()
	select {
	case s.verifies <- struct{}{}:
		return true
	case <-timer.C:
	case <-ctx.Done():
	}
	<-s.admitted
	return false
}

func (s *Service) unslot() {
	<-s.verifies
	<-s.admitted
}

// tdxQuoteShape: a TDX quote v4 (version 4, ECDSA-256 or -384 attestation key, TEE type 0x81)
// with its 584-byte TD report and a signature data length that fits, as chutes-attest parses it.
func tdxQuoteShape(q []byte) bool {
	if len(q) < 636 {
		return false
	}
	version, keyType := binary.LittleEndian.Uint16(q[0:2]), binary.LittleEndian.Uint16(q[2:4])
	teeType, sigLen := binary.LittleEndian.Uint32(q[4:8]), binary.LittleEndian.Uint32(q[632:636])
	return version == 4 && (keyType == 2 || keyType == 3) && teeType == 0x81 && sigLen > 0 && int64(sigLen) <= int64(len(q)-636)
}

func (s *Service) release(w http.ResponseWriter, r *http.Request, c *conn, exporter [32]byte) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	var req keyrel.ReleaseRequest
	if err != nil || strictDecode(raw, &req) != nil || !hex64.MatchString(req.Nonce) {
		refuse(w, http.StatusBadRequest, "bad_request")
		return
	}
	var nonce [32]byte
	_, _ = hex.Decode(nonce[:], []byte(req.Nonce))
	// The nonce: issued on this connection, unexpired, and used once (cleared now, pass or fail).
	c.mu.Lock()
	fresh := c.issued && subtle.ConstantTimeCompare(c.nonce[:], nonce[:]) == 1 &&
		s.now().Sub(c.at) <= time.Duration(s.cfg.NonceTTLS)*time.Second
	c.issued = false
	c.mu.Unlock()
	if !fresh {
		refuse(w, http.StatusForbidden, "nonce_invalid")
		return
	}
	// The owner's own endpoints only.
	if !s.endpoints[req.EndpointID] {
		s.log.Printf("refused endpoint=%s reason=endpoint_not_listed", safe(req.EndpointID))
		refuse(w, http.StatusForbidden, "endpoint_not_listed")
		return
	}
	inst := req.Instance
	if !gceID.MatchString(inst.ProjectNumber) || !gceID.MatchString(inst.InstanceID) || !zoneRe.MatchString(inst.Zone) {
		refuse(w, http.StatusBadRequest, "bad_instance")
		return
	}
	if inst.ProjectNumber != s.cfg.Verify.GCEProject {
		s.log.Printf("refused endpoint=%s reason=project_not_pinned", req.EndpointID)
		refuse(w, http.StatusForbidden, "project_not_pinned")
		return
	}
	quote, err := base64.StdEncoding.DecodeString(req.QuoteB64)
	if err != nil || len(quote) > 32768 {
		refuse(w, http.StatusBadRequest, "bad_quote")
		return
	}
	// The quote's shape and REPORTDATA, before it may wait for a verification (verify-quote checks
	// both again, with the signature).
	if !tdxQuoteShape(quote) {
		refuse(w, http.StatusBadRequest, "bad_quote")
		return
	}
	rd := keyrel.ReportData(s.cfg.Tag, nonce, exporter, req.EndpointID)
	if subtle.ConstantTimeCompare(quote[568:632], rd[:]) != 1 {
		s.log.Printf("refused endpoint=%s reason=report_data_mismatch", req.EndpointID)
		refuse(w, http.StatusForbidden, "report_data_mismatch")
		return
	}
	if !s.slot(r.Context()) {
		s.log.Printf("refused endpoint=%s reason=verifier_busy", req.EndpointID)
		refuse(w, http.StatusServiceUnavailable, "verifier_busy")
		return
	}
	rows, err := s.verify(r.Context(), quote, rd, inst)
	s.unslot()
	if err != nil {
		s.log.Printf("refused endpoint=%s reason=verifier_unavailable", req.EndpointID)
		refuse(w, http.StatusServiceUnavailable, "verifier_unavailable")
		return
	}
	if failed := failedRows(rows); len(failed) > 0 {
		s.log.Printf("refused endpoint=%s rows=%v", req.EndpointID, failed)
		refuse(w, http.StatusForbidden, "attestation_refused")
		return
	}
	s.log.Printf("released endpoint=%s instance=%s zone=%s", req.EndpointID, inst.InstanceID, inst.Zone)
	answer(w, http.StatusOK, keyrel.ReleaseAnswer{KeyB64: base64.StdEncoding.EncodeToString(s.key)})
}

// failedRows names every required row that is missing or did not pass (none: release).
func failedRows(rows Rows) []string {
	status := map[string]string{}
	for _, row := range rows.Rows {
		status[row.Row] = row.Status
	}
	var failed []string
	for _, name := range RequiredRows {
		if status[name] != "pass" {
			failed = append(failed, name)
		}
	}
	if !rows.Pass && len(failed) == 0 {
		failed = append(failed, "overall")
	}
	return failed
}

func safe(s string) string {
	if keyrel.ValidEndpointID(s) {
		return s
	}
	return "-"
}
