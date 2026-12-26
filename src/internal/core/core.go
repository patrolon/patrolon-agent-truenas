// Package core handles the agent identity and the REST calls to Patrolon Core.
package core

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"

	"github.com/patrolon/patrolon-protocol/restapi"

	"github.com/patrolon/patrolon-agent-truenas/src/internal/buffer"
)

// Platform is the pairing platform of every agent.
const Platform = "agent"

// ErrNotPaired means there is no identity and no code to create one.
var ErrNotPaired = errors.New("not paired: set PATROLON_PAIRING_CODE (run \"patrolon-core pair --agent\")")

// StatusError is a non 200 reply from Core.
type StatusError struct {
	Path string
	Code int
}

func (e *StatusError) Error() string { return fmt.Sprintf("core %s: status %d", e.Path, e.Code) }

// Permanent reports whether retrying the same request cannot succeed.
func Permanent(err error) bool {
	var s *StatusError
	return errors.As(err, &s) && s.Code >= 400 && s.Code < 500 &&
		s.Code != http.StatusTooManyRequests && s.Code != http.StatusRequestTimeout
}

// Identity is the persisted pairing of this agent.
type Identity struct {
	ID         string `json:"id"`
	PrivateKey []byte `json:"privateKey"`
	// CodeHash remembers the used code, so that only a new one pairs again.
	CodeHash string `json:"codeHash"`
}

// Client talks to the REST API.
type Client struct {
	Base *url.URL
	HTTP *http.Client
}

func (c Client) post(ctx context.Context, path string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Base.String()+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusCreated {
		return &StatusError{Path: path, Code: res.StatusCode}
	}
	return json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(out)
}

// Token signs a fresh challenge and returns an access token.
func (c Client) Token(ctx context.Context, id Identity) (string, error) {
	var ch restapi.ChallengeResponse
	if err := c.post(ctx, "/api/v1/auth/challenge", restapi.ChallengeRequest{ID: id.ID}, &ch); err != nil {
		return "", err
	}
	sig := ed25519.Sign(ed25519.NewKeyFromSeed(id.PrivateKey), []byte(restapi.ChallengePrefix+ch.Challenge))
	var tok restapi.TokenResponse
	err := c.post(ctx, "/api/v1/auth/token", restapi.TokenRequest{
		ID: id.ID, Challenge: ch.Challenge, Signature: base64.StdEncoding.EncodeToString(sig),
	}, &tok)
	return tok.AccessToken, err
}

// LoadOrPair returns the stored identity, or pairs with code when there is
// none or when code differs from the one used before.
func (c Client) LoadOrPair(ctx context.Context, dir, name, code string) (Identity, error) {
	path := filepath.Join(dir, "identity.json")
	var id Identity
	data, err := os.ReadFile(path) //nolint:gosec // configured data directory
	switch {
	case err == nil:
		if err := json.Unmarshal(data, &id); err != nil || id.ID == "" || len(id.PrivateKey) != ed25519.SeedSize {
			return Identity{}, fmt.Errorf("%s is corrupt; remove it and pair again", path)
		}
	case !errors.Is(err, fs.ErrNotExist):
		return Identity{}, err
	}

	hash := ""
	if code != "" {
		sum := sha256.Sum256([]byte(code))
		hash = hex.EncodeToString(sum[:])
	}
	if id.ID != "" && (hash == "" || hash == id.CodeHash) {
		return id, nil
	}
	if code == "" {
		return Identity{}, ErrNotPaired
	}

	// Fail before spending the single use code if the key cannot be stored.
	if err := buffer.WriteFile(filepath.Join(dir, ".writable"), nil); err != nil {
		return Identity{}, fmt.Errorf("data directory: %w", err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return Identity{}, err
	}
	var res restapi.PairingResponse
	err = c.post(ctx, "/api/v1/pairing", restapi.PairingRequest{
		Code: code, PublicKey: base64.StdEncoding.EncodeToString(public), Name: name, Platform: Platform,
	}, &res)
	if err != nil {
		return Identity{}, err
	}
	if res.ID == "" {
		return Identity{}, errors.New("core returned no agent id")
	}
	id = Identity{ID: res.ID, PrivateKey: private.Seed(), CodeHash: hash}
	data, err = json.Marshal(id) //nolint:gosec // the key file is 0600
	if err != nil {
		return Identity{}, err
	}
	return id, buffer.WriteFile(path, data)
}
