package httpapi

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/SwathiMystery/veil/internal/vault"
)

// TestVaultLifecycle drives lock, unlock, password change, recovery key
// rotation, recovery and the device key through the API.
func TestVaultLifecycle(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()

	status := func() map[string]any {
		rr := e.do("GET", "/v1/vault/status", nil, asSession, nil)
		if rr.Code != 200 {
			t.Fatalf("status: %d %s", rr.Code, rr.Body.String())
		}
		return decodeBody(t, rr)
	}
	if s := status(); s["initialized"] != true || s["locked"] != false || s["device_key"] != false || s["unlocked_since"].(float64) == 0 {
		t.Fatalf("initial status %v", s)
	}

	// Lock: U routes answer 423, the status says locked, a wrong password
	// does not unlock.
	if rr := e.do("POST", "/v1/vault/lock", nil, asSession, nil); rr.Code != 204 {
		t.Fatalf("lock: %d", rr.Code)
	}
	if s := status(); s["locked"] != true || s["unlocked_since"].(float64) != 0 {
		t.Fatalf("locked status %v", s)
	}
	if rr := e.do("GET", "/v1/identities", nil, asSession, nil); rr.Code != 423 || errCode(t, rr) != "vault_locked" {
		t.Fatalf("locked identities: %d %s", rr.Code, rr.Body.String())
	}
	rr := e.do("POST", "/v1/vault/unlock", map[string]any{"password": "not it"}, asSession, nil)
	if rr.Code != 401 || errCode(t, rr) != "unauthenticated" || !e.v.Locked() {
		t.Fatalf("wrong unlock: %d %s locked=%v", rr.Code, rr.Body.String(), e.v.Locked())
	}
	rr = e.do("POST", "/v1/vault/unlock", map[string]any{}, asSession, nil)
	if rr.Code != 422 {
		t.Fatalf("empty unlock: %d", rr.Code)
	}
	// The extension unlocks through its token as well.
	rr = e.do("POST", "/v1/vault/unlock", map[string]any{"password": e.password}, asExt, nil)
	if rr.Code != 204 || e.v.Locked() {
		t.Fatalf("unlock: %d %s", rr.Code, rr.Body.String())
	}

	// Password change.
	rr = e.do("POST", "/v1/vault/password", map[string]any{"current_password": "not it", "new_password": "a brand new password"}, asSession, nil)
	if rr.Code != 401 {
		t.Fatalf("change with wrong current: %d %s", rr.Code, rr.Body.String())
	}
	rr = e.do("POST", "/v1/vault/password", map[string]any{"current_password": e.password, "new_password": "tiny"}, asSession, nil)
	if rr.Code != 422 {
		t.Fatalf("change to short: %d %s", rr.Code, rr.Body.String())
	}
	if _, body := decodeErr(t, rr); body["fields"].(map[string]any)["new_password"] == nil {
		t.Fatalf("short field %v", body)
	}
	rr = e.do("POST", "/v1/vault/password", map[string]any{"current_password": e.password, "new_password": "a brand new password", "kdf": kdfFast}, asSession, nil)
	if rr.Code != 204 {
		t.Fatalf("change: %d %s", rr.Code, rr.Body.String())
	}
	if err := e.v.VerifyPassword(ctx, []byte(e.password)); err == nil {
		t.Fatal("old password still verifies")
	}
	e.password = "a brand new password"
	if err := e.v.VerifyPassword(ctx, []byte(e.password)); err != nil {
		t.Fatalf("new password: %v", err)
	}

	// Recovery key rotation and recovery.
	rr = e.do("POST", "/v1/vault/recovery-key/rotate", map[string]any{"password": "wrong"}, asSession, nil)
	if rr.Code != 401 {
		t.Fatalf("rotate wrong password: %d", rr.Code)
	}
	rr = e.do("POST", "/v1/vault/recovery-key/rotate", map[string]any{"password": e.password}, asSession, nil)
	if rr.Code != 200 {
		t.Fatalf("rotate: %d %s", rr.Code, rr.Body.String())
	}
	rotated := decodeBody(t, rr)["recovery_key"].(string)
	if rotated == e.recoveryKey {
		t.Fatal("rotation kept the key")
	}
	rr = e.do("POST", "/v1/vault/recover", map[string]any{"recovery_key": e.recoveryKey, "new_password": "recovered password"}, asNobody, nil)
	if rr.Code != 401 {
		t.Fatalf("recover with the old key: %d %s", rr.Code, rr.Body.String())
	}
	rr = e.do("POST", "/v1/vault/recover", map[string]any{"recovery_key": rotated, "new_password": "recovered password"}, asNobody, nil)
	if rr.Code != 200 {
		t.Fatalf("recover: %d %s", rr.Code, rr.Body.String())
	}
	if decodeBody(t, rr)["recovery_key"].(string) == rotated {
		t.Fatal("recover did not rotate the key")
	}
	if rr := e.do("GET", "/v1/auth/session", nil, asSession, nil); rr.Code != 401 {
		t.Fatalf("session survived recovery: %d", rr.Code)
	}
	// Tokens minted under the lost password are cut as well.
	if rr := e.do("GET", "/v1/auth/session", nil, asCLI, nil); rr.Code != 401 {
		t.Fatalf("cli token survived recovery: %d", rr.Code)
	}
	if rr := e.do("GET", "/v1/auth/session", nil, asExt, nil); rr.Code != 401 {
		t.Fatalf("ext token survived recovery: %d", rr.Code)
	}
	e.password = "recovered password"
	e.login()

	// Device key.
	rr = e.do("POST", "/v1/vault/device-key", map[string]any{"password": e.password, "enable": true}, asSession, nil)
	if rr.Code != 204 {
		t.Fatalf("device key enable: %d %s", rr.Code, rr.Body.String())
	}
	keyPath := filepath.Join(e.cfg.DataDir, vault.DeviceKeyFile)
	if _, err := os.Stat(keyPath); err != nil {
		t.Fatalf("device.key missing: %v", err)
	}
	if s := status(); s["device_key"] != true {
		t.Fatalf("status after enable %v", s)
	}
	e.v.Lock()
	if err := e.v.UnlockWithDevice(ctx); err != nil {
		t.Fatalf("unlock with device: %v", err)
	}
	rr = e.do("POST", "/v1/vault/device-key", map[string]any{"password": e.password, "enable": false}, asSession, nil)
	if rr.Code != 204 {
		t.Fatalf("device key disable: %d %s", rr.Code, rr.Body.String())
	}
	if _, err := os.Stat(keyPath); err == nil {
		t.Fatal("device.key still present")
	}
	if s := status(); s["device_key"] != false {
		t.Fatalf("status after disable %v", s)
	}
}
