package thirdfactor

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"
)

func TestVerifySignature(t *testing.T) {
	body := []byte(`{"event_type":"identity.kyc.session.approved"}`)
	ts := int64(1700000000)
	mac := hmac.New(sha256.New, []byte("secret"))
	mac.Write([]byte("1700000000."))
	mac.Write(body)
	header := "t=1700000000,v1=" + hex.EncodeToString(mac.Sum(nil))
	if !VerifySignature(body, header, "secret", 5*time.Minute, time.Unix(ts+10, 0)) {
		t.Fatal("valid signature rejected")
	}
	if VerifySignature(body, header, "secret", 5*time.Minute, time.Unix(ts+301, 0)) {
		t.Fatal("stale signature accepted")
	}
}
