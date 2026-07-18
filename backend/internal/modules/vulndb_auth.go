package modules

import (
	"context"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"sca-go/internal/cache"
)

const vulndbDailyMax = 45

var (
	vulndbClientID     = os.Getenv("VULNDB_CLIENT_ID")
	vulndbClientSecret = os.Getenv("VULNDB_CLIENT_SECRET")

	vulndbToken    string
	vulndbTokenExp time.Time
	vulndbTokenMu  sync.Mutex

	vulndbCredits    atomic.Int32
	vulndbCreditDate string
	vulndbCreditMu   sync.Mutex

	vulndbCache = cache.NewPersistent[[]Vuln](nil, "vulndb", 24*time.Hour)
)

func attachVulnDBPersistence(db any) { vulndbCache.AttachDB(db) }

func init() {
	if vulndbClientID != "" && vulndbClientSecret != "" {
		fmt.Println("[VULNDB] credentials set — trial mode (45 credits/day)")
	} else {
		fmt.Println("[VULNDB] no credentials — set VULNDB_CLIENT_ID + VULNDB_CLIENT_SECRET")
	}
}

func vulndbGetToken(ctx context.Context) (string, error) {
	vulndbTokenMu.Lock()
	defer vulndbTokenMu.Unlock()
	if vulndbToken != "" && time.Now().Before(vulndbTokenExp) {
		return vulndbToken, nil
	}

	body := []byte(fmt.Sprintf(
		`{"grant_type":"client_credentials","client_id":"%s","client_secret":"%s"}`,
		vulndbClientID, vulndbClientSecret,
	))
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	req, err := newPostRequest(ctx, "https://vulndb.cyberriskanalytics.com/oauth/token", body)
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")

	r, err := httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return "", fmt.Errorf("vulndb token: HTTP %d", r.StatusCode)
	}

	var resp struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := decodeBody(r, &resp); err != nil {
		return "", err
	}
	vulndbToken = resp.AccessToken
	vulndbTokenExp = time.Now().Add(time.Duration(resp.ExpiresIn-60) * time.Second)
	return vulndbToken, nil
}

func creditAvailable() bool {
	today := time.Now().UTC().Format("2006-01-02")
	vulndbCreditMu.Lock()
	if vulndbCreditDate != today {
		vulndbCreditDate = today
		vulndbCredits.Store(0)
	}
	vulndbCreditMu.Unlock()
	for {
		cur := vulndbCredits.Load()
		if cur >= int32(vulndbDailyMax) {
			return false
		}
		if vulndbCredits.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
}
