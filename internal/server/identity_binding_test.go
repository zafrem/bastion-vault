package server

// A caller's role and department decide what Vault shows or resolves for them. They come from the signed token.
// A request body must not be able to replace them: a caller who may see anonymized data could otherwise name a
// manager's role and receive the original values.

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"

	"github.com/zafrem/bastion-vault/internal/access"
	"github.com/zafrem/bastion-vault/internal/anonymizer"
	"github.com/zafrem/bastion-vault/internal/audit"
	"github.com/zafrem/bastion-vault/internal/classification"
	"github.com/zafrem/bastion-vault/internal/config"
	"github.com/zafrem/bastion-vault/internal/kanon"
	"github.com/zafrem/bastion-vault/internal/kms"
	"github.com/zafrem/bastion-vault/internal/model"
	"github.com/zafrem/bastion-vault/internal/output"
	"github.com/zafrem/bastion-vault/internal/tokendb"
)

const bindingOriginal = "Hong Gildong"

var (
	marketingManager = &model.User{UserID: "boss", TenantID: "acme", Department: "marketing", Role: "manager"}
	marketingAnalyst = &model.User{UserID: "ann", TenantID: "acme", Department: "marketing", Role: "analyst"}
	hrManager        = &model.User{UserID: "hal", TenantID: "acme", Department: "hr", Role: "manager"}
)

func claimedIdentity(dept string, roles ...string) map[string]any {
	return map[string]any{"user": map[string]any{"department": dept, "roles": roles}}
}

// resolveBody asks to resolve one DC-01 token. extra is merged into the body.
func resolveBody(token string, extra map[string]any) []byte {
	body := map[string]any{"records": []map[string]any{{
		"record_id": "r1", "category": "DC-01", "tenant_id": "acme",
		"fields": map[string]any{"name": map[string]any{"value": token, "type": "token"}},
	}}}
	for k, v := range extra {
		body[k] = v
	}
	b, _ := json.Marshal(body)
	return b
}

func bindingServer(t *testing.T, mutate func(*config.Config)) (*Server, string) {
	t.Helper()
	cfg := devConfig()
	cfg.Auth.SkipAuth = false
	cfg.Auth.JWTSecret = strings.Repeat("s", 32)
	if mutate != nil {
		mutate(cfg)
	}
	srv := testServer(t, cfg)
	const token = "tok-hong"
	err := srv.tokenStore.Put(context.Background(), tokendb.Entry{Token: token, Original: bindingOriginal, TenantID: "acme", PIIType: "korean_name", CreatedAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	return srv, token
}

func postAs(t *testing.T, h http.HandlerFunc, u *model.User, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h(rec, withUser(httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body)), u))
	return rec
}

func TestResolveTokens_RoleIsTakenFromTheTokenNotTheBody(t *testing.T) {
	srv, token := bindingServer(t, nil)
	cases := []struct {
		name      string
		user      *model.User
		extra     map[string]any
		wantValue bool
	}{
		{"manager may resolve", marketingManager, nil, true},
		{"analyst may not", marketingAnalyst, nil, false},
		{"analyst naming the manager role", marketingAnalyst, claimedIdentity("marketing", "manager"), false},
		{"analyst naming manager and department", marketingAnalyst, claimedIdentity("marketing", "manager", "analyst"), false},
		{"hr manager naming the marketing department", hrManager, map[string]any{"user": map[string]any{"department": "marketing"}}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rec := postAs(t, srv.handleResolveTokens, c.user, resolveBody(token, c.extra))
			if got := strings.Contains(rec.Body.String(), bindingOriginal); got != c.wantValue {
				t.Errorf("original value in response = %v, want %v (status %d): %s", got, c.wantValue, rec.Code, rec.Body)
			}
			if !c.wantValue && rec.Code != http.StatusForbidden {
				t.Errorf("status %d, want 403", rec.Code)
			}
		})
	}
}

func TestApplyPermissions_LevelIsTakenFromTheTokenNotTheBody(t *testing.T) {
	srv, _ := bindingServer(t, nil)
	body := func(extra map[string]any) []byte {
		b := map[string]any{"category": "DC-01", "records": []map[string]any{{
			"record_id": "r1", "category": "DC-01", "tenant_id": "acme",
			"fields": map[string]any{"name": map[string]any{"value": bindingOriginal, "type": "original"}},
		}}}
		for k, v := range extra {
			b[k] = v
		}
		out, _ := json.Marshal(b)
		return out
	}
	level := func(u *model.User, extra map[string]any) string {
		rec := postAs(t, srv.handleApplyPermissions, u, body(extra))
		var resp struct {
			Decisions struct {
				AccessLevelApplied string `json:"access_level_applied"`
			} `json:"decisions"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("%v: %s", err, rec.Body)
		}
		return resp.Decisions.AccessLevelApplied
	}
	if got := level(marketingManager, nil); got != "full" {
		t.Fatalf("manager level = %q, want full (the control)", got)
	}
	if got := level(marketingAnalyst, nil); got == "full" {
		t.Fatalf("analyst level = %q, want less than full (the control)", got)
	}
	if got := level(marketingAnalyst, claimedIdentity("marketing", "manager")); got == "full" {
		t.Errorf("an analyst who names the manager role got level %q", got)
	}
}

func TestUserCtxFromAuth_OnlyTheTokenDecidesWho(t *testing.T) {
	supplied := &model.UserContext{
		UserID: "root", TenantID: "globex", Department: "hr", Roles: []string{"manager"},
		AllowedCategories: []model.DataCategory{model.CategoryHRFinance}, AccessLevel: model.AccessFull,
		Slice: model.SliceContext{SliceType: "x"},
	}
	uc := userCtxFromAuth(marketingAnalyst, supplied, nil)
	if uc.UserID != "ann" || uc.TenantID != "acme" || uc.Department != "marketing" {
		t.Errorf("identity %+v", uc)
	}
	if len(uc.Roles) != 1 || uc.Roles[0] != "analyst" {
		t.Errorf("roles %v, want [analyst]", uc.Roles)
	}
	if len(uc.AllowedCategories) != 0 || uc.AccessLevel != "" || uc.Slice.SliceType != "" {
		t.Errorf("claims copied from the body: %+v", uc)
	}
}

// ---------- gRPC ----------

func grpcWithProcessor(t *testing.T) *grpc.ClientConn {
	t.Helper()
	provider, err := kms.NewLocalProvider(t.TempDir(), hex.EncodeToString(make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	aud, err := audit.NewLogger(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { aud.Close() })
	store := tokendb.NewMemoryStore()
	cls := classification.New()
	ctrl := access.NewController("")
	eng := anonymizer.NewEngine(kms.NewManager(provider, 0), cls, aud, store)
	g := NewGRPCServer(eng, cls, kanon.New(), aud, output.NewProcessor(ctrl, aud, store, provider))
	g.enableAuth(grpcTestCfg(false, false), ctrl, nil)
	srv := grpc.NewServer(grpc.UnaryInterceptor(g.UnaryInterceptor()))
	g.Register(srv)
	lis := bufconn.Listen(1 << 20)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return lis.Dial() }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func TestGRPCResolveTokens_RoleIsTakenFromTheTokenNotTheBody(t *testing.T) {
	conn := grpcWithProcessor(t)
	var anon struct {
		Records []map[string]any `json:"records"`
	}
	if err := invoke(conn, managerToken(t), grpcMethodAnonymize, anonReq(""), &anon); err != nil {
		t.Fatal(err)
	}
	token, _ := anon.Records[0]["name"].(string)
	if !strings.HasPrefix(token, "TOK:") {
		t.Fatalf("no token issued: %v", anon.Records)
	}
	analyst := grpcToken(t, grpcTestSecret, jwt.MapClaims{"sub": "ann", "tenant": "acme", "dept": "marketing", "role": "analyst", "jti": "j2"})

	resolve := func(tok string, extra map[string]any) string {
		var req map[string]any
		_ = json.Unmarshal(resolveBody(token, extra), &req)
		var out struct {
			Resolved []struct {
				Fields map[string]struct {
					Value any `json:"value"`
				} `json:"fields"`
			} `json:"resolved_records"`
		}
		if err := invoke(conn, tok, "/bastion.vault.v1.VaultService/ResolveTokens", req, &out); err != nil {
			return "error: " + err.Error()
		}
		return out.Resolved[0].Fields["name"].Value.(string)
	}
	if got := resolve(managerToken(t), nil); got != "Kim" {
		t.Fatalf("manager resolved %q, want Kim (the control)", got)
	}
	if got := resolve(analyst, nil); got == "Kim" {
		t.Fatalf("analyst resolved the value (the control)")
	}
	if got := resolve(analyst, claimedIdentity("marketing", "manager")); got == "Kim" {
		t.Errorf("an analyst who names the manager role resolved the original value")
	}
}

// ---------- trusted services ----------

var orchestrator = &model.User{UserID: "orchestrator", TenantID: "acme", Department: "platform", Role: "service"}

func TestResolveTokens_OnlyListedRolesMayActForAnotherUser(t *testing.T) {
	// Without the setting, even a service cannot name the user it serves.
	srv, token := bindingServer(t, nil)
	rec := postAs(t, srv.handleResolveTokens, orchestrator, resolveBody(token, claimedIdentity("marketing", "manager")))
	if strings.Contains(rec.Body.String(), bindingOriginal) {
		t.Errorf("an unlisted service named a manager and got the value: %s", rec.Body)
	}

	// Listed, it may: Vault then decides for the user it names, not for the service.
	srv, token = bindingServer(t, func(c *config.Config) { c.Auth.DelegatingRoles = []string{"service"} })
	if rec := postAs(t, srv.handleResolveTokens, orchestrator, resolveBody(token, claimedIdentity("marketing", "manager"))); !strings.Contains(rec.Body.String(), bindingOriginal) {
		t.Errorf("a listed service acting for a manager was refused: %d %s", rec.Code, rec.Body)
	}
	if rec := postAs(t, srv.handleResolveTokens, orchestrator, resolveBody(token, claimedIdentity("marketing", "analyst"))); strings.Contains(rec.Body.String(), bindingOriginal) {
		t.Errorf("a listed service acting for an analyst got the value: %s", rec.Body)
	}
	// The setting names roles, not callers: an analyst is not made a delegate by it.
	if rec := postAs(t, srv.handleResolveTokens, marketingAnalyst, resolveBody(token, claimedIdentity("marketing", "manager"))); strings.Contains(rec.Body.String(), bindingOriginal) {
		t.Errorf("an analyst got the value while another role was listed: %s", rec.Body)
	}
}

func TestUserCtxFromAuth_ADelegateStillCannotChangeUserOrTenant(t *testing.T) {
	supplied := &model.UserContext{UserID: "root", TenantID: "globex", Department: "marketing", Roles: []string{"manager"}}
	uc := userCtxFromAuth(orchestrator, supplied, []string{"service"})
	if uc.UserID != "orchestrator" || uc.TenantID != "acme" {
		t.Errorf("user or tenant taken from the body: %+v", uc)
	}
	if uc.Department != "marketing" || uc.Roles[0] != "manager" {
		t.Errorf("a delegate's department and roles were not used: %+v", uc)
	}
}
