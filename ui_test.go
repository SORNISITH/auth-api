package authapi

import (
	"net/http/httptest"
	"strings"
	"testing"

	authui "github.com/SORNISITH/auth-ui"
	"github.com/gin-gonic/gin"
)

func TestUIModule(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ui := func() Frontend {
		return authui.New(authui.Config{
			Path:  authui.Path{LoginPage: "/signin", LoginBackend: "/api/signin"},
			Style: authui.Style{Primary: "#00aa77"},
		})
	}
	for name, c := range map[string]struct {
		config      Config
		login, post string
		color       string
	}{
		"ui module":        {Config{UI: ui()}, "/auth/signin", "/auth/api/signin", "#00aa77"},
		"api routes win":   {Config{UI: ui(), Routes: Routes{LoginPage: "/enter"}}, "/auth/enter", "/auth/api/signin", "#00aa77"},
		"default ui":       {Config{}, "/auth/login", "/auth/api/login", ""},
		"old options":      {Config{FrontendOptions: authui.Style{Primary: "#123456"}}, "/auth/login", "/auth/api/login", "#123456"},
		"ui style is kept": {Config{UI: ui(), FrontendOptions: authui.Style{Primary: "#123456"}}, "/auth/signin", "/auth/api/signin", "#00aa77"},
	} {
		router := gin.New()
		c.config.Router, c.config.Database, c.config.Prefix = router, &testStore{}, "/auth"
		c.config.SessionKey = []byte(strings.Repeat("k", 32))
		c.config.Providers = []Provider{NewTelegramProvider(TelegramConfig{BotToken: "123:secret", BotUsername: "bot"})}
		c.config.PublicBaseURL = "http://127.0.0.1:7273"
		module := New(c.config)
		if err := module.Init(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		page := httptest.NewRecorder()
		router.ServeHTTP(page, httptest.NewRequest("GET", c.login, nil))
		for _, want := range []string{c.post, c.color, "/auth/api/oauth/telegram"} {
			if page.Code != 200 || !strings.Contains(page.Body.String(), want) {
				t.Errorf("%s: GET %s = %d, missing %q", name, c.login, page.Code, want)
			}
		}
		post := httptest.NewRecorder()
		router.ServeHTTP(post, httptest.NewRequest("POST", c.post, nil))
		if module.Routes.LoginPage != c.login || post.Code == 404 {
			t.Errorf("%s: LoginPage %q, POST %s = %d", name, module.Routes.LoginPage, c.post, post.Code)
		}
	}
}
