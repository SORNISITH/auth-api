// Demo of auth-api: go run ./example, then open http://127.0.0.1:8085
package main

import (
	"context"
	"database/sql"
	_ "embed"
	"html/template"
	"log"
	"net/http"
	"strings"
	"sync"

	authapi "github.com/SORNISITH/auth-api"
	"github.com/SORNISITH/auth-api/database/sqlstore"
	themeui "github.com/SORNISITH/theme-ui"
	"github.com/gin-gonic/gin"
	_ "modernc.org/sqlite"
)

//go:embed index.html
var pageText string

var page = template.Must(template.New("page").Parse(pageText))

type resetInbox struct {
	mu    sync.Mutex
	links []string
}

func (r *resetInbox) SendPasswordReset(_ context.Context, msg authapi.PasswordResetMessage) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.links = append(r.links, msg.Link)
	return nil
}

// check [Private]: stops the demo on a setup error.
func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func main() {
	db, err := sql.Open("sqlite", ":memory:")
	check(err)
	db.SetMaxOpenConns(1)
	r := gin.New()
	check(themeui.New(themeui.Config{Router: r, Pick: func(c *gin.Context) themeui.Theme {
		name, _ := c.Cookie("theme")
		theme, _ := themeui.Find(name)
		return theme
	}}).Init())
	r.GET("/", func(c *gin.Context) {
		if name, set := c.GetQuery("theme"); set {
			if theme, ok := themeui.Find(name); ok {
				c.SetCookie("theme", theme.Name, 0, "/", "", false, true)
			} else {
				c.SetCookie("theme", "", -1, "/", "", false, true)
			}
			c.Redirect(http.StatusSeeOther, "/")
			return
		}
		name, _ := c.Cookie("theme")
		theme, _ := themeui.Find(name)
		c.Header("Content-Type", "text/html; charset=utf-8")
		if err := page.Execute(c.Writer, gin.H{"Themes": themeui.Themes, "Theme": theme}); err != nil {
			log.Print(err)
		}
	})

	inbox := &resetInbox{}
	store := sqlstore.New(sqlstore.Config{DB: db, Dialect: sqlstore.SQLite})
	auth := authapi.New(authapi.Config{
		Router:           r,
		Database:         store,
		SessionKey:       []byte(strings.Repeat("demo-session-key-", 2)),
		DevResetFallback: true,
		ResetNotifier:    inbox,
		EnableAccount:    true,
	})
	check(auth.Init())
	_, _ = auth.AdminCreateUser(context.Background(), "demo@example.com", "demo", "demo-Passw0rd!")
	r.GET("/api/me", auth.RequireAuth(), func(c *gin.Context) {
		u, _ := authapi.CurrentUser(c)
		c.JSON(http.StatusOK, gin.H{"id": u.ID, "email": u.Email, "username": u.Username})
	})
	r.GET("/demo/resets", func(c *gin.Context) {
		inbox.mu.Lock()
		defer inbox.mu.Unlock()
		c.JSON(http.StatusOK, inbox.links)
	})
	check(r.Run("127.0.0.1:8085"))
}
