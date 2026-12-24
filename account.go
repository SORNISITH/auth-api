package authapi

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/SORNISITH/auth-ui/config"
	"github.com/gin-gonic/gin"
)

// AccountStore [Interface]: store methods for the account page.
type AccountStore interface {
	FindUserByID(ctx context.Context, id string) (User, error)
	UpdateUser(ctx context.Context, id, email, username string) error
	UpdatePassword(ctx context.Context, userID string, passwordHash []byte) error
	DeleteUser(ctx context.Context, id string) error
}

// DeleteRefused [Public]: error for Config.OnDelete, the text is shown to the user.
type DeleteRefused string

// Error [Public]: returns the text.
func (e DeleteRefused) Error() string { return string(e) }

// mountAccount [Private]: mounts the routes of the account page.
func (m *Module) mountAccount() {
	group := m.Router.Group(m.Routes.AccountBackend, m.sameOrigin, m.RequireAuth())
	group.POST("/name", m.changeName)
	group.POST("/password", m.changePassword)
	group.POST("/email", m.changeEmail)
	group.POST("/delete", m.deleteAccount)
	if m.passkeys != nil {
		group.POST("/passkeys/start", m.startPasskey)
		group.POST("/passkeys/finish", m.finishPasskey)
		group.POST("/passkeys/delete", m.deletePasskey)
	}
}

// pageUser [Private]: returns the signed-in user for the account page.
func (m *Module) pageUser(c *gin.Context) (config.User, bool) {
	user, ok := m.CurrentUser(c)
	view := config.User{Email: user.Email, Username: user.Username, HasPassword: len(user.PasswordHash) > 0}
	if ok && m.passkeys != nil {
		saved, err := m.Database.(PasskeyStore).ListPasskeys(c.Request.Context(), user.ID)
		if err != nil {
			m.logDatabaseError("list passkeys", err)
		}
		for _, passkey := range saved {
			view.Passkeys = append(view.Passkeys, config.Passkey{ID: passkey.ID, Name: passkey.Name, Added: passkey.CreatedAt.UTC().Format("2 Jan 2006")})
		}
	}
	return view, ok
}

// checkPassword [Private]: checks the current password and answers when it is wrong.
func (m *Module) checkPassword(c *gin.Context, user User, password string) bool {
	key := "account|" + user.ID
	if !m.limiter.allow(key, m.LoginRateLimit, m.LoginRateWindow) {
		message(c, http.StatusTooManyRequests, "Too many attempts. Try again later.")
		return false
	}
	if len(password) <= maxPasswordLength {
		if matches, _ := verifyPassword(user.PasswordHash, password); matches {
			m.limiter.reset(key)
			return true
		}
	}
	message(c, http.StatusUnauthorized, "The current password is incorrect.")
	return false
}

// changeName [Route]: POST /api/account/name
func (m *Module) changeName(c *gin.Context) {
	user, _ := m.CurrentUser(c)
	name := strings.TrimSpace(c.PostForm("username"))
	if !validName(name) {
		message(c, http.StatusBadRequest, "Use 3 to 30 letters, numbers or dashes, starting with a letter.")
		return
	}
	if err := m.Database.(AccountStore).UpdateUser(c.Request.Context(), user.ID, user.Email, name); err != nil {
		m.logDatabaseError("change name", err)
		message(c, http.StatusInternalServerError, "Could not change the name.")
		return
	}
	redirect(c, m.Routes.AccountPage)
}

// changePassword [Route]: POST /api/account/password
func (m *Module) changePassword(c *gin.Context) {
	user, _ := m.CurrentUser(c)
	password := c.PostForm("password")
	if !validPassword(password) {
		message(c, http.StatusBadRequest, "Password must be between 8 and 1024 bytes.")
		return
	}
	if c.PostForm("confirm") != password {
		message(c, http.StatusBadRequest, "Passwords do not match.")
		return
	}
	if len(user.PasswordHash) == 0 {
		message(c, http.StatusBadRequest, "This account has no password yet. Use Forgot password to set one.")
		return
	}
	if !m.checkPassword(c, user, c.PostForm("current")) {
		return
	}
	hash, err := hashPassword(password)
	if err != nil {
		message(c, http.StatusInternalServerError, "Could not change the password.")
		return
	}
	// Finishes when the visitor closes the page, so old sessions are always deleted.
	ctx := context.WithoutCancel(c.Request.Context())
	if err = m.Database.(AccountStore).UpdatePassword(ctx, user.ID, hash); err == nil {
		err = m.revokeUserSessions(ctx, user.ID)
	}
	if err != nil {
		m.logDatabaseError("change password", err)
		message(c, http.StatusInternalServerError, "Could not change the password.")
		return
	}
	user.PasswordHash = hash
	if _, _, _, err := m.setSession(c, user); err != nil {
		m.logDatabaseError("create session", err)
		redirect(c, m.Routes.LoginPage)
		return
	}
	message(c, http.StatusOK, "Password changed. Other devices are signed out.")
}

// changeEmail [Route]: POST /api/account/email
func (m *Module) changeEmail(c *gin.Context) {
	user, _ := m.CurrentUser(c)
	email := normalizedEmail(c.PostForm("email"))
	if !validEmail(email) || strings.HasSuffix(email, externalEmailDomain) {
		message(c, http.StatusBadRequest, "Enter a valid email address.")
		return
	}
	if m.isAdmin(user.Email) {
		message(c, http.StatusForbidden, "The email of an admin account cannot be changed here.")
		return
	}
	if email == user.Email {
		message(c, http.StatusBadRequest, "This is already your email.")
		return
	}
	// Telegram accounts have no email and no password, they can add their first email.
	if len(user.PasswordHash) > 0 {
		if !m.checkPassword(c, user, c.PostForm("current")) {
			return
		}
	} else if !strings.HasSuffix(user.Email, externalEmailDomain) {
		message(c, http.StatusBadRequest, "Set a password first: sign out and use Forgot password.")
		return
	}
	// Without a link the email is not proven, and a provider login would link this account to its real owner.
	if m.ConfirmNotifier == nil && len(m.providers) > 0 {
		message(c, http.StatusForbidden, "The email cannot be changed here.")
		return
	}
	if m.isAdmin(email) {
		message(c, http.StatusConflict, "This email cannot be used.")
		return
	}
	if m.ConfirmNotifier != nil {
		m.sendConfirmation(c, confirmation{Email: email, Username: user.Username, UserID: user.ID, OldEmail: user.Email})
		return
	}
	m.saveEmail(c, user, email)
}

// saveEmail [Private]: saves the new email and opens the account page.
func (m *Module) saveEmail(c *gin.Context, user User, email string) {
	err := m.Database.(AccountStore).UpdateUser(c.Request.Context(), user.ID, email, user.Username)
	if errors.Is(err, ErrEmailExists) {
		message(c, http.StatusConflict, "This email cannot be used.")
		return
	}
	if err != nil {
		m.logDatabaseError("change email", err)
		message(c, http.StatusInternalServerError, "Could not change the email.")
		return
	}
	redirect(c, m.Routes.AccountPage)
}

// deleteAccount [Route]: POST /api/account/delete
func (m *Module) deleteAccount(c *gin.Context) {
	user, _ := m.CurrentUser(c)
	if m.isAdmin(user.Email) {
		message(c, http.StatusForbidden, "An admin account cannot be deleted here.")
		return
	}
	if c.PostForm("sure") != "DELETE" {
		message(c, http.StatusBadRequest, "Type DELETE to delete your account.")
		return
	}
	if len(user.PasswordHash) > 0 && !m.checkPassword(c, user, c.PostForm("current")) {
		return
	}
	// Finishes when the visitor closes the page, so nothing is half deleted.
	ctx := context.WithoutCancel(c.Request.Context())
	if m.OnDelete != nil {
		if err := m.OnDelete(ctx, user); err != nil {
			var refused DeleteRefused
			if errors.As(err, &refused) {
				message(c, http.StatusConflict, refused.Error())
				return
			}
			m.Logger.Error("auth-api: OnDelete failed", "error", err)
			message(c, http.StatusInternalServerError, "Could not delete the account.")
			return
		}
	}
	err := m.forgetPasskeys(ctx, user.ID)
	if err == nil {
		err = m.Database.(AccountStore).DeleteUser(ctx, user.ID)
	}
	if err != nil {
		m.logDatabaseError("delete account", err)
		message(c, http.StatusInternalServerError, "Could not delete the account.")
		return
	}
	m.clearCookies(c)
	redirect(c, m.Routes.LoginPage)
}

// clearCookies [Private]: removes the session cookies.
func (m *Module) clearCookies(c *gin.Context) {
	if m.RefreshTokenTTL > 0 && m.RefreshCookieName != "" {
		http.SetCookie(c.Writer, &http.Cookie{Name: m.RefreshCookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: m.CookieSecure, SameSite: http.SameSiteLaxMode})
	}
	http.SetCookie(c.Writer, &http.Cookie{Name: m.CookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: m.CookieSecure, SameSite: http.SameSiteLaxMode})
}
