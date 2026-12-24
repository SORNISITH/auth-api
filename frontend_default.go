package authapi

import (
	"cmp"
	"strings"

	"github.com/SORNISITH/auth-ui"
	"github.com/gin-gonic/gin"
)

// DefaultFrontend [Public]: auth pages from auth-ui.
type DefaultFrontend struct{}

// Mount [Public]: mounts the auth-ui pages.
func (DefaultFrontend) Mount(router gin.IRouter, frontend FrontendConfig) error {
	return authui.New(authui.Config{}).Mount(router, frontend)
}

// uiRoutes [Private]: fills empty paths with the paths set in the UI.
func uiRoutes(routes Routes, ui Frontend) Routes {
	source, ok := ui.(interface{ Routes() Routes })
	if !ok {
		return routes
	}
	set := source.Routes()
	routes.LoginPage = cmp.Or(routes.LoginPage, set.LoginPage)
	routes.LoginAdminPage = cmp.Or(routes.LoginAdminPage, set.LoginAdminPage)
	routes.RegisterPage = cmp.Or(routes.RegisterPage, set.RegisterPage)
	routes.ForgetPage = cmp.Or(routes.ForgetPage, set.ForgetPage)
	routes.ResetPage = cmp.Or(routes.ResetPage, set.ResetPage)
	routes.WelcomePage = cmp.Or(routes.WelcomePage, set.WelcomePage)
	routes.LoginBackend = cmp.Or(routes.LoginBackend, set.LoginBackend)
	routes.LoginAdminBackend = cmp.Or(routes.LoginAdminBackend, set.LoginAdminBackend)
	routes.RegisterBackend = cmp.Or(routes.RegisterBackend, set.RegisterBackend)
	routes.ForgetBackend = cmp.Or(routes.ForgetBackend, set.ForgetBackend)
	routes.ResetBackend = cmp.Or(routes.ResetBackend, set.ResetBackend)
	routes.LogoutBackend = cmp.Or(routes.LogoutBackend, set.LogoutBackend)
	routes.ConfirmPage = cmp.Or(routes.ConfirmPage, set.ConfirmPage)
	routes.ConfirmBackend = cmp.Or(routes.ConfirmBackend, set.ConfirmBackend)
	routes.AccountPage = cmp.Or(routes.AccountPage, set.AccountPage)
	routes.AccountBackend = cmp.Or(routes.AccountBackend, set.AccountBackend)
	routes.PasskeyBackend = cmp.Or(routes.PasskeyBackend, set.PasskeyBackend)
	return routes
}

// defaultRoutes [Private]: fills empty paths with defaults.
func defaultRoutes(routes Routes) Routes {
	if routes.LoginPage == "" {
		routes.LoginPage = "/login"
	}
	if routes.LoginAdminPage == "" {
		routes.LoginAdminPage = "/login/admin"
	}
	if routes.RegisterPage == "" {
		routes.RegisterPage = "/register"
	}
	if routes.ForgetPage == "" {
		routes.ForgetPage = "/forget"
	}
	if routes.ResetPage == "" {
		routes.ResetPage = "/reset"
	}
	if routes.WelcomePage == "" {
		routes.WelcomePage = "/welcome"
	}
	if routes.LoginBackend == "" {
		routes.LoginBackend = "/api/login"
	}
	if routes.LoginAdminBackend == "" {
		routes.LoginAdminBackend = "/api/admin"
	}
	if routes.RegisterBackend == "" {
		routes.RegisterBackend = "/api/register"
	}
	if routes.ForgetBackend == "" {
		routes.ForgetBackend = "/api/forget"
	}
	if routes.ResetBackend == "" {
		routes.ResetBackend = "/api/reset"
	}
	if routes.LogoutBackend == "" {
		routes.LogoutBackend = "/api/logout"
	}
	if routes.RefreshBackend == "" {
		routes.RefreshBackend = "/api/refresh"
	}
	routes.ConfirmPage = cmp.Or(routes.ConfirmPage, "/confirm")
	routes.ConfirmBackend = cmp.Or(routes.ConfirmBackend, "/api/confirm")
	routes.AccountPage = cmp.Or(routes.AccountPage, "/account")
	routes.AccountBackend = cmp.Or(routes.AccountBackend, "/api/account")
	routes.PasskeyBackend = cmp.Or(routes.PasskeyBackend, "/api/passkey")
	if routes.OAuthStart == "" {
		routes.OAuthStart = "/api/oauth"
	}
	if routes.OAuthCallback == "" {
		routes.OAuthCallback = "/api/oauth"
	}
	return routes
}

// prefixRoutes [Private]: adds the prefix to every path.
func prefixRoutes(prefix string, routes Routes) Routes {
	prefix = "/" + strings.Trim(strings.TrimSpace(prefix), "/")
	if prefix == "/" {
		return routes
	}
	addPrefix := func(route string) string {
		if route == prefix || strings.HasPrefix(route, prefix+"/") {
			return route
		}
		return prefix + "/" + strings.TrimLeft(route, "/")
	}
	routes.LoginPage = addPrefix(routes.LoginPage)
	routes.LoginAdminPage = addPrefix(routes.LoginAdminPage)
	routes.RegisterPage = addPrefix(routes.RegisterPage)
	routes.ForgetPage = addPrefix(routes.ForgetPage)
	routes.ResetPage = addPrefix(routes.ResetPage)
	routes.WelcomePage = addPrefix(routes.WelcomePage)
	routes.LoginBackend = addPrefix(routes.LoginBackend)
	routes.LoginAdminBackend = addPrefix(routes.LoginAdminBackend)
	routes.RegisterBackend = addPrefix(routes.RegisterBackend)
	routes.ForgetBackend = addPrefix(routes.ForgetBackend)
	routes.ResetBackend = addPrefix(routes.ResetBackend)
	routes.LogoutBackend = addPrefix(routes.LogoutBackend)
	routes.RefreshBackend = addPrefix(routes.RefreshBackend)
	routes.ConfirmPage = addPrefix(routes.ConfirmPage)
	routes.ConfirmBackend = addPrefix(routes.ConfirmBackend)
	routes.AccountPage = addPrefix(routes.AccountPage)
	routes.AccountBackend = addPrefix(routes.AccountBackend)
	routes.PasskeyBackend = addPrefix(routes.PasskeyBackend)
	routes.OAuthStart = addPrefix(routes.OAuthStart)
	routes.OAuthCallback = addPrefix(routes.OAuthCallback)
	return routes
}
