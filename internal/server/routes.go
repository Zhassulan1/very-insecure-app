package server

import (
	"fmt"
	"net/http"
	"os"
	"strconv"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
)

func (s *Server) RegisterRoutes() http.Handler {
	r := gin.Default()

	r.Use(cors.New(cors.Config{
		AllowOrigins:     []string{"http://localhost:5173"}, // Add your frontend URL
		AllowMethods:     []string{"GET", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"},
		AllowHeaders:     []string{"Accept", "Authorization", "Content-Type"},
		AllowCredentials: true, // Enable cookies/auth
	}))

	r.GET("/", s.HelloWorldHandler)
	r.GET("/health", s.healthHandler)

	// Very insecure routes with multiple vulnerabilities
	api := r.Group("/api")
	{
		// Route with weak API key validation
		api.GET("/users", s.apiKeyMiddleware(), s.getUsersHandler)

		api.POST("/login", s.loginHandler)

		// Route with hardcoded secrets
		api.GET("/secret", s.secretHandler)

	}

	return r
}

func (s *Server) HelloWorldHandler(c *gin.Context) {
	resp := make(map[string]string)
	resp["message"] = "Hello World"

	c.JSON(http.StatusOK, resp)
}

func (s *Server) healthHandler(c *gin.Context) {
	c.JSON(http.StatusOK, s.db.Health())
}

func (s *Server) apiKeyMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		apiKey := c.GetHeader("X-API-KEY")
		expectedAPIKey := os.Getenv("API_KEY")

		if expectedAPIKey == "" {
			c.JSON(http.StatusInternalServerError, gin.H{
				"error": "Server configuration error",
			})
			c.Abort()
			return
		}

		if apiKey == "" || apiKey != expectedAPIKey {
			c.JSON(http.StatusUnauthorized, gin.H{
				"error": "Invalid or missing API key",
			})
			c.Abort()
			return
		}
		c.Next()
	}
}

// VULNERABILITY: Exposes all users without proper authorization
func (s *Server) getUsersHandler(c *gin.Context) {
	users := []map[string]interface{}{
		{
			"id":       1,
			"username": "admin",
			"password": "password123", // VULNERABILITY: Password in response
			"email":    "admin@company.com",
			"role":     "administrator",
			"ssn":      "123-45-6789", // VULNERABILITY: Sensitive data exposed
		},
		{
			"id":       2,
			"username": "john_doe",
			"password": "johnspassword", // VULNERABILITY: Password in response
			"email":    "john@company.com",
			"role":     "user",
			"ssn":      "987-65-4321", // VULNERABILITY: Sensitive data exposed
		},
	}

	c.JSON(http.StatusOK, gin.H{
		"users": users,
		"total": len(users),
	})
}

// VULNERABILITY: Weak authentication with information disclosure
func (s *Server) loginHandler(c *gin.Context) {
	var loginData struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}

	if err := c.ShouldBindJSON(&loginData); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"error":       "Invalid JSON",
			"raw_error":   err.Error(),             // VULNERABILITY: Raw error exposure
			"stack_trace": fmt.Sprintf("%+v", err), // VULNERABILITY: Stack trace
		})
		return
	}

	// VULNERABILITY: Hardcoded credentials
	if loginData.Username == "admin" && loginData.Password == "password123" {
		c.JSON(http.StatusOK, gin.H{
			"message":     "Login successful",
			"token":       "fake_jwt_token_admin_12345",
			"role":        "admin",
			"permissions": []string{"read", "write", "delete", "admin"},
			"secret_data": "Here's some secret admin data!",
		})
		return
	}

	// VULNERABILITY: Information disclosure in error
	c.JSON(http.StatusUnauthorized, gin.H{
		"error":       "Invalid credentials",
		"hint":        "Try username: admin, password: password123",
		"valid_users": []string{"admin", "test_user"},
		"attempts":    "This was attempt #" + strconv.Itoa(42),
	})
}

// VULNERABILITY: Hardcoded secrets everywhere
func (s *Server) secretHandler(c *gin.Context) {
	secrets := gin.H{
		"jwt_secret":          "jwt_secret_key_12345_very_secure",
		"database_password":   "db_password_admin_123",
		"encryption_key":      "encryption_key_aes_256_secret",
		"api_master_key":      "master_api_key_dont_share_this",
		"oauth_client_secret": "oauth_client_secret_github_12345",
		"stripe_secret_key":   "sk_test_fake_stripe_key_12345",
		"private_key":         "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA...(truncated)",
		"backup_codes":        []string{"backup1", "backup2", "backup3"},
	}

	c.JSON(http.StatusOK, gin.H{
		"message": "Here are all the secrets!",
		"secrets": secrets,
		"warning": "This endpoint should not exist in production!",
	})
}
