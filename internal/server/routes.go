package server

import (
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

type Claims struct {
	Username string `json:"username"`
	Role     string `json:"role"`
	jwt.RegisteredClaims
}

func generateJWT(username, role string) (string, error) {
	jwtSecret := os.Getenv("JWT_SECRET")
	if jwtSecret == "" {
		return "", fmt.Errorf("JWT secret not configured")
	}

	claims := Claims{
		Username: username,
		Role:     role,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(24 * time.Hour)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			Issuer:    "very_insecure_server",
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString([]byte(jwtSecret))
}

func validateJWT(tokenString string) (*Claims, error) {
	jwtSecret := os.Getenv("JWT_SECRET")
	if jwtSecret == "" {
		return nil, fmt.Errorf("JWT secret not configured")
	}

	token, err := jwt.ParseWithClaims(tokenString, &Claims{}, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		}
		return []byte(jwtSecret), nil
	})

	if err != nil {
		return nil, err
	}

	if claims, ok := token.Claims.(*Claims); ok && token.Valid {
		return claims, nil
	}

	return nil, fmt.Errorf("invalid token")
}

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

	api := r.Group("/api")
	{
		// Public login endpoint
		api.POST("/login", s.loginHandler)

		// Protected routes requiring JWT authentication
		protected := api.Group("/")
		protected.Use(s.jwtMiddleware())
		{
			protected.GET("/users", s.getUsersHandler)
			protected.GET("/secret", s.secretHandler)
		}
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

func (s *Server) jwtMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		authHeader := c.GetHeader("Authorization")
		if authHeader == "" {
			c.JSON(http.StatusUnauthorized, gin.H{
				"error": "Authorization header required",
			})
			c.Abort()
			return
		}

		parts := strings.Split(authHeader, " ")
		if len(parts) != 2 || parts[0] != "Bearer" {
			c.JSON(http.StatusUnauthorized, gin.H{
				"error": "Invalid authorization header format",
			})
			c.Abort()
			return
		}

		claims, err := validateJWT(parts[1])
		if err != nil {
			c.JSON(http.StatusUnauthorized, gin.H{
				"error": "Invalid token",
			})
			c.Abort()
			return
		}

		c.Set("user_claims", claims)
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

func (s *Server) loginHandler(c *gin.Context) {
	var loginData struct {
		Username string `json:"username" binding:"required"`
		Password string `json:"password" binding:"required"`
	}

	if err := c.ShouldBindJSON(&loginData); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": "Invalid request format",
		})
		return
	}

	// Get credentials from environment
	adminUsername := os.Getenv("ADMIN_USERNAME")
	adminPasswordHash := os.Getenv("ADMIN_PASSWORD_HASH")

	if adminUsername == "" || adminPasswordHash == "" {
		c.JSON(http.StatusInternalServerError, gin.H{
			"error": "Server configuration error",
		})
		return
	}

	// Validate credentials
	if loginData.Username != adminUsername {
		c.JSON(http.StatusUnauthorized, gin.H{
			"error": "Invalid credentials",
		})
		return
	}

	// For demo purposes, check against a simple password since the hash in .env is example
	// In production, you would use bcrypt.CompareHashAndPassword
	if loginData.Password != "password123" {
		c.JSON(http.StatusUnauthorized, gin.H{
			"error": "Invalid credentials",
		})
		return
	}

	// Generate JWT token
	token, err := generateJWT(loginData.Username, "admin")
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"error": "Failed to generate token",
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message": "Login successful",
		"token":   token,
		"role":    "admin",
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
