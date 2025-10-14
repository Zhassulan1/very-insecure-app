package server

import (
	"fmt"
	"net/http"
	"os"
<<<<<<< HEAD
	"regexp"
	"strings"
	"time"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

// Input validation functions
func validateUsername(username string) error {
	if len(username) < 3 || len(username) > 50 {
		return fmt.Errorf("username must be between 3 and 50 characters")
	}

	// Allow alphanumeric characters, underscore, and dash
	validUsername := regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)
	if !validUsername.MatchString(username) {
		return fmt.Errorf("username contains invalid characters")
	}

	return nil
}

func validatePassword(password string) error {
	if len(password) < 8 || len(password) > 128 {
		return fmt.Errorf("password must be between 8 and 128 characters")
	}

	return nil
}

func sanitizeString(input string) string {
	// Remove potentially dangerous characters
	input = strings.TrimSpace(input)
	// Remove null bytes and control characters
	cleaned := strings.Map(func(r rune) rune {
		if r < 32 && r != 9 && r != 10 && r != 13 { // Allow tab, newline, carriage return
			return -1
		}
		return r
	}, input)

	return cleaned
}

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

=======
	"strconv"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
)

>>>>>>> parent of 872ba1d (feat: implemented proper auth with jwt)
func (s *Server) RegisterRoutes() http.Handler {
	r := gin.Default()

	r.Use(cors.New(cors.Config{
		AllowOrigins:     []string{"http://localhost:5173", "https://localhost:5173"}, // Specific frontend URLs only
		AllowMethods:     []string{"GET", "POST", "OPTIONS"}, // Only necessary methods
		AllowHeaders:     []string{"Accept", "Authorization", "Content-Type", "X-Requested-With"},
		ExposeHeaders:    []string{"Content-Length"},
		AllowCredentials: true,
		MaxAge:           12 * 3600, // 12 hours
	}))

	r.GET("/", s.HelloWorldHandler)
	r.GET("/health", s.healthHandler)

	// Very insecure routes with multiple vulnerabilities
	api := r.Group("/api")
	{
		// Route with weak API key validation
		api.GET("/users", s.apiKeyMiddleware(), s.getUsersHandler)

		api.POST("/login", s.loginHandler)

<<<<<<< HEAD
		// Protected routes requiring JWT authentication
		protected := api.Group("/")
		protected.Use(s.jwtMiddleware())
		{
			protected.GET("/users", s.getUsersHandler)
		}
=======
		// Route with hardcoded secrets
		api.GET("/secret", s.secretHandler)

>>>>>>> parent of 872ba1d (feat: implemented proper auth with jwt)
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


<<<<<<< HEAD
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

=======
// VULNERABILITY: Exposes all users without proper authorization
>>>>>>> parent of 872ba1d (feat: implemented proper auth with jwt)
func (s *Server) getUsersHandler(c *gin.Context) {
	// Get user claims from JWT middleware
	claims, exists := c.Get("user_claims")
	if !exists {
		c.JSON(http.StatusInternalServerError, gin.H{
			"error": "User claims not found",
		})
		return
	}

	userClaims, ok := claims.(*Claims)
	if !ok {
		c.JSON(http.StatusInternalServerError, gin.H{
			"error": "Invalid user claims",
		})
		return
	}

	// Only admin users can access user list
	if userClaims.Role != "admin" {
		c.JSON(http.StatusForbidden, gin.H{
			"error": "Insufficient permissions",
		})
		return
	}

	// Return only safe, non-sensitive user data
	users := []map[string]interface{}{
		{
			"id":       1,
			"username": "admin",
			"email":    "admin@company.com",
			"role":     "administrator",
			"status":   "active",
		},
		{
			"id":       2,
			"username": "john_doe",
			"email":    "john@company.com",
			"role":     "user",
			"status":   "active",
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

<<<<<<< HEAD
	// Sanitize inputs
	loginData.Username = sanitizeString(loginData.Username)
	loginData.Password = sanitizeString(loginData.Password)

	// Validate inputs
	if err := validateUsername(loginData.Username); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": "Invalid username format",
		})
		return
	}

	if err := validatePassword(loginData.Password); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": "Invalid password format",
		})
		return
	}

	// Get credentials from environment
	adminUsername := os.Getenv("ADMIN_USERNAME")
	adminPasswordHash := os.Getenv("ADMIN_PASSWORD_HASH")

	if adminUsername == "" || adminPasswordHash == "" {
		c.JSON(http.StatusInternalServerError, gin.H{
			"error": "Server configuration error",
=======
	// VULNERABILITY: Hardcoded credentials
	if loginData.Username == "admin" && loginData.Password == "password123" {
		c.JSON(http.StatusOK, gin.H{
			"message":     "Login successful",
			"token":       "fake_jwt_token_admin_12345",
			"role":        "admin",
			"permissions": []string{"read", "write", "delete", "admin"},
			"secret_data": "Here's some secret admin data!",
>>>>>>> parent of 872ba1d (feat: implemented proper auth with jwt)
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

