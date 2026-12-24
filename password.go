package authapi

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
)

const (
	passwordMemory      = 19 * 1024
	passwordIterations  = 2
	passwordParallelism = 1
	passwordSaltLength  = 16
	passwordKeyLength   = 32
	maxPasswordLength   = 1024
)

var dummyPasswordHash = []byte(hashArgon2id(
	"auth-api-dummy-password", []byte("auth-api-dummy-salt"),
	passwordMemory, passwordIterations, passwordParallelism, passwordKeyLength,
))

// hashSlots [Private]: limits password checks that run together, about 19 MB each.
var hashSlots = make(chan struct{}, 4)

// argon2Key [Private]: runs Argon2id when a slot is free.
func argon2Key(password, salt []byte, iterations, memory uint32, parallelism uint8, keyLength uint32) []byte {
	hashSlots <- struct{}{}
	defer func() { <-hashSlots }()
	return argon2.IDKey(password, salt, iterations, memory, parallelism, keyLength)
}

// hashPassword [Private]: hashes a password with Argon2id.
func hashPassword(password string) ([]byte, error) {
	salt := make([]byte, passwordSaltLength)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("auth-api: generate password salt: %w", err)
	}
	return []byte(hashArgon2id(password, salt, passwordMemory, passwordIterations, passwordParallelism, passwordKeyLength)), nil
}

// hashArgon2id [Private]: builds the encoded Argon2id hash.
func hashArgon2id(password string, salt []byte, memory, iterations int, parallelism uint8, keyLength int) string {
	key := argon2Key([]byte(password), salt, uint32(iterations), uint32(memory), parallelism, uint32(keyLength))
	encode := base64.RawStdEncoding.EncodeToString
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s",
		memory, iterations, parallelism, encode(salt), encode(key))
}

// verifyPassword [Private]: checks a password and reports whether its hash is outdated.
func verifyPassword(encoded []byte, password string) (matches, upgrade bool) {
	hash := string(encoded)
	if strings.HasPrefix(hash, "$argon2id$") {
		return verifyArgon2id(hash, password)
	}
	if strings.HasPrefix(hash, "$2a$") || strings.HasPrefix(hash, "$2b$") || strings.HasPrefix(hash, "$2y$") {
		return bcrypt.CompareHashAndPassword(encoded, []byte(password)) == nil, true
	}
	return false, false
}

// verifyArgon2id [Private]: checks a password against an Argon2id hash.
func verifyArgon2id(encoded, password string) (matches, upgrade bool) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" || parts[2] != "v=19" {
		return false, false
	}
	var memory, iterations, parallelism int
	for _, parameter := range strings.Split(parts[3], ",") {
		key, value, ok := strings.Cut(parameter, "=")
		if !ok {
			return false, false
		}
		n, err := strconv.Atoi(value)
		if err != nil {
			return false, false
		}
		switch key {
		case "m":
			memory = n
		case "t":
			iterations = n
		case "p":
			parallelism = n
		default:
			return false, false
		}
	}
	// Rejects hashes with oversized parameters.
	if memory < 8*1024 || memory > 256*1024 || iterations < 1 || iterations > 10 || parallelism < 1 || parallelism > 8 {
		return false, false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) < 8 || len(salt) > 64 {
		return false, false
	}
	expected, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(expected) < 16 || len(expected) > 64 {
		return false, false
	}
	actual := argon2Key([]byte(password), salt, uint32(iterations), uint32(memory), uint8(parallelism), uint32(len(expected)))
	matches = subtle.ConstantTimeCompare(actual, expected) == 1
	upgrade = matches && (memory < passwordMemory || iterations < passwordIterations || parallelism < passwordParallelism || len(expected) < passwordKeyLength)
	return matches, upgrade
}
