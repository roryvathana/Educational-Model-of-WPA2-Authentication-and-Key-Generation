package pmk

import (
	"crypto/sha1"
	"fmt"
	"crypto/rand"
	"golang.org/x/crypto/pbkdf2"
)

// DerivePMK computes PMK from passphrase and SSID, and updates JSON file
func DerivePMK(passphrase, ssid string) []byte {
	// Compute PMK
	pmk := pbkdf2.Key([]byte(passphrase), []byte(ssid), 4096, 32, sha1.New)
	return pmk
}

func GenerateNonce() []byte {
	nonce := make([]byte, 32)

	_, err := rand.Read(nonce)
	if err != nil {
		// This should basically never happen unless the OS is on fire
		panic(fmt.Sprintf("failed to generate nonce: %v", err))
	}

	return nonce
}