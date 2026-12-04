package sample

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
)

var legacy = tls.Config{MinVersion: tls.VersionTLS10}
var modern = tls.Config{MinVersion: tls.VersionTLS13}

func shortKey() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 1024)
}

func strongKey() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 3072)
}
