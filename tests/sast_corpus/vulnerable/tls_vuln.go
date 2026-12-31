package main

import "crypto/tls"

func vulnTLS() *tls.Config {
	return &tls.Config{InsecureSkipVerify: true}
}
