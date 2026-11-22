package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
)

func hkdfExpandLabel(secret []byte, label string, context []byte, length int) []byte {
	full := "tls13 " + label
	info := []byte{byte(length)}
	info = append(info, byte(len(full))); info = append(info, full...)
	info = append(info, byte(len(context))); info = append(info, context...)
	block := hkdfExpand(secret, info, length)
	return block
}

func hkdfExpand(secret, info []byte, n int) []byte {
	var out []byte
	var prev []byte
	for i := 1; len(out) < n; i++ {
		m := hmac.New(sha256.New, secret)
		m.Write(prev); m.Write(info); m.Write([]byte{byte(i)})
		prev = m.Sum(nil); out = append(out, prev...)
	}
	return out[:n]
}

func main() {
	s, _ := hex.DecodeString(os.Args[1])
	fmt.Println("key", hex.EncodeToString(hkdfExpandLabel(s, "key", nil, 16)))
	fmt.Println("iv", hex.EncodeToString(hkdfExpandLabel(s, "iv", nil, 12)))
}
