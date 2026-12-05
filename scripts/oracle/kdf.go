package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
)

func extract(salt, ikm []byte) []byte {
	m := hmac.New(sha256.New, salt)
	m.Write(ikm)
	return m.Sum(nil)
}

func expand(prk, info []byte, l int) []byte {
	var out, t []byte
	for i := 1; len(out) < l; i++ {
		m := hmac.New(sha256.New, prk)
		m.Write(t)
		m.Write(info)
		m.Write([]byte{byte(i)})
		t = m.Sum(nil)
		out = append(out, t...)
	}
	return out[:l]
}

func label(secret []byte, lbl string, ctx []byte, l int) []byte {
	full := "tls13 " + lbl
	info := []byte{byte(l >> 8), byte(l)}
	info = append(info, byte(len(full)))
	info = append(info, []byte(full)...)
	info = append(info, byte(len(ctx)))
	info = append(info, ctx...)
	return expand(secret, info, l)
}

func main() {
	trHex := os.Args[1]
	sharedHex := os.Args[2]
	tr, _ := hex.DecodeString(trHex)
	shared, _ := hex.DecodeString(sharedHex)
	th := sha256.Sum256(tr)
	z := make([]byte, 32)
	early := extract(z, z)
	derived := label(early, "derived", nil, 32)
	hs := extract(derived, shared)
	fmt.Println("th      ", hex.EncodeToString(th[:8]))
	fmt.Println("early   ", hex.EncodeToString(early[:8]))
	fmt.Println("derived ", hex.EncodeToString(derived[:8]))
	fmt.Println("hs      ", hex.EncodeToString(hs[:8]))
	fmt.Println("c_hs    ", hex.EncodeToString(label(hs, "c hs traffic", th[:], 32)))
	fmt.Println("s_hs    ", hex.EncodeToString(label(hs, "s hs traffic", th[:], 32)))
}
