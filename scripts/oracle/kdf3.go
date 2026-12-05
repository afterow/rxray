package main
import ("crypto/hmac";"crypto/sha256";"encoding/hex";"fmt";"os")
func expand(secret, info []byte, n int) []byte {
	var out, prev []byte
	for i:=1; len(out)<n; i++ {
		m:=hmac.New(sha256.New, secret); m.Write(prev); m.Write(info); m.Write([]byte{byte(i)})
		prev=m.Sum(nil); out=append(out, prev...)
	}
	return out[:n]
}
func label(secret []byte, lbl string, ctx []byte, n int) []byte {
	full := "tls13 "+lbl
	info := []byte{byte(n), byte(len(full))}
	info = append(info, []byte(full)...)
	info = append(info, byte(len(ctx)))
	info = append(info, ctx...)
	return expand(secret, info, n)
}
func extract(salt, ikm []byte) []byte { m:=hmac.New(sha256.New, salt); m.Write(ikm); return m.Sum(nil) }
func main(){
	tr,_:=hex.DecodeString(os.Args[1]); shared,_:=hex.DecodeString(os.Args[2])
	z:=make([]byte,32)
	early:=extract(z,z); der:=label(early,"derived",nil,32); hs:=extract(der,shared)
	th:=sha256.Sum256(tr)
	fmt.Println("early",hex.EncodeToString(early)[:16])
	fmt.Println("c_hs",hex.EncodeToString(label(hs,"c hs traffic",th[:],32)))
	fmt.Println("s_hs",hex.EncodeToString(label(hs,"s hs traffic",th[:],32)))
}
