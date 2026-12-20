// Generates ML-DSA test repositories for tough with go-tuf v2.6.0 (the TUF reference for TAP 21 in Go).
//   go run . <out-dir>
// Writes ml-dsa-65/, ml-dsa-hybrid/ (Ed25519 + ML-DSA-65, threshold 2) and ml-dsa-hybrid-bad-sig/ (the
// ML-DSA signature of timestamp.json altered: the threshold of 2 is not reached).
package main

import (
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

var expires = time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)

func must(err error) {
	if err != nil {
		panic(err)
	}
}

// deterministic keys, so the fixtures are reproducible
func mlKey(seed byte) *mldsa.PrivateKey {
	k, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), bytesOf(seed, 32))
	must(err)
	return k
}

func edKey(seed byte) ed25519.PrivateKey { return ed25519.NewKeyFromSeed(bytesOf(seed, 32)) }

func bytesOf(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

func sign[T metadata.Roles](m *metadata.Metadata[T], keys []crypto.Signer) {
	for _, k := range keys {
		sg, err := signature.LoadSigner(k, crypto.Hash(0))
		must(err)
		_, err = m.Sign(sg)
		must(err)
	}
}

func write[T metadata.Roles](dir, name string, m *metadata.Metadata[T]) {
	must(m.ToFile(filepath.Join(dir, "metadata", name), true))
}

func build(out string, keys []crypto.Signer) {
	must(os.MkdirAll(filepath.Join(out, "metadata"), 0o755))
	must(os.MkdirAll(filepath.Join(out, "targets"), 0o755))
	root := metadata.Root(expires)
	for _, k := range keys {
		key, err := metadata.KeyFromPublicKey(k.Public())
		must(err)
		for _, role := range []string{metadata.ROOT, metadata.TARGETS, metadata.SNAPSHOT, metadata.TIMESTAMP} {
			must(root.Signed.AddKey(key, role))
		}
	}
	for _, role := range root.Signed.Roles {
		role.Threshold = len(keys)
	}
	content := []byte("post-quantum signed target\n")
	targets := metadata.Targets(expires)
	tf, err := metadata.TargetFile().FromBytes("file.txt", content, "sha256")
	must(err)
	targets.Signed.Targets["file.txt"] = tf
	sum := sha256.Sum256(content)
	must(os.WriteFile(filepath.Join(out, "targets", hex.EncodeToString(sum[:])+".file.txt"), content, 0o644))
	snapshot := metadata.Snapshot(expires)
	snapshot.Signed.Meta["targets.json"] = metadata.MetaFile(1)
	timestamp := metadata.Timestamp(expires)
	timestamp.Signed.Meta["snapshot.json"] = metadata.MetaFile(1)
	sign(root, keys)
	sign(targets, keys)
	sign(snapshot, keys)
	sign(timestamp, keys)
	write(out, "1.root.json", root)
	write(out, "1.targets.json", targets)
	write(out, "1.snapshot.json", snapshot)
	write(out, "timestamp.json", timestamp)
	// self-check with go-tuf
	must(root.VerifyDelegate(metadata.ROOT, root))
	must(root.VerifyDelegate(metadata.TIMESTAMP, timestamp))
}

func main() {
	out := os.Args[1]
	build(filepath.Join(out, "ml-dsa-65"), []crypto.Signer{mlKey(1)})
	build(filepath.Join(out, "ml-dsa-hybrid"), []crypto.Signer{edKey(2), mlKey(3)})
	bad := filepath.Join(out, "ml-dsa-hybrid-bad-sig")
	build(bad, []crypto.Signer{edKey(2), mlKey(3)})
	// alter one byte of the ML-DSA signature of timestamp.json; Ed25519 stays valid
	p := filepath.Join(bad, "metadata", "timestamp.json")
	var doc map[string]any
	data, _ := os.ReadFile(p)
	must(json.Unmarshal(data, &doc))
	for _, s := range doc["signatures"].([]any) {
		sig := s.(map[string]any)
		if len(sig["sig"].(string)) > 1000 { // the ML-DSA one (3309 bytes), Ed25519 is 64
			b := []byte(sig["sig"].(string))
			b[10] ^= 1
			if b[10] > 'f' || (b[10] > '9' && b[10] < 'a') {
				b[10] = '0'
			}
			sig["sig"] = string(b)
		}
	}
	data, _ = json.MarshalIndent(doc, "", " ")
	must(os.WriteFile(p, data, 0o644))
	fmt.Println("written to", out)
}
