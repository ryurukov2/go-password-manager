package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func readAll(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	for _, f := range []string{saltFile, verifierFile, entriesFile} {
		b, err := os.ReadFile(filepath.Join(dir, f))
		if err == nil {
			out[f] = b
		}
	}
	return out
}

func TestWrongPasswordLeavesFilesUntouched(t *testing.T) {
	v := newTestVault(t)
	if _, err := v.Put("site", "me", "pw"); err != nil {
		t.Fatal(err)
	}
	before := readAll(t, v.Dir)
	w := &Vault{Dir: v.Dir}
	if err := w.Unlock("nope"); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("got %v", err)
	}
	if w.key != nil {
		t.Error("key kept after failed unlock")
	}
	after := readAll(t, v.Dir)
	for f, b := range before {
		if !bytes.Equal(b, after[f]) {
			t.Errorf("%s changed after wrong password", f)
		}
	}
}

// tamperEntry rewrites the stored password field of the first entry.
func tamperEntry(t *testing.T, v *Vault, mutate func([]byte) []byte) {
	t.Helper()
	var entries []Entry
	raw, _ := os.ReadFile(v.path(entriesFile))
	if err := json.Unmarshal(raw, &entries); err != nil {
		t.Fatal(err)
	}
	b, _ := hex.DecodeString(entries[0].Password)
	entries[0].Password = hex.EncodeToString(mutate(b))
	data, _ := json.Marshal(entries)
	if err := os.WriteFile(v.path(entriesFile), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestTamperedCiphertextFails(t *testing.T) {
	flip := func(i func(n int) int) func([]byte) []byte {
		return func(b []byte) []byte { b[i(len(b))] ^= 0x01; return b }
	}
	cases := map[string]func([]byte) []byte{
		"nonce":      flip(func(int) int { return 0 }),
		"ciphertext": flip(func(int) int { return 12 }),
		"tag":        flip(func(n int) int { return n - 1 }),
		"truncated":  func(b []byte) []byte { return b[:5] },
		"tag cut":    func(b []byte) []byte { return b[:len(b)-4] },
		"empty":      func([]byte) []byte { return nil },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			v := newTestVault(t)
			if _, err := v.Put("site", "me", "secret-pw"); err != nil {
				t.Fatal(err)
			}
			tamperEntry(t, v, mutate)
			got, err := v.Get("site")
			if err == nil {
				t.Fatalf("expected error, got %+v", got)
			}
			if errors.Is(err, ErrNotFound) || strings.Contains(err.Error(), "secret-pw") {
				t.Errorf("unclear error: %v", err)
			}
		})
	}
	v := newTestVault(t)
	v.Put("site", "me", "pw")
	raw, _ := os.ReadFile(v.path(entriesFile))
	os.WriteFile(v.path(entriesFile), bytes.Replace(raw, []byte(`"password": "`), []byte(`"password": "zz`), 1), 0o600)
	if _, err := v.Get("site"); err == nil || !strings.Contains(err.Error(), "decode") {
		t.Errorf("non-hex ciphertext: got %v", err)
	}
}

func TestCorruptVaultFile(t *testing.T) {
	for name, content := range map[string]string{
		"truncated": `[{"service":"site","username":"ab`,
		"garbage":   "\x00\xff not json",
		"object":    `{"service":"site"}`,
	} {
		t.Run(name, func(t *testing.T) {
			v := newTestVault(t)
			os.WriteFile(v.path(entriesFile), []byte(content), 0o600)
			if _, err := v.Get("site"); err == nil || errors.Is(err, ErrNotFound) {
				t.Errorf("Get: got %v", err)
			}
			if _, err := v.Put("x", "y", "z"); err == nil {
				t.Error("Put over corrupt file should fail")
			}
			if b, _ := os.ReadFile(v.path(entriesFile)); string(b) != content {
				t.Error("corrupt file was overwritten")
			}
		})
	}
}

func TestSaltAndVerifierFiles(t *testing.T) {
	cases := map[string]func(dir string){
		"salt missing":     func(d string) { os.Remove(filepath.Join(d, saltFile)) },
		"verifier missing": func(d string) { os.Remove(filepath.Join(d, verifierFile)) },
		"salt short":       func(d string) { os.WriteFile(filepath.Join(d, saltFile), []byte("abcd"), 0o600) },
		"salt empty":       func(d string) { os.WriteFile(filepath.Join(d, saltFile), nil, 0o600) },
		"salt not hex": func(d string) {
			os.WriteFile(filepath.Join(d, saltFile), []byte(strings.Repeat("zz", saltSize)), 0o600)
		},
		"verifier short": func(d string) { os.WriteFile(filepath.Join(d, verifierFile), []byte("abcd"), 0o600) },
		"verifier empty": func(d string) { os.WriteFile(filepath.Join(d, verifierFile), nil, 0o600) },
	}
	for name, breakIt := range cases {
		t.Run(name, func(t *testing.T) {
			v := newTestVault(t)
			breakIt(v.Dir)
			err := (&Vault{Dir: v.Dir}).Unlock("correct horse")
			if err == nil {
				t.Fatal("expected error")
			}
			if errors.Is(err, ErrWrongPassword) {
				t.Errorf("damaged file reported as wrong password: %v", err)
			}
		})
	}
}

func TestRepeatedRoundTrips(t *testing.T) {
	v := newTestVault(t)
	for i := 0; i < 20; i++ {
		if _, err := v.Put(fmt.Sprintf("svc%d", i%5), fmt.Sprintf("u%d", i), fmt.Sprintf("p%d", i)); err != nil {
			t.Fatal(err)
		}
		w := &Vault{Dir: v.Dir}
		if err := w.Unlock("correct horse"); err != nil {
			t.Fatal(err)
		}
		got, err := w.Get(fmt.Sprintf("svc%d", i%5))
		if err != nil || got[len(got)-1].Password != fmt.Sprintf("p%d", i) {
			t.Fatalf("round %d: %+v %v", i, got, err)
		}
	}
	_, counts, err := v.Services()
	if err != nil || len(counts) != 5 || counts["svc0"] != 4 {
		t.Errorf("counts %v, %v", counts, err)
	}
}

func TestConcurrentReads(t *testing.T) {
	v := newTestVault(t)
	v.Put("site", "me", "pw")
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if got, err := v.Get("site"); err != nil || got[0].Password != "pw" {
					t.Errorf("got %+v %v", got, err)
					return
				}
			}
		}()
	}
	wg.Wait()
}

func TestPermissionsAfterOverwrite(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no unix permissions")
	}
	v := newTestVault(t)
	os.Chmod(v.path(saltFile), 0o644)
	os.WriteFile(v.path(entriesFile), []byte("[]"), 0o644)
	os.Chmod(v.path(entriesFile), 0o644)
	if _, err := v.Put("a", "b", "c"); err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(v.path(entriesFile))
	if info.Mode().Perm() != 0o600 {
		t.Errorf("entries mode %v after save", info.Mode().Perm())
	}
}
