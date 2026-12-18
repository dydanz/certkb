// SPDX-License-Identifier: AGPL-3.0-or-later

package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestChainAndTamper(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.jsonl")
	l, err := Open(p, "redacted")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := l.Log(Record{Principal: "alice", Tool: "kb_search", Served: []string{"pb:x#0"}}, "host 10.1.2.3 password=hunter22"); err != nil {
			t.Fatal(err)
		}
	}
	l.Close()
	// reopen continues the chain
	l, _ = Open(p, "redacted")
	l.Log(Record{Principal: "bob", Tool: "kb_get"}, "")
	l.Close()
	n, bad, err := Verify(p)
	if err != nil || n != 4 || bad != 0 {
		t.Fatalf("verify: n=%d bad=%d err=%v", n, bad, err)
	}
	raw, _ := os.ReadFile(p)
	if strings.Contains(string(raw), "10.1.2.3") || strings.Contains(string(raw), "hunter22") {
		t.Fatal("query not redacted in audit log")
	}
	// delete the second line
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	os.WriteFile(p, []byte(strings.Join(append(lines[:1:1], lines[2:]...), "\n")+"\n"), 0o600)
	if _, bad, err := Verify(p); err == nil || bad != 2 {
		t.Fatalf("tampering not detected: bad=%d err=%v", bad, err)
	}
}
