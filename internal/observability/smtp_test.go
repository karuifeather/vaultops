package observability

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vaultops.local/foundation/internal/deployment"
)

func TestSendSMTPMailAndEventsLimit(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	done := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		w := bufio.NewWriter(conn)
		r := bufio.NewReader(conn)
		writeLine := func(s string) {
			_, _ = w.WriteString(s + "\r\n")
			_ = w.Flush()
		}
		writeLine("220 localhost ESMTP")
		var dataBuf strings.Builder
		inData := false
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				break
			}
			trim := strings.TrimRight(line, "\r\n")
			if inData {
				if trim == "." {
					inData = false
					writeLine("250 OK")
					continue
				}
				dataBuf.WriteString(trim + "\n")
				continue
			}
			upper := strings.ToUpper(trim)
			switch {
			case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
				writeLine("250 localhost")
			case strings.HasPrefix(upper, "MAIL FROM"), strings.HasPrefix(upper, "RCPT TO"):
				writeLine("250 OK")
			case upper == "DATA":
				inData = true
				writeLine("354 End data with <CR><LF>.<CR><LF>")
			case upper == "QUIT":
				writeLine("221 Bye")
				done <- dataBuf.String()
				return
			default:
				writeLine("250 OK")
			}
		}
	}()

	err = sendSMTPMail(ln.Addr().String(), nil, "v@example.test", []string{"o@example.test"}, []byte("Subject: test\r\n\r\nhello\r\n"), false, "localhost")
	if err != nil {
		t.Fatalf("sendSMTPMail failed: %v", err)
	}
	got := <-done
	if !strings.Contains(got, "hello") {
		t.Fatalf("unexpected SMTP payload: %q", got)
	}

	// Verify truncation and ReadEvents limit.
	if len(RedactSingleLine(strings.Repeat("x", 800))) != 512 {
		t.Fatal("RedactSingleLine did not bound output to 512 bytes")
	}
	root := filepath.Join(t.TempDir(), "root")
	if err := deployment.PrepareRoot(root); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		if err := RecordEvent(root, Event{
			Timestamp: time.Date(2026, 12, 1, 12, i, 0, 0, time.UTC),
			Severity:  SeverityInfo, Category: "test", Summary: fmt.Sprintf("ev-%d", i),
		}); err != nil {
			t.Fatal(err)
		}
	}
	ev, err := ReadEvents(root, 2)
	if err != nil || len(ev) != 2 || ev[0].Summary != "ev-2" || ev[1].Summary != "ev-3" {
		t.Fatalf("ReadEvents limit=2 returned %+v, %v", ev, err)
	}
	_ = os.RemoveAll(root)
}
