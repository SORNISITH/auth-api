package notify

import (
	"context"
	"net"
	"net/textproto"
	"strings"
	"testing"
)

func TestSMTPFromWithName(t *testing.T) {
	for from, header := range map[string]string{
		"no-reply@example.com":             "From: <no-reply@example.com>",
		"My App <no-reply@example.com>":    `From: "My App" <no-reply@example.com>`,
		`"NZ, App" <no-reply@example.com>`: `From: "NZ, App" <no-reply@example.com>`,
	} {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		var envelope string
		var body []string
		done := make(chan struct{})
		go func() {
			defer close(done)
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			server := textproto.NewConn(conn)
			defer server.Close()
			_ = server.PrintfLine("220 fake")
			for {
				line, err := server.ReadLine()
				if err != nil {
					return
				}
				switch {
				case line == "DATA":
					_ = server.PrintfLine("354 go")
					body, _ = server.ReadDotLines()
				case line == "QUIT":
					_ = server.PrintfLine("221 bye")
					return
				case strings.HasPrefix(line, "MAIL FROM:"):
					envelope = line
				}
				_ = server.PrintfLine("250 ok")
			}
		}()
		port := listener.Addr().(*net.TCPAddr).Port
		if err := NewSMTP(SMTPConfig{Host: "127.0.0.1", Port: port, From: from}).SendPasswordReset(context.Background(), testMessage()); err != nil {
			t.Fatalf("%s: %v", from, err)
		}
		<-done
		if envelope != "MAIL FROM:<no-reply@example.com>" || len(body) == 0 || body[0] != header {
			t.Errorf("%s: envelope %q, header %q", from, envelope, body[:min(1, len(body))])
		}
	}
}
