// Package console is the text UI. It only talks to session through its
// methods and events; it never touches sockets or crypto.
package console

import (
	"bufio"
	"fmt"
	"io"
	"strings"
	"sync"
	"unicode"

	"goponAlap/internal/session"
)

const help = `Commands:
  /help      show this help
  /fp        show your own fingerprint
  /sendkey   send your public key to the peer
  /yes       peer fingerprint matches (verify peer)
  /no        peer fingerprint does NOT match (discard peer key)
  /keyagree  start authenticated key agreement (you generate the AES-256 key)
  /status    show protocol state, encryption and peer fingerprint
  /quit      close the connection and exit
Anything else is sent as a chat message (encrypted once SECURE).
`

const (
	prompt     = "- "
	colorGreen = "\x1b[32m"
	colorRed   = "\x1b[31m"
	colorReset = "\x1b[0m"
)

type printer func(format string, a ...any)

func Run(s *session.Session, in io.Reader, out io.Writer) {
	var outMu sync.Mutex
	printf := func(format string, a ...any) {
		outMu.Lock()
		defer outMu.Unlock()
		fmt.Fprintf(out, format, a...)
	}

	color := enableColors()

	done := make(chan struct{})
	go func() {
		defer close(done)
		for ev := range s.Events() {
			printf("\r")
			printEvent(printf, ev, color)
			if _, last := ev.(session.Disconnected); !last {
				printf("%s", prompt)
			}
		}
	}()

	lines := make(chan string)
	go func() {
		sc := bufio.NewScanner(in)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()

	printf("%s", help)
	printf("%s", prompt)
	for {
		select {
		case <-done:
			return
		case line, ok := <-lines:
			if !ok || handleLine(s, line, printf) {
				s.Close()
				<-done
				return
			}
			printf("%s", prompt)
		}
	}
}

func handleLine(s *session.Session, line string, printf printer) bool {
	line = strings.TrimSpace(line)
	if line == "" {
		return false
	}
	if !strings.HasPrefix(line, "/") {
		if err := s.SendChat(line); err != nil {
			printf("!!! %v\n", err)
		}
		return false
	}

	switch cmd := strings.Fields(line)[0]; cmd {
	case "/help":
		printf("%s", help)
	case "/fp":
		printf("Your fingerprint:\n  %s\n", s.LocalFingerprint())
	case "/sendkey":
		if err := s.SendPublicKey(); err != nil {
			printf("!!! %v\n", err)
		} else {
			printf("public key sent\n")
		}
	case "/yes":
		if err := s.ConfirmPeer(true); err != nil {
			printf("!!! %v\n", err)
		}
	case "/no":
		if err := s.ConfirmPeer(false); err != nil {
			printf("!!! %v\n", err)
		} else {
			printf("peer key discarded\n")
		}
	case "/keyagree":
		if err := s.StartKeyAgreement(); err != nil {
			printf("!!! %v\n", err)
		} else {
			printf("KEY_INIT sent, waiting for the peer...\n")
		}
	case "/status":
		st := s.State()
		printf("state: %s\n", st)
		if st == session.Secure {
			printf("encryption: ON (AES-256-GCM)\n")
		} else {
			printf("encryption: OFF\n")
		}
		if fp, ok := s.PeerFingerprint(); ok {
			printf("peer fingerprint:\n  %s\n", fp)
		} else {
			printf("peer fingerprint: (none)\n")
		}
	case "/quit":
		return true
	default:
		printf("unknown command %s (type /help)\n", cmd)
	}
	return false
}

func printEvent(printf printer, ev session.Event, color bool) {
	paint := func(c, text string) string {
		if color {
			return c + text + colorReset
		}
		return text
	}
	switch e := ev.(type) {
	case session.ChatReceived:
		tag := "plain"
		if e.Encrypted {
			tag = "secure"
		}
		printf("%s\n", paint(colorGreen, fmt.Sprintf("peer [%s]: %s", tag, sanitize(e.Text))))
	case session.PeerKeyReceived:
		printf("\nPeer public-key fingerprint:\n  %s\n", e.Fingerprint)
		printf("Ask your peer to read their /fp aloud over a separate channel.\n")
		printf("Type /yes only if ALL 16 groups match, otherwise /no.\n\n")
	case session.VerifyStep:
		status := paint(colorGreen, "OK  ")
		if !e.OK {
			status = paint(colorRed, "FAIL")
		}
		printf("  [verify] %-22s %s  %s\n", e.Name, status, e.Detail)
	case session.StateChanged:
		printf("*** state: %s -> %s ***\n", e.From, e.To)
	case session.Warning:
		printf("%s\n", paint(colorRed, "!!! WARNING: "+sanitize(e.Msg)))
	case session.Disconnected:
		if e.Err != nil {
			printf("*** disconnected: %v ***\n", e.Err)
		} else {
			printf("*** disconnected ***\n")
		}
	}
}

// sanitize stops a malicious peer from injecting terminal control sequences.
func sanitize(s string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	return strings.Map(func(r rune) rune {
		if r == '\t' {
			return r
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			return '?'
		}
		return r
	}, s)
}
