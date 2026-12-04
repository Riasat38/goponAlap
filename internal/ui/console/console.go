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
  /keyagree  start key agreement (Phase 4)
  /status    show protocol state and peer fingerprint
  /quit      close the connection and exit
Anything else is sent as a chat message.
`

type printer func(format string, a ...any)

// Run drives the console until the user quits or the peer disconnects.
func Run(s *session.Session, in io.Reader, out io.Writer) {
	var outMu sync.Mutex // two goroutines print; keep lines whole
	printf := func(format string, a ...any) {
		outMu.Lock()
		defer outMu.Unlock()
		fmt.Fprintf(out, format, a...)
	}

	// Goroutine 1: print every event the session emits.
	done := make(chan struct{})
	go func() {
		defer close(done)
		for ev := range s.Events() {
			printEvent(printf, ev)
		}
	}()

	// Goroutine 2: read stdin lines (a blocking read can't be interrupted,
	// so it runs separately and we select on it).
	lines := make(chan string)
	go func() {
		sc := bufio.NewScanner(in)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()

	printf("%s", help)
	for {
		select {
		case <-done: // peer disconnected
			return
		case line, ok := <-lines:
			if !ok || handleLine(s, line, printf) { // stdin closed or /quit
				s.Close()
				<-done // wait until "disconnected" is printed
				return
			}
		}
	}
}

// handleLine runs one command or sends chat. Returns true to quit.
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
		}
	case "/status":
		printf("state: %s\n", s.State())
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

func printEvent(printf printer, ev session.Event) {
	switch e := ev.(type) {
	case session.ChatReceived:
		tag := "plain"
		if e.Encrypted {
			tag = "secure"
		}
		printf("peer [%s]: %s\n", tag, sanitize(e.Text))
	case session.PeerKeyReceived:
		printf("\nPeer public-key fingerprint:\n  %s\n", e.Fingerprint)
		printf("Ask your peer to read their /fp aloud over a separate channel.\n")
		printf("Type /yes only if ALL 16 groups match, otherwise /no.\n\n")
	case session.StateChanged:
		printf("*** state: %s -> %s ***\n", e.From, e.To)
	case session.Warning:
		printf("!!! WARNING: %s\n", sanitize(e.Msg))
	case session.Disconnected:
		if e.Err != nil {
			printf("*** disconnected: %v ***\n", e.Err)
		} else {
			printf("*** disconnected ***\n")
		}
	}
}

// sanitize stops a malicious peer from injecting terminal control
// sequences (e.g. ESC codes that fake a "*** state: SECURE ***" line,
// clear the screen, or reverse text with Unicode bidi overrides).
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
