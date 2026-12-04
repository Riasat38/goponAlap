// Command chat is the goponAlap console client.
package main

import (
	"bufio"
	"crypto/ed25519"
	"flag"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"goponAlap/internal/identity"
	"goponAlap/internal/session"
	"goponAlap/internal/ui/console"
)

func main() {
	idPath := flag.String("id", "identity.pem", "path to the identity key file")
	port := flag.String("port", "9000", "TCP port to listen on / connect to")
	flag.Parse()

	if p, err := strconv.Atoi(*port); err != nil || p < 1 || p > 65535 {
		fatal("invalid port %q", *port)
	}

	// Phase 0: identity
	priv, created, err := identity.LoadOrCreate(*idPath)
	if err != nil {
		fatal("%v", err)
	}
	if created {
		fmt.Printf("Generated new identity key (%s)\n", *idPath)
	} else {
		fmt.Printf("Loaded identity key (%s)\n", *idPath)
	}
	fp, err := identity.Fingerprint(priv.Public().(ed25519.PublicKey))
	if err != nil {
		fatal("%v", err)
	}
	fmt.Printf("Your fingerprint:\n  %s\n\n", identity.FormatFingerprint(fp))

	// ONE buffered reader for stdin, shared with the console, so no
	// typed-ahead input is lost between the IP prompt and the chat.
	stdin := bufio.NewReader(os.Stdin)
	fmt.Print("Peer IP (leave empty to wait for a connection): ")
	line, _ := stdin.ReadString('\n')
	ip := strings.TrimSpace(line)

	// Phase 1: connection
	var conn net.Conn
	if ip == "" {
		conn, err = listenOnce(*port)
	} else {
		conn, err = net.DialTimeout("tcp", net.JoinHostPort(ip, *port), 10*time.Second)
	}
	if err != nil {
		fatal("connection failed: %v", err)
	}
	fmt.Printf("connected to %s\n\n", conn.RemoteAddr())

	s, err := session.New(conn, priv)
	if err != nil {
		conn.Close()
		fatal("%v", err)
	}
	go s.Run()
	console.Run(s, stdin, os.Stdout)
}

// listenOnce waits for exactly one peer, then stops listening.
func listenOnce(port string) (net.Conn, error) {
	ln, err := net.Listen("tcp", ":"+port)
	if err != nil {
		return nil, err
	}
	defer ln.Close()

	fmt.Printf("Listening on port %s. Tell your peer one of these IPs:\n", port)
	for _, ip := range localIPv4s() {
		fmt.Printf("  %s\n", ip)
	}
	fmt.Println("Waiting for a connection...")
	return ln.Accept()
}

func localIPv4s() []string {
	var out []string
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return out
	}
	for _, a := range addrs {
		ipnet, ok := a.(*net.IPNet)
		if !ok || ipnet.IP.IsLoopback() || ipnet.IP.IsLinkLocalUnicast() || ipnet.IP.To4() == nil {
			continue
		}
		out = append(out, ipnet.IP.String())
	}
	return out
}

func fatal(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "error: "+format+"\n", a...)
	os.Exit(1)
}
