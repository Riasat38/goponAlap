//go:build !windows

package console

// Linux/macOS terminals support ANSI colors natively.
func enableColors() bool { return true }
