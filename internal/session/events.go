package session

// Event is anything the session reports to the UI. The UI reads events
// from Session.Events(); the session itself never prints anything.
type Event interface{ isEvent() }

// ChatReceived: a chat message arrived from the peer.
type ChatReceived struct {
	Text      string
	Encrypted bool
}

// PeerKeyReceived: the peer's public key arrived; the user must verify Fingerprint.
type PeerKeyReceived struct{ Fingerprint string }

// StateChanged: the protocol state moved From -> To.
type StateChanged struct{ From, To State }

// Warning: something was rejected or went wrong (shown to the user).
type Warning struct{ Msg string }

// Disconnected: the connection ended. Err == nil means a clean close.
// It is always the LAST event; the channel is closed right after it.
type Disconnected struct{ Err error }

// Phase 4 adds: type VerifyStep struct{ Name string; OK bool; Detail string }
// VerifyStep: one check of the key-agreement verification (A1-A4 / B0-B4).
type VerifyStep struct {
	Name   string
	OK     bool
	Detail string
}

func (ChatReceived) isEvent()    {}
func (PeerKeyReceived) isEvent() {}
func (StateChanged) isEvent()    {}
func (Warning) isEvent()         {}
func (Disconnected) isEvent()    {}
func (VerifyStep) isEvent()      {}
