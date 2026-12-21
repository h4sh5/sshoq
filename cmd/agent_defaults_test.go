package cmd

import (
	"errors"
	"testing"

	ssh3 "github.com/h4sh5/sshoq"
	"golang.org/x/crypto/ssh/agent"
)

type stubAgentLister struct {
	keys []*agent.Key
	err  error
}

func (s *stubAgentLister) List() ([]*agent.Key, error) { return s.keys, s.err }

// The default identities of sshoq must include the agent's keys, so that a
// Secure Enclave or TPM key loaded with ssh-add is offered without having to
// name it with -pubkey-for-agent.
func TestAppendAgentAuthMethods(t *testing.T) {
	if got := appendAgentAuthMethods(nil, nil); got != nil {
		t.Error("no agent: the identity list must stay as it is")
	}

	keys := []*agent.Key{
		{Format: "sk-ecdsa-sha2-nistp256@openssh.com", Blob: []byte{1}},
		{Format: "ssh-ed25519", Blob: []byte{2}},
	}
	got := appendAgentAuthMethods(nil, &stubAgentLister{keys: keys})
	if len(got) != 2 {
		t.Fatalf("%d identities offered, want one per agent key", len(got))
	}
	for i, method := range got {
		if _, ok := method.(*ssh3.AgentAuthMethod); !ok {
			t.Errorf("identity %d is a %T, want *ssh3.AgentAuthMethod", i, method)
		}
	}

	// an agent socket that died must not sink the login attempt: the
	// file-based defaults stay, the agent contributes nothing
	kept := appendAgentAuthMethods([]interface{}{"existing"}, &stubAgentLister{err: errors.New("socket gone")})
	if len(kept) != 1 {
		t.Errorf("a failing agent changed the identity list: %v", kept)
	}
}
