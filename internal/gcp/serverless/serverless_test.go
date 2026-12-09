package serverless

import (
	"strings"
	"testing"
)

// Env points every Google emulator variable at the address the container reaches pogi at.
func TestEnvUsesCallbackAddress(t *testing.T) {
	env := strings.Join(Env("172.17.0.1:5555", "p1"), " ")
	for _, want := range []string{"STORAGE_EMULATOR_HOST=http://172.17.0.1:5555", "PUBSUB_EMULATOR_HOST=172.17.0.1:5555", "GOOGLE_CLOUD_PROJECT=p1"} {
		if !strings.Contains(env, want) {
			t.Errorf("env lacks %s: %s", want, env)
		}
	}
}
