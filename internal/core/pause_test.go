package core_test

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/garamsh/sluice/internal/core"
)

// A request already past the pause keeps its right to the value.
func TestWorkspace_BindsABindingWhosePauseAloneChanged(t *testing.T) {
	b := core.Binding{Placeholder: "p", Secret: core.SecretRef{Caller: "c", Name: "n"}, Value: "v"}
	paused := b
	paused.Paused = &core.Pause{Reason: "r"}
	w := core.Workspace{LLM: []core.Binding{paused}}
	assert.True(t, w.Binds(b))
	other := b
	other.Value = "w"
	assert.False(t, w.Binds(other), "control: another value is another binding")
}
