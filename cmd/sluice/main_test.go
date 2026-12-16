package main

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPort_TakesATCPPortAndRefusesZeroAndAboveIt(t *testing.T) {
	p, err := port("llm-port", 18090)
	require.NoError(t, err)
	assert.EqualValues(t, 18090, p)
	p, err = port("proxy-port", 65535)
	require.NoError(t, err)
	assert.EqualValues(t, 65535, p, "the highest port is a port")

	for _, bad := range []uint{0, 65536, 1 << 20} {
		_, err := port("proxy-port", bad)
		assert.ErrorContains(t, err, "--proxy-port", "%d is no TCP port", bad)
	}
}
