package gateway

import (
	"bytes"
	"regexp"
	"slices"
)

// remoteFields are the top-level fields of the two protocols, and of the gateways of many models
// that speak them, that have the upstream call, run or store something: MCP servers, plugins, a
// code container, a search, a router's own tool search, and a conversation or an answer it holds
// (sluice ADR 0018).
var remoteFields = []string{"mcp_servers", "plugins", "container", "thread", "deferred_tools", "web_search_options",
	"background", "store", "conversation"}

// contentFields are the top-level fields that hold the conversation, whose blocks can define a tool
// or name a URL the upstream fetches.
var contentFields = []string{"messages", "system", "input"}

// clientTool matches the types of the tools a protocol defines and its client runs, in any version:
// the ones Anthropic's tool reference lists as run by the client.
var clientTool = regexp.MustCompile(`^(bash|text_editor|computer|computer_toolset|browser_toolset|memory|wait)_[0-9]{8}$`)

const (
	// maxContentDepth bounds how deep a conversation's content nests.
	maxContentDepth = 100
	// maxTools bounds a list of tools: as many as Anthropic's tool search takes.
	maxTools = 10_000
)

// toolFields are the top-level fields remoteToolIn reads.
var toolFields = slices.Concat(remoteFields, contentFields, []string{"tools", "prompt"})

// remoteToolIn returns the top-level field, of those of a request's body o holds, that asks the
// upstream to run something itself, or "" for a body whose every tool the client runs. A key read
// here that an object holds twice or in another case is errAmbiguous.
func remoteToolIn(o map[string][]byte) (string, error) {
	for _, f := range remoteFields {
		if v, ok := o[f]; ok && !asksNothing(v) {
			return f, nil
		}
	}
	// A completion's prompt is text; a stored prompt, which can hold tools, is named by an object.
	if v := o["prompt"]; len(v) != 0 && v[0] == '{' {
		return "prompt", nil
	}
	if v, ok := o["tools"]; ok {
		if remote, err := remoteTools(v); err != nil || remote {
			return "tools", err
		}
	}
	for _, f := range contentFields {
		if v, ok := o[f]; ok {
			if remote, err := remoteContent(&cursor{b: v}, 0); err != nil || remote {
				return f, err
			}
		}
	}
	return "", nil
}

// asksNothing reports whether v is null, false or an empty list.
func asksNothing(v []byte) bool {
	c := &cursor{b: v}
	return string(v) == "null" || string(v) == "false" || c.next() == '[' && !c.more(']')
}

// remoteTools reports whether v, a list of tools, holds one the client does not run, or is no list.
// It reads no further than the first such tool, and a list above maxTools is errTooMany.
func remoteTools(v []byte) (bool, error) {
	if string(v) == "null" {
		return false, nil
	}
	c := &cursor{b: v}
	if c.next() != '[' {
		return true, nil
	}
	for n := 0; c.more(']'); n++ {
		if n == maxTools {
			return false, errTooMany
		}
		if remote, err := remoteTool(c.value()); err != nil || remote {
			return remote, err
		}
	}
	return false, nil
}

// remoteTool reports whether t is a tool the client does not run: any but a custom or function tool,
// which states no type or its own, and one clientTool matches, so a type that is not known is
// taken for the upstream's.
func remoteTool(t []byte) (bool, error) {
	o, err := fieldsOf(t, "type")
	if err != nil {
		return false, err
	}
	v, stated := o["type"]
	if o != nil && (!stated || string(v) == "null") {
		return false, nil
	}
	typ, ok := textOf(v)
	return !ok || string(typ) != "custom" && string(typ) != "function" && !clientTool.Match(typ), nil
}

// remoteContent reads the value c is at, a conversation or a part of it, and reports whether it
// defines a tool the client does not run or names a URL the upstream fetches. A tool is defined by
// value in "definition" or in a list "tools". What a tool was called with, "input", is the
// workspace's own JSON and is not read.
func remoteContent(c *cursor, depth int) (bool, error) {
	if depth > maxContentDepth {
		return true, nil
	}
	switch c.next() {
	case '[':
		for c.more(']') {
			if remote, err := remoteContent(c, depth+1); err != nil || remote {
				return remote, err
			}
		}
	case '{':
		return remoteBlock(c, depth)
	default:
		c.value()
	}
	return false, nil
}

// blockKeys are the keys remoteBlock reads.
var blockKeys = []string{"type", "url", "definition", "tools", "image_url", "video_url", "audio_url", "file_url", "file_data"}

// remoteBlock is remoteContent for an object.
func remoteBlock(c *cursor, depth int) (bool, error) {
	var typ, url []byte
	for m := c.object(); ; {
		key, ok, err := m.next(blockKeys)
		if err != nil {
			return false, err
		}
		if !ok {
			return string(typ) == "url" && len(url) != 0, nil
		}
		remote := false
		switch string(key) {
		case "input":
			c.value()
		case "type":
			typ, _ = textOf(c.value())
		case "url":
			url, _ = textOf(c.value())
		case "definition":
			remote, err = remoteTool(c.value())
		case "tools":
			remote, err = remoteTools(c.value())
		case "image_url", "video_url", "audio_url", "file_url", "file_data":
			remote, err = remoteURL(c.value())
		default:
			remote, err = remoteContent(c, depth+1)
		}
		if err != nil || remote {
			return remote, err
		}
	}
}

// remoteURL reports whether v, the string of a file or the object that holds it at "url", is a URL
// the upstream fetches, and not the file's own bytes, in a data URL or base64.
func remoteURL(v []byte) (bool, error) {
	if v[0] == '{' {
		o, err := fieldsOf(v, "url")
		if err != nil {
			return false, err
		}
		v = o["url"]
	}
	s, _ := textOf(v)
	return bytes.IndexByte(s, ':') >= 0 && !bytes.HasPrefix(s, []byte("data:")), nil
}
