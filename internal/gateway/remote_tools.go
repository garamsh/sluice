package gateway

import (
	"bytes"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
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

// maxContentDepth bounds how deep a conversation's content nests.
const maxContentDepth = 100

// remoteToolIn returns the top-level field of a request's JSON body, one JSON object, that asks the
// upstream to run something itself, or "" for a body whose every tool the client runs. A key read
// here that an object holds twice or in another case is errAmbiguous.
func remoteToolIn(body []byte) (string, error) {
	o, err := objectOf(body, slices.Concat(remoteFields, contentFields, []string{"tools", "prompt"})...)
	if err != nil {
		return "", err
	}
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
			if remote, err := remoteContent(json.NewDecoder(bytes.NewReader(v)), 0); err != nil || remote {
				return f, err
			}
		}
	}
	return "", nil
}

// asksNothing reports whether v is null, false or an empty list.
func asksNothing(v json.RawMessage) bool {
	var l []json.RawMessage
	return string(v) == "null" || string(v) == "false" || json.Unmarshal(v, &l) == nil && len(l) == 0
}

// remoteTools reports whether v, a list of tools, holds one the client does not run, or is no list.
func remoteTools(v json.RawMessage) (bool, error) {
	if string(v) == "null" {
		return false, nil
	}
	var tools []json.RawMessage
	if json.Unmarshal(v, &tools) != nil {
		return true, nil
	}
	for _, t := range tools {
		if remote, err := remoteTool(t); err != nil || remote {
			return remote, err
		}
	}
	return false, nil
}

// remoteTool reports whether t is a tool the client does not run: any but a custom or function tool,
// which states no type or its own, and one clientTool matches, so a type that is not known is
// taken for the upstream's.
func remoteTool(t json.RawMessage) (bool, error) {
	o, err := objectOf(t, "type")
	if err != nil {
		return false, err
	}
	v, stated := o["type"]
	if o != nil && (!stated || string(v) == "null") {
		return false, nil
	}
	typ, ok := stringOf(v)
	return !ok || typ != "custom" && typ != "function" && !clientTool.MatchString(typ), nil
}

// remoteContent reads the next value of dec, a conversation or a part of it, and reports whether it
// defines a tool the client does not run or names a URL the upstream fetches. A tool is defined by
// value in "definition" or in a list "tools". What a tool was called with, "input", is the
// workspace's own JSON and is not read.
func remoteContent(dec *json.Decoder, depth int) (bool, error) {
	t, err := dec.Token()
	if err != nil {
		return true, nil
	}
	if depth > maxContentDepth {
		return true, nil
	}
	switch t {
	case json.Delim('['):
		for dec.More() {
			if remote, err := remoteContent(dec, depth+1); err != nil || remote {
				return remote, err
			}
		}
	case json.Delim('{'):
		return remoteBlock(dec, depth)
	default:
		return false, nil
	}
	_, err = dec.Token()
	return err != nil, nil
}

// blockKeys are the keys remoteBlock reads.
var blockKeys = []string{"type", "url", "definition", "tools", "image_url", "video_url", "audio_url", "file_url", "file_data"}

// remoteBlock is remoteContent for an object whose opening brace dec has read.
func remoteBlock(dec *json.Decoder, depth int) (bool, error) {
	seen := map[string]bool{}
	var typ, url string
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return true, nil
		}
		key, _ := t.(string)
		if seen[key] || foldsTo(key, blockKeys) {
			return false, errAmbiguous
		}
		seen[key] = true
		if key != "input" && !slices.Contains(blockKeys, key) {
			if remote, err := remoteContent(dec, depth+1); err != nil || remote {
				return remote, err
			}
			continue
		}
		var v json.RawMessage
		if dec.Decode(&v) != nil {
			return true, nil
		}
		remote := false
		switch key {
		case "input":
		case "type":
			typ, _ = stringOf(v)
		case "url":
			url, _ = stringOf(v)
		case "definition":
			remote, err = remoteTool(v)
		case "tools":
			remote, err = remoteTools(v)
		default:
			remote, err = remoteURL(v)
		}
		if err != nil || remote {
			return remote, err
		}
	}
	_, err := dec.Token()
	return err != nil || typ == "url" && url != "", nil
}

// remoteURL reports whether v, the string of a file or the object that holds it at "url", is a URL
// the upstream fetches, and not the file's own bytes, in a data URL or base64.
func remoteURL(v json.RawMessage) (bool, error) {
	if v[0] == '{' {
		o, err := objectOf(v, "url")
		if err != nil {
			return false, err
		}
		v = o["url"]
	}
	s, _ := stringOf(v)
	return strings.Contains(s, ":") && !strings.HasPrefix(s, "data:"), nil
}
