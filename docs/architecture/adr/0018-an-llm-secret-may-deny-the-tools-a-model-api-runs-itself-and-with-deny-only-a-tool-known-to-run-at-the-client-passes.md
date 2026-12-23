# ADR 0018: an llm secret may deny the tools a model API runs itself, and with deny only a tool known to run at the client passes

> Status: accepted
> Date: 2026-12-23

Append-only: once merged, the body below is not rewritten. A fact later found wrong is corrected in an appended note, not edited out; a revised decision is a new ADR that supersedes this one.

## Context

A workspace's egress policy says where its data may go. A model API that searches the web, fetches a page, calls an MCP server or runs a plugin or a tool with a model of its own carries the prompt, or part of it, elsewhere, from its own network and around that policy. Anthropic's API does so (`web_search`, `web_fetch`, `mcp_servers`), and so do OpenAI's and gateways of many models. The LLM listener read only the models a body names.

The fields and types below were read on 2026-12-23 from Anthropic's Messages API reference, betas included, and its tool reference; OpenAI's OpenAPI description; and OpenRouter's (version 1.0.0).

## Decision

1. **`llm.remoteTools` is `allow` or `deny`.** Absent is `allow`: every body goes on as before. The table's encoding and the seal's info hold it only when the secret states it, as [ADR 0017](0017-an-llm-secret-may-name-the-base-path-its-model-api-is-below-and-the-header-its-key-goes-in-which-the-seal-binds-only-when-stated.md) item 4 has it for its settings.
2. **With `deny`, a tool passes only when the client is known to run it.** That is a tool with no type, `custom` or `function`, and Anthropic's `bash`, `text_editor`, `computer`, `computer_toolset`, `browser_toolset`, `memory` and `wait`, each with a version date. Any other type is refused, so one added later is refused until it is known.
3. **The tools of a conversation are judged as those of `tools`.** A message can define a tool too: a `definition` (Anthropic's `tool_addition`) or a list `tools` (OpenAI's `additional_tools` and `tool_search_output`).
4. **With `deny`, top-level fields that have the upstream call, run or store something are refused:** `mcp_servers`, `plugins`, `container`, `thread`, `deferred_tools`, `web_search_options`, `background`, `store`, `conversation`, and `prompt` when it is an object, a stored prompt. One that is null, false or an empty list asks for nothing and passes.
5. **With `deny`, a file named by a URL is refused,** since the upstream fetches it: a source of type `url`, and an image, video, audio or file URL that is not a `data:` one.
6. **A refusal is 403 and names the top-level field, never its content.** A key read here that is held twice or in another case is refused with 400. The gateway changes no body. What a tool was called with, `input`, is the workspace's own JSON and is not judged.

## Consequences

- An ordinary Claude Code request passes: version 2.1.354 sends its tools with no type, its own tool search among them, whose `tool_reference` blocks pass.
- These client features stop working with `deny`:
  - Claude Code's web search, which sends a request of its own with `web_search_20250305`.
  - Web fetch, code execution, the advisor, the MCP connector, skills in a container and the server's tool search, where a client uses the model API's. An MCP server the client itself connects to keeps working, as its tools are the client's.
  - Images and documents by URL. By value they pass.
  - On OpenAI's Responses API, every built-in tool, `local_shell`, `shell` and `apply_patch` included, and an answer stored or run in the background on request.
- What still leaves the workspace with `deny`:
  - The prompt, to the model API, and through a gateway of many models to whichever provider serves the model; its `provider` and `route` fields are not judged.
  - What an allowed model name has the upstream do, such as a router's name or a suffix that adds a web search.
  - A file named by the ID the upstream gave it, and an earlier answer named by `previous_response_id`.
  - An answer OpenAI's Responses API stores when `store` is absent, its default.
  - Metadata such as `metadata`, `user` and `trace`, and what the model API's account is set to do on its side.
- A gateway from before this change refuses a whole table that holds the setting, so every gateway is updated before a secret states it.

## Signs the decision was wrong

- A client's ordinary requests are refused for a new tool type it runs itself, so the list of types follows each protocol release.
- An upstream reads a tool or a URL from a field this check does not read.

## Options considered

- **A list of the types refused.** A new server tool would pass until someone listed it.
- **Removing the tools from the body.** The model would answer a request the workspace did not send, and the workspace would not know why its search did not run.
- **`deny` as the default.** It would break the clients of every secret sealed before.
- **Judging `tools` alone.** A tool defined in a message, or a URL in one, would carry the prompt out as well.
