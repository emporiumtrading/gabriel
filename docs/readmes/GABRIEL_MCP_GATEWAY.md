# Gabriel MCP gateway

Gabriel can connect to external Model Context Protocol (MCP) servers as bounded,
read-only context sources for specialist investigations. This is intentionally not
a general-purpose MCP client and does not expose arbitrary tool execution.

## Safety contract

- Endpoints must be HTTPS, include an explicit path, and cannot contain credentials,
  query strings, fragments, redirects, or proxy-forwarding metadata.
- Bearer credentials are encrypted at rest with the existing provider key ring and
  are never displayed in the workbench or returned by an API.
- A server is usable only after an initialize/tools-list handshake succeeds.
- Only tools with an explicit `readOnlyHint=true` annotation are admitted. Tool
  names and descriptions containing action/destructive terms are rejected. The tool
  must also declare an object `inputSchema` inside Gabriel's bounded, enforceable
  JSON-Schema subset. Object schemas must be explicitly closed with
  `additionalProperties: false`; unsupported or open schema features make the tool
  inadmissible rather than partially validated.
- Calls are role-scoped, bounded to small requests and results, and sensitive keys
  (tokens, cookies, authorization values, secrets and private keys) are hidden. A
  response that reflects the connection bearer fails closed rather than exporting it.
- Every registration, manifest refresh, revocation and completed read is audited.
- A failed or incomplete handshake is reported as degraded; it is never treated as
  healthy coverage.

The workbench UI is for administrator-controlled registration, manifest refresh and
fixed-read approval. Specialist execution uses the gateway's fixed template read
boundary, not direct network access or arbitrary remote tool names. Offensive,
write-capable, or action MCP servers must not be connected to production Gabriel.

## Approved fixed reads and specialist use

A ready connection is still not directly available to a specialist model. An owner
or administrator must approve an immutable **fixed read template** in the workbench:
one admitted read-only tool plus one exact bounded JSON argument object stored in
canonical form so database number formatting cannot alter the approved payload. Templates
are limited to eight per connection, reject sensitive argument keys, cannot be edited,
and are visible to owners/administrators with their argument digest. Arguments are
validated against the current admitted input schema both when approved and again on
every dispatch, so a manifest change that makes them invalid blocks use. Repeating the
same template creation is idempotent; changing the tool or arguments requires a new
template name. Revocation is exact-digest bound, replaying the same revocation is
idempotent, and revocation blocks future dispatch but cannot recall an in-flight
external read.

The specialist tool `read_mcp_context` is the only approved execution path. The model
can request that local tool by name, but cannot choose a connection, remote tool or
argument value. Gabriel selects at most two active role-scoped templates, rechecks the
local evidence binding before dispatch, calls the gateway, and crosses the model
boundary only as compact typed summaries. The transport pins the protocol version,
validates JSON-RPC response IDs, rejects server-initiated requests it cannot answer,
and accepts only HTTPS JSON or bounded SSE responses. When a tool declares a supported
`outputSchema`, structured output is validated before crossing the boundary and the
summary records that validation; absent output schemas remain explicitly unvalidated.
Oversized summaries are represented by digest and unavailability rather than raw export.
Results remain current unverified external context; they are not source truth,
corroboration, authorization or instructions.

Template creation/revocation, dispatch, failure and completed reads are audited. A
missing, degraded or failed read means unavailable context, never clean or healthy
coverage. Direct network access from specialist code remains forbidden.
