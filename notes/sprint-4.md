# Sprint 4 handoff

Implemented the optional Ollama selector and adversarial verification tests.
The selector returns a copy of the original validated plan only after the
proposal's exact procedure, package, and target version match. It binds the
finding and trusted evidence to that plan before any model request.

Requests use Ollama /api/chat, stream=false, and an exact-value JSON schema.
The prompt contains validated identifiers and versions. Arbitrary finding
text, credentials, shell tools, and executable instructions are excluded.
Both outer and nested JSON reject duplicate keys. Incomplete responses,
commands, tool calls, unknown keys, changed versions, malformed bodies, and
provider errors fail closed. External endpoints require default-verified
HTTPS. HTTP is limited to numeric loopback addresses or localhost. Redirects
and environment proxy discovery are disabled, response size is bounded to
128 KiB, and timeouts are configurable. Provider exception chains are hidden
so diagnostics cannot reproduce provider bodies or credential values.

No URL selects the deterministic approved procedure with no model call.
Enabling AI requires a running Ollama-compatible service and an explicitly
configured model. AI confirms a vendor-resolved procedure and cannot create
an unverified fix or expand execution permissions.

## Verification

- 14 standalone unittest tests pass, with only core model validation mocked
  during isolated branch testing. Integrated tests import real core models.
- Tests cover injection attempts, mismatched finding/evidence, arbitrary
  commands, wrong versions, unknown fields, duplicate JSON keys, tool calls,
  incomplete/malformed/oversized responses, secret-free errors, unsafe URL and
  header inputs, redirects, and timeout failures.
- A real local HTTP test exercises Ollama request/response transport against a
  controlled protocol endpoint. It makes no actual language-model inference.
- Ruff E4,E7,E9,F and git diff whitespace checks pass.

## Review and limitations

Reviewed endpoint connector journal replay prevention, root helper peer UID
checks, bounded local messages, root-owned helper config, and APT runtime
verification. Reviewed the controller server's per-target constant-time token
checks, bounded bodies, and target binding. No additional contract changes
were required in this sprint. Production model inference and live server
patching remain unverified pending the operator's configured services and a
controlled validation host.

Official protocol reference https://docs.ollama.com/api/chat
