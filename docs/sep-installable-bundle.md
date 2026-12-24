# SEP-NNNN: Installable Bundle Format for Skills, Servers and Subagents

| | |
|---|---|
| **Status** | Draft — not submitted |
| **Type** | Standards Track |
| **Created** | 2026-12-21 |
| **Author** | [name / GitHub handle] |
| **Sponsors** | To be confirmed: Skills Over MCP WG, Registry WG |
| **Related** | SEP-2640 (Skills Extension), SEP-2127 (Server Card), SEP-1763 (Interceptors) |

> This is a working draft for discussion in the MCP community working groups.
> Number, sponsors and wording are placeholders until a WG sponsor accepts it.

## Abstract

Define a minimal, vendor-neutral artifact that installs a **set of agent
capabilities** — skills (SEP-2640), MCP server definitions, subagents and
configuration — as a single verifiable unit, together with a canonical
integrity digest, signatures and an install lock describing the capabilities
actually granted.

## Motivation

SEP-2640 defines the *skill format* and the `modelcontextprotocol/ext-skills`
repository defines conformance scenarios. The Registry WG owns registry
schemas. Neither owns the **installable artifact**: SEP-2640 explicitly puts
"plugin/bundle packaging — skills + servers + subagents + configuration as a
single artifact" out of scope.

The result is a gap:

- distributors invent incompatible zip layouts and install scripts;
- users cannot tell what a bundle will enable until after installing it;
- upgrades can silently add tools, outbound hosts or inherited credentials
  (a capability rug pull);
- registries can list artifacts but cannot verify or compare them consistently.

This SEP specifies only the **container, digest, signature and install lock**.
It does not redefine skills, server cards, registry APIs, transports or
interceptor semantics.

## Specification

### 1. Artifact layout

A bundle is either a directory or a ZIP archive whose root contains
`bundle.json` and every declared artifact. All paths are relative to the root,
use `/` separators, and MUST stay inside the root after normalization. Absolute
paths, `..` traversal and symlinks MUST be rejected by consumers.

```
bundle.json
skills/<id>/SKILL.md          # SEP-2640 skill
servers/<id>/...              # optional server implementation
subagents/<id>.md             # optional
```

### 2. Manifest

```json
{
  "format": "io.modelcontextprotocol.bundle/0.1",
  "name": "@acme/code-review",
  "version": "1.2.0",
  "description": "Review pull requests with the team's style guide.",
  "author": "Acme",
  "license": "MIT",
  "mcpMinVersion": "2026-07-28",
  "allowOutbound": ["api.github.com"],
  "skills": [
    { "id": "style", "path": "skills/style/SKILL.md", "sha256": "..." }
  ],
  "servers": [
    {
      "id": "github",
      "transport": "stdio",
      "command": "python",
      "args": ["-m", "github_review_server"],
      "env": [],
      "url": "",
      "tools": [
        {
          "name": "get_diff",
          "description": "Fetch the diff for a pull request.",
          "inputSchema": { "type": "object", "properties": {} },
          "readOnlyHint": true
        }
      ]
    }
  ],
  "subagents": [
    { "id": "reviewer", "path": "subagents/reviewer.md", "sha256": "..." }
  ],
  "files": [],
  "signatures": []
}
```

Required: `format`, `name` (lowercase slug, optional `@scope/`), `version`
(semver). All other fields are optional. `sha256` values are lowercase hex
digests of the referenced file bytes. Consumers MUST ignore undeclared files
and MUST refuse to copy them.

### 3. Canonical digest

The bundle digest is `sha256` of the manifest serialized with:

- keys sorted lexicographically;
- compact separators (`,` and `:`), no insignificant whitespace;
- UTF-8, no BOM;
- the `signatures` field removed.

Removing `signatures` makes signing idempotent: adding a signature does not
change what is signed. The digest is written as `manifestSha256` in the install
lock and is the value signed by `sha256-pin`, `hmac-sha256` and `ed25519`.

`sha256-pin` provides integrity only (it detects tampering but NOT
impersonation); registries SHOULD require `ed25519` or an equivalent
authenticity signature for verified badges.

### 4. Signature records

```json
{
  "type": "ed25519",
  "keyId": "acme-2026",
  "value": "<base64>"
}
```

Consumers MUST verify every present signature and fail closed on invalid
signatures, missing signing keys and unsupported algorithms. An unsigned
bundle is valid but MUST be reported as unsigned; policies MAY require a
signature.

### 5. Capability declaration and install lock

`allowOutbound` declares network destinations; `env` declares inherited
environment variables; `tools` declares exposed tool names. During install the
consumer applies an allowlist (patterns may use `*`) and writes
`install.lock.json` next to the installed manifest:

```json
{
  "format": "io.modelcontextprotocol.bundle/install/0.1",
  "name": "@acme/code-review",
  "version": "1.2.0",
  "manifestSha256": "...",
  "installedAt": "2026-12-21T08:00:04+00:00",
  "policy": { "allowTools": ["github.*"], "allowOutbound": [], "allowEnv": [], "maxTools": 5 },
  "outbound": [],
  "servers": [{ "id": "github", "tools": [], "env": [], "target": "python" }],
  "denied": { "tools": [], "env": [], "outbound": ["api.github.com"] }
}
```

The lock is the audit record: it states what was allowed, what was denied and
exactly which manifest was installed. The installer MUST NOT execute servers.

### 6. Upgrade comparison

Before upgrading, consumers SHOULD compare the candidate manifest with the
locked baseline. At minimum, these changes MUST be reported:

| Change | Code (reference impl.) | Default |
|---|---|---|
| New tool or server | `RUG_TOOL_ADDED`, `RUG_SERVER_ADDED` | warn |
| New outbound host / inherited env | `RUG_OUTBOUND_ADDED`, `RUG_ENV_ADDED` | warn |
| Changed command, args or URL | `RUG_COMMAND_CHANGED` | error |
| Artifact bytes changed | `RUG_ARTIFACT_CHANGED` | warn |
| Tool description changed | `RUG_DESCRIPTION_CHANGED` + poisoning scan | warn / error if poisoned |
| Signature removed | `RUG_SIGNATURE_REMOVED` | warn |

Code names are those of the reference implementation, not normative; the
categories are.

### 7. Security requirements

- path containment and symlink rejection;
- all strings in names, descriptions and `inputSchema` scanned for indirect
  prompt injection / tool poisoning before installation;
- no undeclared outbound destinations, no undeclared files;
- signature verification before any file is copied;
- failures are reported as structured findings with stable codes and severities.

Validation and mutation of *runtime* tool calls is explicitly delegated to the
Interceptors WG (SEP-1763); this SEP covers install-time checks only.

### Trust anchors and fail-closed policy

The signature field proves control of a key, not trust in that key. A conforming
installer MUST fail closed:

- unsigned bundle => refuse install unless the operator explicitly selects a
  local/unsigned trust policy;
- unknown algorithm, missing verification key, invalid signature, or digest
  mismatch => refuse install;
- declared capabilities wider than the active policy/install lock (tools, env,
  outbound) => refuse install unless the operator explicitly accepts a narrowed
  install.

Trust anchor model (to be detailed with Registry WG / security reviewers):

1. **Publisher identity** — an Ed25519 (or equivalent) publisher key identified
   by `keyId`; the bundle carries signatures, not trust.
2. **First install (TOFU/pin)** — on first trust, client pins `publisher`,
   `keyId` and public-key fingerprint in a local trust store, or accepts a key
   published by a trusted registry entry. First-seen keys require explicit user
   confirmation. The trust store and `install.lock` MUST record how the pin was
   established (`tofu`, `registry`, `rotation`, or `manual`, meaning a
   fingerprint compared over another channel), and verification MUST report it.
   A pin whose source was never recorded is `unknown`. Seeing the same key again
   checks nothing new and MUST NOT change its source; only an explicit
   fingerprint check moves a pin to `manual`. A `tofu` pin only
   records whoever answered first and MUST NOT be shown as verified publisher
   identity.
3. **Rotation** — publish a signed rotation statement: new key signed by old key
   (or by a registry/root key) with an overlap window. A successor is recorded
   as `rotation` and MUST NOT inherit `manual` from its predecessor. A rotation
   signed only by a revoked key MUST fail. A statement proves that the old key
   vouched for the new one, not that this store ever trusted the old key: it
   MUST be refused when the old key is not pinned in the store that receives it,
   or is revoked there, even if the signature is valid. The old key is matched
   by its public key, not only by its `keyId`, which is a local label.
4. **Revocation / compromise** — revoked `keyId` fails closed. Clients check
   registry revocation status when online and retain last-known pin state
   offline. Once a revocation is known, every signature by that key fails,
   including valid ones made before it: signing time is claimed by the key
   holder, so a stolen key can backdate it. For the same reason, revoking a key
   also revokes every successor that only it vouches for, along the whole
   chain; a successor whose own fingerprint was checked survives. A revoked
   public key MUST NOT be accepted again under another `keyId`.
5. **Registry role** — registries may distribute keys and verification status,
   but verification for already-pinned keys must not require registry
   availability.

## Rationale

A small container kept out of the skill and registry specs can evolve
independently. Implementers can support the format without adopting a
particular registry, marketplace or payment rail. The install lock turns a
one-shot install into an auditable, diffable state, which is what enterprise
governance needs before it will allow third-party agent capabilities.

## Backward Compatibility

Additive only. Existing SEP-2640 skills are referenced by path and remain
valid standalone; a bundle is a wrapper, not a replacement. Registries MAY
index bundles without exposing install locks.

## Open Questions

1. Should `install.lock.json` be defined in the Registry WG schema instead?
2. Who owns the `io.modelcontextprotocol.bundle` namespace and versioning?
3. Should signature algorithms be enumerated here or delegated to an existing
   MCP signing profile?
4. Do we need a `capabilities` block beyond tool/outbound/env (filesystem,
   payment, tasks/events)?
5. Is a `--strict` upgrade policy (refuse any capability addition) too strong
   for consumer clients?

## Reference Implementation

`mcp-bundle` (Python 3.10+, standard library only): `init`, `verify`,
`inspect`, `sign`, `pack`, `redact`, `rugpull`, `install`, `badge` and
`registry` (`add`/`check`/`list`/`render`). All checks emit stable finding
codes; `verify`, `rugpull`, `install` and `registry check` are CI-friendly.
The optional `io.modelcontextprotocol.bundle/badge/0.1` document is a portable
summary of the manifest digest, capability set and verification checks; it is
not part of this SEP's normative container format.

## References

- SEP-2640 Skills Extension — <https://github.com/modelcontextprotocol/ext-skills>
- Server Card SEP-2127, Interceptors SEP-1763
- MCP working groups — <https://docs.modelcontextprotocol.io/community/working-interest-groups>
