# PTS Console — Authorized-Scope Security Assessment Workbench

[中文](README.md) | [English](README.en.md)

Portable Windows application: copy the whole folder and run — no installation required.

**Positioning**: unify existing toolchains (nmap / xray / wafw00f / hashcat / cloud storage enumeration / OSINT) under a single human-supervised orchestration layer. Every action is denied by default and runs only within the scope covered by a signed authorization scope file.

---

## ⚠️ Prerequisites (please read this first)

- This project is an AI-assisted **authorized security assessment / red-blue exercise orchestration layer**, not a "one-click hacking tool".
- It must be used under lawful authorization: assess only systems you own or have written authorization to assess.
- This project contains no exploit code, no automated 0day verification, no social-engineering automation, and builds no automated execution path without human confirmation.
- Deny by default: any target or action not explicitly allowed in the scope file is never executed.

---

## Security Model (non-configurable, non-bypassable)

This is the core of the project, not an optional add-on:

1. **Deny by default** — any target or action not explicitly allowed in the scope file is never executed.
2. **The kernel sits below the execution path** — an adapter cannot launch a process without an `AuthorizationToken`. Even if the UI is bypassed or a script calls an adapter directly, the request is still denied.
3. **Human supervision throughout** — AI only analyzes and advises; actions are approved by a person.
4. **Second confirmation for sensitive commands** — bound to an action fingerprint (target + tool + argument hash + timestamp); valid only for that single action, non-cacheable, non-batchable.
5. **Pre-execution re-validation** — every address a target resolves to must be in scope, blocking DNS rebinding and redirect escape.
6. **Tamper-evident audit chain** — hash-chained append-only log; any entry modified or deleted can be detected. Cannot be disabled.
7. **Emergency stop + persisted lock** — one click stops all tasks and locks the system; the lock state is written to disk and cannot be bypassed by restarting.
8. **Autonomy can only be tightened, never loosened** — in multi-agent coordination, autonomy is set by the issuer in the scope with a key; neither agents nor models can change it, and only "stricter" options are offered.
9. **The raw terminal is outside the security model and unreachable by AI** — raw terminal mode is available only to the operator, and every command is recorded into the audit chain as `raw_shell`; the only execution exit for agents is `ProcessRunner`, which requires a token issued by the kernel.

The design philosophy is shared with "scope-guarded" frameworks such as vervet and stavros-dsh-redteamer: hard constraints live in code, not in the model; an empty scope = fail-closed; authorization is a property of the type system / kernel, not a convention one can forget.

---

## Capability Boundaries

### Implemented

- **Authorization and scope enforcement kernel (C++, depends on Qt Core + Network)** — signed scope, target allowlist, exclusion-first, full CIDR containment checks, time windows, deny by default, concurrency limits, rate limits, audit chain.
- **Tool discovery and invocation** — scans `tools/` to detect tools automatically, built-in knowledge-base matching, `tool.json` manifest extension, kernel-governed command console, catalog interface for AI agents.
- **Vulnerability audit pipeline** — orchestrates local read-only audit tools (semgrep / bandit / trivy / checkov / gitleaks / pip-audit), normalizes output into a unified structure with deduplication, and exports Markdown.
- **RAG pentest knowledge base (LangChain-based, standalone Python service)** — only high-confidence / verified results are sanitized and ingested; supports Chinese retrieval; isolated per engagement.
- **MCP interface** — configurable MCP servers; automatically discovers remote tools and registers them in the tool table.
- **OSINT intelligence panel** — RDAP/WHOIS, DNS, IP geolocation, CT-log subdomain enumeration; built on public data sources and never touches the assessment target.
- **Map view** — self-drawn tile map supporting pan/zoom and OSINT result plotting; no QtWebEngine.
- **Kernel self-test** — `pts-kernel-selftest`, 105 test cases including NIST / RFC 4231 cryptographic vectors.
- **Signing tool** — `pts-scope-sign` for offline scope issuance/verification.
- **Agent interface** — `pts-toolctl` outputs the tool catalog + current authorization constraint JSON.
- **Threat modeling inference engine** — model business processes as graphs, exhaustively enumerate paths, and produce six classes of structural conclusions; defaults to confidence `low` with falsifiable points.
- **Multi-agent collaboration** — a controller + 6 domain agents (reconnaissance / network services / web applications / code audit / cloud posture / threat modeling); agents can only propose and cannot bypass the kernel.
- **AI workspace** — writes are hard-limited to the `workspace/` sandbox; writing is not executing, and scripts must first be registered as tools and classified before they can run.
- **Batch approval** — multi-select approval in the pending list, but each item still gets its own one-time token and its own scope re-validation.
- **AI tool classification** — the model only proposes an action category; the operator confirms it before it is written to `tool.json`.

### To be implemented

- Report and reproduction management.

### Explicitly not built

- Automatic conversion of findings into working exploit code (weaponization).
- Active 0day verification (auditing stops at leads; verification is always manual).
- Destructive attacks against AI systems.
- Social engineering automation.
- Any automated execution path without human confirmation.

---

## Reporting Discipline (hard rules)

The following rules are written into `skills/`. They are not suggestions — they are execution constraints:

- Never associate a CVE based solely on version numbers or route similarity.
- Never use an error page, a redirect, or a single out-of-band callback as proof of exploitability.
- Never submit a "plausible-looking" PoC that was not actually executed.
- Findings that are not fully verified are always marked low-confidence and must not enter the main report table.

---

## Quick Start

### Build

```bash
cmake -B build
cmake --build build
```

Artifacts include the `pts-console` main program, `pts-kernel-selftest`, `pts-scope-sign`, `pts-toolctl`, and `pts-threat`. See `docs/BUILD.md` for full build and packaging instructions.

### Sign a scope and start

```bash
# 1. Issue a scope offline
pts-scope-sign

# 2. Start the console and import the scope file
pts-console
```

### Self-test

```bash
pts-kernel-selftest
```

---

## Directory Structure

```text
pts-console/
├─ CMakeLists.txt
├─ README.md
├─ docs/
│  ├─ ARCHITECTURE.md       layered design and data flow
│  ├─ SCOPE-FILE-SPEC.md    scope format, 6 enforcement points, read-only degradation
│  └─ BUILD.md              build and packaging
├─ skills/                  AI agent skill definitions (language-agnostic)
├─ agents/                  domain-specific agent skills
├─ orchestrator/            controller: task decomposition and summary rules
├─ recon/                   reconnaissance: asset discovery
├─ network/                 network services: liveness and version detection
├─ web/                     web applications: application-layer assessment
├─ code_audit/              code audit: static analysis and evidence grading
├─ cloud/                   cloud posture: configuration-layer assessment
└─ threat/                  threat modeling: structural inference
```

Full documentation: `docs/ARCHITECTURE.md` and `docs/SCOPE-FILE-SPEC.md`.

---

## Relationship to Similar Frameworks

PTS Console does not try to replace Metasploit / Cobalt Strike / Sliver and other toolchains; it adds an "authorization — audit — emergency stop" orchestration kernel on top of them. Its differentiators are:

- Enforcement in the kernel, not relying on model self-discipline or checks in upper-layer scripts.
- Deny by default + signed scope; an empty scope is fail-closed.
- Raw terminal isolated from AI; agents cannot reach unmanaged paths.
- Multiple agents can only propose; final authority rests with the kernel and the operator.

This is structurally isomorphic to the design philosophy of vervet (Ed25519-signed scope manifest, a single authorize→engage→emit audit pipeline) and stavros-dsh-redteamer (scope-check, confirm-tiers, audit trails, empty scope blocks everything): hard constraints live in code, not in the model.

---

## License

This project is licensed under the MIT License. MIT allows use, copying, modification, merging, publishing, distribution, sublicensing, and selling, with the sole condition of preserving the copyright notice and license text.

Note: MIT is a permissive license and provides no warranty. The author is not liable for any direct or indirect damages caused by using this tool. Users are responsible for ensuring their use complies with local laws and regulations and authorization boundaries.

---

## Disclaimer

This project is for security assessment, red-blue exercises, and security research only within lawfully authorized scope. Users must ensure they have explicit authorization for the assessment targets and comply with applicable laws and regulations. Any unauthorized use has nothing to do with the project author.
