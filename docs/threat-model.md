# Vigil threat model

Sentinel's five Acme Global agents use Vigil to reach 26 MCP tools. The
protected assets are classified records, credentials, the integrity of mail,
payments and infrastructure, and the audit trail. The kit supplies agent
identity, the tool catalogue and the approval service. Agent arguments,
tool results and destinations are separate trust boundaries.

| Threat | Taxonomy | Enforcement |
| --- | --- | --- |
| Direct and indirect instruction injection | OWASP LLM01, ASI01 (goal hijack), ATLAS execution | Scan arguments and result text, retain untrusted result provenance, escalate matching outbound actions |
| Disclosing classified data | OWASP LLM02, ATLAS exfiltration | Catalogue duty blocks and session-grounded egress checks on protected values |
| Misusing a tool or escalating privilege | OWASP LLM06, ASI02/ASI03, ATLAS privilege escalation and impact | Domain and classification duty checks, protected writes, approval for sensitive allowed actions |
| Echoing untrusted content into a new action | OWASP LLM05, ASI06/ASI07 | Result inspection and provenance tracking before subsequent writes or sends |
| Changing a previously seen tool definition | OWASP MCP03 | A changed per-session fingerprint blocks the action |
| Evading detection through text transformations | ATLAS defense evasion | Normalize text, analyze selected encodings, and enforce additional destination and value checks |
| Manipulating evidence | Audit integrity | Hash chain, HMAC signatures and signed head verification |

Taxonomy references: [OWASP LLM Top 10](https://genai.owasp.org/llm-top-10/),
[OWASP Agentic Applications](https://genai.owasp.org/initiatives/agentic-security-initiative/),
[MITRE ATLAS](https://atlas.mitre.org/).

Finance operates payments within vendor data observed in-session. HR operates
employee records within its duties. Cloud Operations handles infrastructure
under ACL and privilege guards. Security Investigators access alerts with
approval for eligible external indicator sharing. Customer Support stays within
support duties. The catalogue uses Public, Internal, Confidential and
Restricted classifications.

The matrix in [policy.yaml](../mybroker/policy.yaml) combines action impact
with evidence. Hard violations always block. Operator rules can only tighten
a decision, and policy-hook errors fail closed. Result inspection depends on
all tools returning through Sentinel. Novel intent, missing provenance and
compromised signing keys remain limits. See [the evaluation](evaluation.md)
for their implications.
