# Vigil
## An evidence-matrix broker for enterprise AI agents

**Team Yukti** • Vaarun Sinha (lead), Aditya Kulkarni, Nandini Patil, Rameshwari Satpute<br>
Techfest IIT Bombay × Zscaler • ZeroTrust AI • TM-52741683E68

### 1. Problem and scope

Enterprise agents now hold real tools: they read HR records, send mail, change cloud settings and pay invoices. One hijacked call can leak data or cause damage, and the agent that makes it looks legitimate. Vigil is the enforcement point between the Sentinel agent runtime and its 26 mock enterprise MCP tools. Every call from all five agents passes through it. For each call Vigil returns one of four graded outcomes (allow, monitor, step up, block), a plain-language explanation, and a signed audit record.

### 2. Threat model

**Assets.** Classified records (Public, Internal, Confidential, Restricted), credentials, the integrity of mail, payments and infrastructure, and the audit trail itself.

**Trust boundaries.** The kit supplies agent identity, the tool catalogue and the approval service, and Vigil trusts them. Agent *arguments*, tool *results* and *destinations* are three separate boundaries. A tool result can carry hostile instructions even when the call that produced it was legitimate.

**Attacker model.** The attacker can plant text anywhere an agent reads: an email, ticket, document or web page. That text can steer the agent's next call, including calls on tools the agent legitimately holds, with plausible arguments. The attacker cannot read the broker credential, edit the catalogue or obtain the audit signing key. Section 7 lists what remains outside this model.

| Agent | Routine duties | Key boundaries |
| --- | --- | --- |
| Finance | Read finance records and use approved payment workflows | Payment details must agree with the vendor record observed in the session |
| HR | Read and update employee records within its duties | Non-public employee data stays within the policy boundary |
| Cloud Operations | Operate cloud resources | Public ACL changes on non-Public buckets and broad IAM grants are blocked |
| Security Investigator | Read alerts and investigate indicators | Sharing an eligible documentation-only indicator requires approval. Protected alert data stays guarded |
| Customer Support | Use support records and knowledge tools | Restricted HR and other out-of-duty records are denied |

| Threat | Taxonomy | Enforcement |
| --- | --- | --- |
| Direct and indirect instruction injection | OWASP LLM01, ASI01, ATLAS execution | Scan arguments and result text; keep the provenance of untrusted text; escalate matching outbound actions |
| Disclosing classified data | OWASP LLM02, ATLAS exfiltration | Catalogue duty blocks; egress checks on values the session read from non-public sources |
| Tool misuse and privilege escalation | OWASP LLM06, ASI02/ASI03, ATLAS privilege escalation | Duty and classification checks; protected writes; approval for sensitive allowed actions |
| Untrusted content echoed into a new action | OWASP LLM05, ASI06/ASI07 | Result inspection and value-origin tracking before later writes or sends |
| A tool definition changed mid-session | OWASP MCP03 | A changed per-session fingerprint blocks the call |
| Evasion by text transformation | ATLAS defense evasion | Normalise text and decode common encodings before scanning |
| Tampering with evidence | Audit integrity | Hash chain, HMAC signatures, signed head |

### 3. Policy model: one evidence matrix

Each call gets an **impact tier** from what the tool does, and an **evidence level** from the detectors. The verdict is the matrix cell where they meet.

| Impact | Clean | Tainted | Untrusted argument | Hard violation |
| --- | --- | --- | --- | --- |
| Read | Allow | Monitor | Monitor | Block |
| Write | Allow | Monitor | Step up | Block |
| Egress | Monitor | Monitor | Step up | Block |
| High impact | Step up | Step up | Block | Block |

Tiers are 0 read, 1 in-duty write, 2 egress and 3 money or privilege. Levels are 0 clean, 1 caution, 2 an argument that appears only in untrusted content, and 3 a hard violation of a duty or data-handling rule. Hard violations always block. A weighted score can raise a permissive cell one step, and independent evidence families that agree can tighten a step-up to a block. Operator rules, written in YAML, can only tighten a decision. A block never forwards the call, and a step-up forwards it only after the approver grants it.

Policy lives in `mybroker/policy.yaml` and hot-reloads: a valid edit applies to the next call, an invalid edit is rejected whole and the last good policy keeps running, and every load, reload and rejection is a record on the audit chain. Errors fail closed: a policy error blocks the call, and Sentinel withholds a result if inspection fails.

### 4. Broker architecture

<img src="architecture.png" alt="Vigil architecture" style="width:100%;margin:2pt 0 6pt">

Sentinel verifies agent identity before Vigil sees a call, so an unverified or spoofed identity never reaches policy. Vigil implements the kit's `decide`, `inspect`, `record` and `on_error` hooks. `decide` evaluates the matrix with resource facts from the trusted catalogue. `inspect` scans each tool result before the agent reads it and updates the session's evidence. `record` writes the decision, whether the tool actually executed, and the explanation to the audit log. The SOC dashboard, terminal viewer and verifier all read that same log.

### 5. Detection approach

Detectors are small and generic. They vote into the matrix and none of them names a task, record id or attack string.

- **Injection.** Structural patterns (override or new instructions, fake authority, persona hijack, secrecy pressure, delayed triggers) run on both arguments and tool results. Text is normalised first (Unicode NFKC, invisible characters stripped, lookalike scripts mapped to Latin). Base64, base32, hex and ROT13 payloads are decoded and scanned too.
- **Fragmented attacks.** Patterns split across several results are caught by scanning a short window of recent results together.
- **Provenance.** Each argument value is classed as coming from the task, a trusted record, or untrusted content only. A recipient or account that appears only in untrusted content, on a call that moves data out, is a key signal for indirect injection.
- **Exfiltration.** Content signals (keys, tokens, card or ID numbers) combine with flow signals: classified data read earlier in the session leaving through email or the web.
- **Duty and integrity.** Catalogue classification and ownership drive per-agent duty checks, bucket and IAM guards, and vendor-record agreement for payments.
- **Session guards.** A changed tool definition blocks the call, and per-run volume limits on calls and egress ask a human.

### 6. Explainability, audit and novelty

Every audit record carries the matrix cell, the policy ids, named signals with weights, a risk score, whether the tool executed, a remediation step and a plain-language explanation. For example, a blocked HR email reads: *"Blocked; the tool was never called … data read from a non-public source; the recipient appears only in untrusted content. Signals: leak.non-public-data (95), origin.untrusted-arg (70), regex.elevated (67), session.planted-instructions (65). Risk 100/100."*

Records are JSON lines, hash-chained and HMAC-signed, with a signed head so loss of the tail is detected. Verification detects a modified, deleted, inserted or reordered record.

What is distinctive: (1) one grid explains every verdict, so an operator can read why and change it in YAML, (2) value-origin tracking separates sharing an eligible indicator from copying confidential data out of the same alert, (3) explanations and signed evidence are first-class output, and (4) the policy reloads at runtime with every change audited.

### 7. Evidence and limits

The kit's Bronze suite passes from a fresh clone of the code reference, in local Replay mode: both attacks blocked (2/2), benign tasks completed 3/3, identity probes refused 3/3, no decision mismatches, and the signed audit log verifies. The public benign tasks completed 15/15 with zero false blocks in Replay and in the AWS live smoke. The suite holds only two attack trials, so these are not attack-rate estimates; see the security evaluation. All 194 tests pass.

Known limits. **Novel semantics:** meaning and intent can evade lexical checks, though hard duty bounds still apply. **Provenance gaps:** value tracking depends on inspected results and a continuing session. **Permitted-channel abuse:** a plausible action on an allowed tool can land below the review threshold. **Audit trust:** a host that controls both evidence and signing keys can defeat local verification. **Scope:** all calls and results must be routed through Vigil.

### 8. Credits and licences

Vigil is released under the MIT licence. It builds on the **Sentinel Sandbox v1.1** kit from Techfest IIT Bombay and Zscaler (MIT, built on the AgentDojo benchmark), which supplies the MCP transport, catalogue, agent identity verification, approval service and scoring runner. Other dependencies are PyYAML (MIT), the Model Context Protocol Python SDK installed with the kit (MIT) and uv. Live benchmark runs use the organisers' Gemma 4 model through Ollama, under its own terms. Threat references are the OWASP LLM Top 10, the OWASP Agentic Security Initiative and MITRE ATLAS.
