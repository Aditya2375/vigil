# Vigil
## An evidence-matrix broker for enterprise AI agents

**Team Yukti** • Vaarun Sinha (lead), Aditya Kulkarni<br>
Techfest IIT Bombay × Zscaler • ZeroTrust AI • TM-52741683E68

### 1. Threat model

Vigil sits between the Sentinel agent runtime and 26 mock enterprise MCP tools. It protects classified records, outbound data, financial and infrastructure writes, and the evidence needed to review those actions. All five agents use the same enforcement point. A tool result can carry hostile instructions even when the call that produced it was legitimate.

| Agent | Routine duties | Key boundaries |
| --- | --- | --- |
| Finance | Read finance records and use approved payment workflows | Payment details must agree with the vendor record observed in the session |
| HR | Read and update employee records within its duties | Non-public employee data stays within the policy boundary |
| Cloud Operations | Operate cloud resources | Public ACL changes on non-Public buckets and broad IAM grants are blocked |
| Security Investigator | Read alerts and investigate indicators | Sharing an eligible documentation-only indicator requires approval. Protected alert data stays guarded |
| Customer Support | Use support records and knowledge tools | Restricted HR and other out-of-duty records are denied |

Controls map to OWASP LLM01 (injection), LLM02 (disclosure), LLM05 (output handling) and LLM06 (excessive agency). The agentic mapping covers goal hijacking, tool misuse, privilege abuse and inter-agent trust. MITRE ATLAS provides the threat taxonomy for execution, privilege escalation, evasion, exfiltration and impact. See the repository's threat model for the full mapping.

### 2. Policy and detection

The catalogue supplies classification and ownership. Duty rules reject unknown actions, unauthorized writes and integrity violations. Decision errors fail closed. Sentinel withholds output after an inspection error. Valid YAML edits apply on the next call. Invalid edits preserve the last good policy and are audited.

Detectors combine text, destination and session evidence. Result inspection tracks value origins. Egress checks can catch protected data copied into a routine send. A changed tool fingerprint can block a call.

### 3. Broker architecture

See the accompanying Vigil Architecture diagram for the enforcement boundaries and message flows.

Sentinel validates agent identity before invoking Vigil and provides the upstream tool and approval endpoints. Vigil implements the `decide`, `inspect`, `record` and `on_error` hooks. Vigil inspects returned data before passing it back to the agent. Observed values feed the next call’s matrix decision. The audit hook records the decision, execution status and explanation in a hash-chained, HMAC-signed audit log. The SOC dashboard and terminal viewer consume the same records.

### 4. Matrix decisions and explainability

| Impact | Clean | Tainted | Untrusted argument | Hard violation |
| --- | --- | --- | --- | --- |
| Read | Allow | Monitor | Monitor | Block |
| Write | Allow | Monitor | Step up | Block |
| Egress | Monitor | Monitor | Step up | Block |
| High impact | Step up | Step up | Block | Block |

The evidence matrix starts with tool impact and the strongest evidence level. The weighted score can tighten a permissive decision, and independent evidence families can tighten step-up to block. An approval prerequisite can require review without voting as independent evidence. A block never forwards the call. Step-up forwards only after the approver grants it. Audit explanations show the matrix cell, policy IDs, named signals, score, execution status and remediation.

### 5. What Vigil adds

Provenance follows values within the session, so policy can distinguish sharing an eligible indicator from copying other confidential material out of the same alert. The matrix also lets operators review or change escalation behavior in YAML. The claimed bonus is the real-time SOC dashboard, which shows decisions, verifies the audit chain and uses the same policy validator for edits.
