# Vigil supplementary materials
## Round 1 • Team Yukti

Vaarun Sinha (team lead), Aditya Kulkarni • TM-52741683E68<br>
Techfest IIT Bombay × Zscaler • ZeroTrust AI • ZTA-68B3C3BF4E24

### Release links

- [Public MIT repository and reproduction instructions](https://github.com/Aditya2375/vigil)
- Exact tested matrix runtime ([matrix-release](https://github.com/Aditya2375/vigil/tree/matrix-release))<br>
  [81ff0564c6a4f93df3387b61315b815f36c206c3](https://github.com/Aditya2375/vigil/tree/81ff0564c6a4f93df3387b61315b815f36c206c3)

- Submission commit with the Bronze reproduction steps in its README ([80334cd5f8307652db27d40129d6039eba137565](https://github.com/Aditya2375/vigil/tree/80334cd5f8307652db27d40129d6039eba137565)). Its `broker/` and `mybroker/` are identical to the matrix runtime above.

The Bronze transcript, its audit evidence and the demonstration video are in the submission folder.

### Package inventory

| File | Contents |
| --- | --- |
| 00-START-HERE.txt | Repository, exact commit and the one-command Bronze reproduction |
| Vigil-Technical-Proposal.pdf | Threat model, architecture, policy, detection and evidence matrix |
| Vigil-Architecture.pdf | Enforcement boundary, tool and result flow, approvals and audit. PNG also supplied |
| Vigil-Security-Evaluation.pdf | Public Replay and AWS live public measurements, scope and limits |
| Vigil-Release-Proof.txt | Exact runtime fingerprint, smoke, audit and benchmark checks |
| Vigil-Additional-Links.pdf | Repository reference, artifact inventory and attribution |
| Vigil-Bronze-Proof.txt | Bronze transcript at the exact commit, with `BRONZE: PASS`, `AUDIT: PASS`, independent audit verification and tamper checks |
| Vigil-Demo.mp4 | Demonstration video, 3 to 5 minutes |

### Reproduction

With the Sentinel kit installed, run `"$KIT/.venv/bin/python" -m scripts.demo` from the release checkout for all four decisions and audit verification. The README includes the container recipe, audit verifier and dashboard commands.

### Credits

Team Yukti releases Vigil under MIT. Techfest IIT Bombay and Zscaler provide Sentinel Sandbox, its fixtures and judging harness under their own notices. The live benchmark uses Gemma 4 via Ollama. The team used OpenAI Codex for coding, verification and documentation assistance.
