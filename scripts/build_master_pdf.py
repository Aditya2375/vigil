"""Build deliverables/Vigil-Additional-Links.pdf: the single master PDF for all supplementary material.
Run: DYLD_FALLBACK_LIBRARY_PATH=/opt/homebrew/lib /opt/anaconda3/bin/python scripts/build_master_pdf.py"""
import html, pathlib, re, markdown
from weasyprint import HTML
root = pathlib.Path(__file__).resolve().parent.parent
md = lambda t: markdown.markdown(t, extensions=["tables", "fenced_code"])
css = (root / "docs/build/pdf.css").read_text() + """
pre.raw{page-break-inside:auto;font-size:8pt;line-height:1.25}
.pb{page-break-before:always}
"""
def raw(path):
    return '<pre class="raw">' + html.escape((root / path).read_text()) + "</pre>"

idx = (root / "docs/supplementary-index.md").read_text()
idx = idx.replace("The Bronze transcript, its audit evidence and the demonstration video are in the submission folder.",
                  "The Bronze transcript and its audit evidence are in section 4 of this document. The demonstration video is `Vigil-Demo.mp4` in the submission folder.")
idx = re.sub(r"### Package inventory.*?(?=### Reproduction)", """### Submission folder contents

| File | Contents |
| --- | --- |
| Vigil-Technical-Proposal.pdf | Threat model, architecture, policy, detection and evidence matrix (4 pages) |
| Vigil-Architecture.pdf | Enforcement boundary, tool and result flow, approvals and audit |
| Vigil-Security-Evaluation.pdf | Security Evaluation Report: false negative rate, false block rate, latency, known bypass vectors |
| Vigil-Bronze-Proof.txt | Bronze transcript ending in BRONZE: PASS, the commit, and the audit evidence |
| Vigil-Demo.mp4 | Demonstration video |
| Vigil-Additional-Links.pdf | This document: links, reproduction, a copy of the evaluation, release proof, Bronze proof, credits |

""", idx, flags=re.S)
idx = idx.replace("### Reproduction", """### Reproduction

```
unzip sentinel-sandbox-v1.1.zip
git clone https://github.com/Aditya2375/vigil && cd vigil
git checkout 80334cd5f8307652db27d40129d6039eba137565
bash scripts/run_bronze.sh /path/to/sentinel-sandbox
```

This takes about 45 seconds and ends with `BRONZE: PASS` and `AUDIT: PASS`. The README section "Reproduce the Bronze milestone" has the manual steps.
""", 1)
# drop old Credits section; the proposal and section 5 carry full credits
idx = idx.split("### Credits")[0]
ev = (root / "docs/evaluation.md").read_text()
credits = (root / "docs/proposal.md").read_text().split("### 8. Credits and licences")[1].strip()
ev_html = re.sub(r"<h4>\d+\. ", "<h4>", md(re.sub(r"^# .*\n## .*\n", "", ev, count=1).replace("### ", "#### ")))
body = (md(idx)
  + '<h2 class="pb">1. Security evaluation</h2>' + ev_html
  + '<h2 class="pb">2. Release proof (runtime fingerprint and checks)</h2>' + raw("deliverables/Vigil-Release-Proof.txt")
  + '<h2 class="pb">3. Bronze proof (raw transcript and audit evidence)</h2>' + raw("deliverables/Vigil-Bronze-Proof.txt")
  + '<h2 class="pb">4. Credits and licences</h2>' + md(credits))
# the index says "section 4" for Bronze; renumber to match
body = body.replace("in section 4 of this document", "in section 3 of this document")
body = body.replace("The Bronze transcript and its audit evidence are in", "Sections 2 and 3 reproduce, unedited, <code>Vigil-Release-Proof.txt</code> and <code>Vigil-Bronze-Proof.txt</code> from the <code>deliverables/</code> folder of the repository. The Bronze transcript and its audit evidence are in")
doc = f"<!doctype html><meta charset='utf-8'><title>Vigil supplementary materials</title><style>{css}</style><body>{body}</body>"
HTML(string=doc, base_url=str(root / "docs") + "/").write_pdf(root / "deliverables/Vigil-Additional-Links.pdf")
