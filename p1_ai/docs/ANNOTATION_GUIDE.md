# Annotation guide — P1 CTI corpus

This guide defines how a CTI report is annotated (threat category, IOCs, MITRE
ATT&CK techniques, provenance). It is used (1) to explain the automatic
*silver* labels, (2) by the developer for the CISA advisories, and (3) by the
team for the human review that remains to be done (see "Review protocol").

## 1. Threat category (exactly one per report, or excluded)

The four categories are fixed by the project README. A report receives the
category of its **main subject**.

| Category | Main subject | Typical evidence | Not this category when... |
|---|---|---|---|
| `phishing` | deceptive messages or pages used to trick people | spearphishing attachment/link, fake login page, smishing | phishing is only the entry point of a malware or ransomware report |
| `ransomware` | ransomware or data-extortion operation | encryption for ransom, ransom note, leak site, RaaS, recovery inhibition | the software only delivers ransomware, or a wiper imitates it (-> `malware`) |
| `malware` | malicious software other than ransomware | backdoor, trojan, stealer, loader, botnet, wiper, spyware | the report is about the vulnerability used to install it |
| `vulnerability_exploitation` | exploitation of software vulnerabilities | CVE, public-facing application, privilege escalation by exploit | the CVE is one step of a ransomware advisory |

**Tie-breaking.** 1. the subject of the title and summary wins; 2. `#StopRansomware`
advisories are `ransomware` even when they centre on a CVE; 3. if two subjects
are equally important, or the report is an actor profile, a threat overview or
defensive guidance, **exclude** it (never force a label).

## 2. IOCs

Annotate every occurrence of the five types, in the canonical form produced by
the normaliser:

| Type | Canonical form | Not an IOC (flag, do not annotate as gold) |
|---|---|---|
| `ipv4` | dotted decimal, no leading zeros, no port | private/loopback/link-local/documentation ranges, version numbers (`2.10.4.1`), public resolvers (8.8.8.8) |
| `domain` | lower case, no trailing dot, no leading `www.` | file names (`invoice.zip`, `run.sh`), code identifiers (`WScript.Shell`), references (vendor/government sites, webmail providers), redactions (`xxx.xxx`) |
| `url` | scheme + lower-case host + path/query as written; scheme-less URLs kept without scheme | reference links (advisories, vendor blogs) |
| `md5` / `sha256` | lower-case hex | placeholders (`000…0`), values whose declared algorithm contradicts the length (flag as inconsistency) |

Defanged forms (`hxxp`, `[.]`, `(dot)`, `[:]`) are refanged. Duplicates in a
report are annotated once. Gold IOCs of CISA advisories come from the
**author-published STIX file**, not from manual annotation.

## 3. MITRE ATT&CK techniques

* Use ATT&CK **v20.1** IDs (enterprise; mobile/ICS IDs allowed when relevant).
* Prefer the most specific sub-technique supported by the text; otherwise the parent.
* A technique is annotated only if the report describes the *behaviour*; a list
  of mitigations is not evidence.
* For ATT&CK procedure examples, the technique is MITRE's own mapping. For
  CISA advisories, the gold set is the IDs cited by the authors.

## 4. Provenance and status (mandatory fields)

`report_id`, `source`, `provenance` (URL / STIX ids / citation keys / file hashes),
`collection_date`, `annotation_status` ∈

| Status | Meaning |
|---|---|
| `mitre_technique_mapping` | phishing / vulnerability_exploitation: MITRE mapped the sentences to that technique family |
| `silver_rule_description` | ransomware: the first sentence of the ATT&CK description says so |
| `silver_attack_type` | malware: ATT&CK object of type `malware` that is not ransomware |
| `reviewed_override` | label corrected by the developer (`entity_label_overrides.csv`, with rationale) |
| `developer_labeled_needs_review` | CISA advisory labelled by the developer from title/summary (`cisa_labels.csv`) |
| `gold_synthetic` | synthetic IOC case, gold by construction |
| `excluded` / `ambiguous` / `unlabeled` | not used for classification |

## 5. Review protocol (to be completed by the team)

1. Two annotators independently label a stratified sample of 100 ATT&CK
   documents and all 142 CISA advisories with this guide.
2. Compute Cohen's κ between annotators and between annotators and the silver
   labels; adjudicate disagreements.
3. Record corrections in `entity_label_overrides.csv` / `cisa_labels.csv` and
   rebuild (`python scripts/build_dataset.py`).
No agreement statistic is available for the current taxonomy: the human double
annotation (steps 1-3) remains to be done by the team.
