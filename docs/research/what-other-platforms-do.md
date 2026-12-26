# What other security platforms do, and what Sentinel took from them

Written 2026-12-20. This is a reading of public product pages and documentation, listed at the end. It is
not a hands-on evaluation of any product, and vendor claims are reported as claims.

The question was: what do well-known platforms lead with, why does that appeal to buyers, and which of
those ideas can a tool that runs entirely on the owner's own computer adopt honestly?

```
 What they sell                 Why buyers like it                 What Sentinel did
 ─────────────────────────────  ─────────────────────────────────  ──────────────────────────────────
 A score with "do this, get     Turns a vague worry into a short   "What to fix first", with the points
 N points" (Microsoft)          to-do list with visible progress   each fix is worth          [built]
 Mapping to a named standard    Lets a small team show its work    Baseline check against CISA's goals
 (Wazuh, most others)           to a boss, insurer or auditor                                 [built]
 A one-page plain report        The person who pays never opens    One-page summary, printable
 (Huntress)                     the console                                                   [built]
 Risk-based ordering            Nobody can fix 2,000 CVEs; they    Known-exploited first, then points
 (Tenable VPR)                  can fix the 20 that matter         (already partly there)   [extended]
 A human SOC, 24/7 (Huntress)   Someone else watches at 3 a.m.     Not possible locally   [not adopted]
 Compare with similar orgs      Reassurance, competition           Needs everyone's data  [not adopted]
 (Microsoft)
 AI that acts on its own        Speed                              Against Sentinel's rules [not adopted]
 (CrowdStrike, Huntress)
```

## 1. A score you can act on (Microsoft Secure Score)

**What it is.** A posture score with a list of "recommended actions". Each action is worth a stated number
of points, at most 10, and most are all-or-nothing. Actions are ranked by points remaining, difficulty and
user impact. A risk can be marked accepted, which earns no points. The score has a history and a comparison
with similar organisations.

**Why it appeals.** It answers "what do I do on Monday?" and shows progress. The points make trade-offs
visible to someone who is not a security specialist.

**What Sentinel did.** Sentinel's score was already a published formula (`docs/scoring.md`), so the effect
of fixing a finding is a subtraction, not a prediction. The Overview now has **What to fix first**: the open
findings in order, each with the points it costs, and one sentence: "Fix the first 3 and the score goes from
77 to 92." Findings attackers are known to be using come first regardless of points. A risk the owner
accepted is listed last and says it still costs its points.

**What Sentinel did not copy.** Comparison with "organisations like yours" needs other organisations' data;
a local tool has none, and inventing a benchmark would break the no-fake-metrics rule. Difficulty and
user-impact ratings were left out because Sentinel has no evidence to base them on.

## 2. Mapping results to a named standard (Wazuh and most platforms)

**What it is.** Wazuh's configuration assessment runs checks based on CIS benchmarks and tags results with
PCI DSS, HIPAA, NIST 800-53 and similar. It ships compliance dashboards.

**Why it appeals.** A small team can point at a recognised list and say "here is where we stand", which is
what a board, an insurer or a grant application asks for.

**What Sentinel did.** A **Baseline check** page sets scan results beside CISA's Cross-Sector Cybersecurity
Performance Goals (v1.0.1): 38 goals written for organisations without a security team. Each goal gets one
of six states. "No gap found" requires every related check to have completed, covers only the stated part
of the goal, and is never worded as "met" or "compliant". The 26 goals that are about people and paperwork
are shown as questions for a person, so the page does not look more complete than it is.

**Why CISA and not CIS.** The CIS Controls are the more common small-organisation baseline, but they are
licensed CC BY-NC-ND and CIS states that commercial use needs its approval. That is a licensing decision for
the owner, so no CIS text is in the product. CIS offers a "Controls Supporter" licence for companies under
$200k annual revenue; if Sentorin obtains one, a CIS IG1 view can be added beside this one. CISA's goals are
a U.S. Government work.

**Open gap this exposed.** Goal 2.N (disable Office macros by default) is a setting on the computer and
Sentinel has no check for it. It is shown as "Not covered". A check is a sensible next addition.

## 3. A report for the person who pays (Huntress)

**What it is.** Huntress describes incident reports written in plain language with exact next steps, and in
its reporting revamp added a one-page summary delivered monthly that partners can hand to their customers.

**Why it appeals.** The buyer is often not the user. An owner or a chief wants one page saying "are we
protected, and what do you need from me".

**What Sentinel did.** A **One-page summary** page: verdict, score, the next three actions, the basics, what
is new this week, the baseline counts, and a paragraph on what the page is not. It prints on one sheet in
black and white. It is assembled from stored results by fixed rules; no AI model writes any of it, and it
says so.

**What Sentinel did not copy.** The human SOC behind those reports. Sentinel is software on one computer; it
says "it is not a monitored security service" where that matters.

## 4. Risk-based ordering (Tenable VPR)

**What it is.** A 0.1 to 10 rating combining CVSS impact with a machine-learning estimate of near-term
exploitation, updated daily. Tenable's claim is that it narrows attention to 1.6% of vulnerabilities, where
CVSS alone rates 60% high or critical.

**Why it appeals.** Volume. A list nobody can finish is ignored.

**What Sentinel did.** Sentinel already used CISA's known-exploited list and EPSS when lookups are on. The
new plan orders by known-exploited first, then points, then EPSS, and states the reason in words on each
row. It does not produce a proprietary score, because it has no threat-intelligence feed to justify one.

## 5. Conversational and "agentic" AI (CrowdStrike Charlotte AI, Huntress)

**What it is.** Asking questions of security data in plain language; increasingly, AI that triages and acts.

**What Sentinel did.** Nothing new here. Sentinel already has a local assistant that must cite stored
records, and a standing rule that an AI model never executes commands. Autonomous response stays out; the
proposal in `docs/design/response.md` still needs an owner decision.

## Ideas noted for later, not built

- A check for Office macro policy (closes baseline goal 2.N).
- Scheduling the one-page summary by email on the 1st of each month (email sending exists; the schedule and
  an attachment format do not).
- Personal answers to the 26 "needs a person" goals, stored locally, so the baseline shows the whole
  organisation and not only its computers. This needs a decision on who may answer and how answers are dated.
- File-integrity monitoring and decoy "canary" files, both of which Wazuh and Huntress describe.

## Sources

- Microsoft Secure Score: https://learn.microsoft.com/en-us/defender-xdr/microsoft-secure-score and
  https://learn.microsoft.com/en-us/defender-xdr/microsoft-secure-score-improvement-actions
- Huntress: https://www.huntress.com/blog/how-huntress-protects-smbs ,
  https://www.huntress.com/blog/security-insights-report , https://www.huntress.com/vs-crowdstrike
- Tenable VPR: https://docs.tenable.com/pdfs/VPR-enhancements-FAQ.pdf ,
  https://www.tenable.com/capabilities/vulnerability-priority-rating
- Wazuh: https://wazuh.com/platform/ , https://wazuh.com/resources/use-cases/security-configuration-assessment/
- CrowdStrike: https://ir.crowdstrike.com/news-releases/news-release-details/crowdstrike-revolutionizes-cybersecurity-small-and-medium
- CISA Cybersecurity Performance Goals: https://www.cisa.gov/cybersecurity-performance-goals-cpgs
- CIS Controls licence and commercial use: https://www.cisecurity.org/cis-controls-supporters
