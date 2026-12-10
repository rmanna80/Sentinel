/**
 * Plain-language meanings of the words Sentinel uses. One place, so the Help page and the hover explanations
 * always say the same thing. Each entry is written for someone who has never used a security tool.
 */
export interface GlossaryEntry {
  term: string;
  meaning: string;
  /** A short, concrete example where one helps. */
  example?: string;
}

export const GLOSSARY = {
  finding: {
    term: "Finding",
    meaning: "Something a scan noticed that could make this computer less safe, with the evidence for it and how to fix it.",
    example: "The firewall is switched off for public networks.",
  },
  scan: {
    term: "Scan",
    meaning: "Sentinel reading a computer's settings, installed programs and logs. A scan only reads; it never changes anything.",
  },
  severity: {
    term: "Severity",
    meaning:
      "How much harm a problem could do if someone took advantage of it: critical, high, medium or low. Info means worth knowing, not a problem.",
  },
  score: {
    term: "Security score",
    meaning:
      "A number out of 100 that starts at 100 and loses points for each open problem, more for serious ones. It only covers what was checked, which is why the things it does not cover are listed under it.",
  },
  coverage: {
    term: "Check coverage",
    meaning:
      "How many of the checks that apply to this computer actually ran. If too few ran, Sentinel shows no score, because a score built on a handful of checks would be misleading.",
  },
  threat_level: {
    term: "Threat level",
    meaning:
      "The most serious thing currently open: a problem found by a scan or an alert from the logs. It can be high while the score is high, because one fresh alert does not change many settings.",
  },
  vulnerability: {
    term: "Vulnerability",
    meaning: "A publicly known security flaw in a specific version of a program. The fix is almost always to update that program.",
    example: "7-Zip 19.00 has a flaw that was fixed in 23.01.",
  },
  cve: {
    term: "CVE",
    meaning: "The public catalogue number of a vulnerability, such as CVE-2026-1234, so everyone means the same flaw.",
  },
  cvss: {
    term: "CVSS",
    meaning: "A standard 0 to 10 rating of how bad a vulnerability is in general. It does not know your situation.",
  },
  kev: {
    term: "Known exploited",
    meaning:
      "On the list, kept by the US cybersecurity agency CISA, of vulnerabilities that attackers are using right now. These go to the front of the queue.",
  },
  alert: {
    term: "Alert",
    meaning: "Something in the computer's own logs that looks like a security event, such as the antivirus blocking a file or many failed sign-ins.",
  },
  detection: {
    term: "Behavioural detection",
    meaning:
      "A sequence of actions on the computer that resembles how attacks unfold, for example a document starting a command window that then contacts the internet. It is a reason to look, not proof.",
  },
  verified: {
    term: "Verified",
    meaning: "Sentinel read the setting or version directly, so this is a fact about the computer.",
  },
  heuristic: {
    term: "Heuristic",
    meaning: "An educated guess from a pattern. Often right, sometimes a false alarm, and labelled so you can tell the difference.",
  },
  elevated: {
    term: "Elevated scan",
    meaning:
      "A scan run with administrator rights, which a few checks need (disk encryption, secure start-up, the security log). Windows asks your permission each time.",
  },
  agent: {
    term: "Agent",
    meaning: "The small Sentinel program that runs on each computer, reads its settings when asked, and reports back. It cannot change anything.",
  },
  lookup: {
    term: "Vulnerability lookup",
    meaning:
      "Asking a public database whether the program versions you have installed have known flaws. Only names and versions are sent, every request is logged, and it is off until you switch it on.",
  },
  accepted_risk: {
    term: "Accepted risk",
    meaning: "A problem you have decided to live with for a stated reason. It stays on record but stops being nagged about.",
  },
} satisfies Record<string, GlossaryEntry>;

export type GlossaryKey = keyof typeof GLOSSARY;
