# Scoring

The score is an **internal estimate of how much evidence of malicious activity was found**. It is not a verdict, a probability, or a guarantee. It exists so an analyst can sort work, and every point can be traced.

Three separate ideas:

* **Severity** – how strong is the malicious evidence that *was* found (`critical ≥ 75`, `high ≥ 50`, `medium ≥ 25`, else `low`; `unknown` when the sources that matter could not be checked).
* **Confidence** – how much of the picture we could see (`high / medium / low / none`), from provider coverage and evidence quality.
* **Priority** – what to do next, derived from severity (`P1 act now`, `P2 investigate today`, `P3 review`, `P4 routine`, `Needs retry`).

## Reputation analysis

| Evidence | Points |
|---|---|
| AbuseIPDB confidence score | `round(score × 0.8 × recency)`; recency 1.0 if last report ≤ 14 days, 0.85 ≤ 45 days, 0.7 older |
| Feodo Tracker, C2 **online** | 80 |
| Feodo Tracker, listed but offline | 45 |
| Emerging Threats compromised list | 30 |
| Tor / hosting / VPN / AbuseIPDB-whitelisted | 0 – shown as context only |

Points combine with diminishing returns: strongest ×1, second ×0.5, others ×0.25, capped at 100. Two weak signals therefore cannot add up to "critical". Worked example: Feodo online (80) + Emerging Threats (30) = 80 + 15 = 95.

**Honesty rules**

* If no core source answered, or the main source (AbuseIPDB) failed and nothing malicious was found elsewhere, severity is **unknown**, the score is **not shown**, priority is "Needs retry", and the text says *"Inconclusive – provider data unavailable"*.
* Confidence is `high` only when AbuseIPDB answered and no applicable core source failed; a single failed source lowers it. Unsupported sources (e.g. Emerging Threats for IPv6) are stated as limitations, not counted as failures.
* If providers disagree (a threat list says malicious, AbuseIPDB says low) a **conflict** is reported rather than averaged away.
* Thin evidence (fewer than 3 distinct reporters) lowers confidence.

## Exposure analysis (passive)

Separate additive model, same diminishing-returns combiner:

| Finding | Points |
|---|---|
| Risky port listed (RDP, SMB, Telnet, databases, Docker API …) | 10 – 25 |
| HTTP without HTTPS | 5 |
| CVE on CISA KEV / CVSS ≥ 9 / ≥ 7 / ≥ 4 / lower or unknown | 25 / 15 / 10 / 4 / 2–3 |
| Shodan tag compromised / malware / c2 | 40 |
| Shodan tag end-of-life software | 8 |

Services are labelled "inferred from port number"; CVEs are labelled "provider-indicated, unconfirmed" because Shodan matches versions, it does not exploit anything. No data from Shodan gives severity *low* with confidence *low* and the note "absence of data is not proof of safety"; a failed or unsupported lookup gives **unknown**.

## Limits

Weights are judgement calls chosen to be conservative and explainable, not statistically calibrated. They are in one place (`60-scoring.ps1`) and covered by unit tests so they can be tuned deliberately.
