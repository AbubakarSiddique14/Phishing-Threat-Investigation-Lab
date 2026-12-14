# Phishing Email Investigation Summary

## 1. Incident Overview

**Investigation Name:** Bradesco Livelo Phishing Email Analysis  
**Incident Type:** Suspected Phishing  
**Email Subject:** CLIENTE PRIME - BRADESCO LIVELO: Seu cartão tem 92.990 pontos LIVELO expirando hoje!  
**Investigation Status:** Initial analysis completed  
**Severity Assessment:** High priority for further investigation

## 2. Executive Summary

An email impersonating Banco Bradesco and its Livelo rewards program was examined as part of this investigation.

The message claimed that 92,990 Livelo reward points were due to expire that day and encouraged the recipient to redeem them immediately. It included a redemption link pointing to a domain unrelated to the apparent sender identity.

The combination of brand impersonation, urgency, and an unrelated redemption destination strongly suggests a phishing attempt.

The email was assessed using manual examination and a Python-based analysis script developed for this project.

## 3. Key Findings

The investigation identified the following indicators:

- The sender display name impersonated Banco Bradesco and Livelo.
- The message used an urgent reward-expiration claim to encourage immediate action.
- The redemption link directed users to an unrelated domain.
- The receiving system recorded SPF and DMARC temporary evaluation errors.
- No DKIM authentication was reported.
- Composite authentication was recorded as failed by the receiving system.

## 4. Indicators of Compromise

| Indicator | Value | Assessment |
|---|---|---|
| Suspicious URL | hxxps://blog1seguimentmydomaine2bra[.]me/ | Suspicious |
| Sending IP | 137.184.34.4 | Requires further investigation |
| Sender address | banco.bradesco@atendimento.com.br | Requires verification |
| Subject | Bradesco Livelo points-expiration message | Phishing indicator |

## 5. Email Authentication Findings

The receiving system recorded:

- **SPF:** temperror — temporary evaluation error.
- **DKIM:** none — no DKIM signature reported.
- **DMARC:** temperror — temporary evaluation error.
- **Composite Authentication:** fail.

These results provide useful evidence, but temporary errors should not be interpreted as definitive SPF or DMARC failures.

## 6. Analysis and Assessment

The strongest indicator was the redemption destination. The message presented itself as a Bradesco/Livelo notification but directed the recipient to an unrelated domain.

The urgent expiration claim also attempted to create pressure to act without carefully examining the destination.

Based on the available evidence, the email is assessed as **likely phishing**.

The investigation did not include live URL reputation checks, domain registration analysis, or sandbox detonation. Therefore, the malicious status of the destination infrastructure has not been independently confirmed.

## 7. Recommended SOC Response

1. Block the suspicious URL through appropriate organizational security controls, subject to verification.
2. Search mail logs for other messages containing the same URL, sender, or subject.
3. Identify recipients and determine whether anyone interacted with the link.
4. If a user visited the destination, investigate browser, endpoint, and network logs.
5. Review authentication and mail gateway logs for additional context.
6. Preserve the original email and investigation evidence.

## 8. Investigation Artifacts

The project contains the following supporting evidence:

- `samples/bradesco_livelo_phishing.eml` — original email sample.
- `investigations/bradesco_livelo_investigation_report.md` — detailed investigation report.
- `output/extracted_iocs.csv` — extracted and classified URLs.
- `output/email_headers.txt` — extracted email headers.
- `output/authentication_analysis.txt` — authentication findings.
- `src/email_analyzer.py` — Python analysis script.

## 9. Final Conclusion

The investigated email demonstrates several characteristics associated with phishing, including brand impersonation, urgency-based social engineering, and an unrelated redemption destination.

The available evidence supports classifying the message as likely phishing.

Further investigation would be required to establish the full scope of the campaign and confirm whether the destination infrastructure was malicious.