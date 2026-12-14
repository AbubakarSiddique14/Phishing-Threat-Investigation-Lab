# Phishing Email Investigation – Bradesco / Livelo

**Case ID:** PHISH-2023-0919-001  
**Evidence:** `bradesco_livelo_phishing.eml`  
**Email date:** 19 September 2023, 18:35:49 UTC  
**Assessment:** Likely phishing  
**Analysis performed:** Static review of the email headers and HTML body

---

## 1. What I found

I reviewed the supplied email and found that it presents itself as a message from Banco Bradesco and the Livelo rewards programme. The subject line says that the recipient has **92,990 Livelo points expiring that day**.

The message encourages the recipient to redeem those points immediately. It includes a prominent **“Resgatar Agora”** button, which means “Redeem Now” in Portuguese.

The main concern is where that button leads. The destination is:

`hxxps://blog1seguimentmydomaine2bra[.]me/`

The domain does not appear to be an official Bradesco or Livelo domain. The combination of a valuable reward, a same-day deadline and a redemption link on an unrelated-looking domain is consistent with a phishing lure.

I did not open the link. The URL is written in a defanged format in this report to reduce the chance of someone opening it accidentally.

## 2. Sender and email routing

The visible sender is:

`BANCO DO BRADESCO LIVELO <banco.bradesco@atendimento.com.br>`

The display name claims to represent Bradesco and Livelo. However, a display name can be chosen by the sender and does not prove that the message came from the organisation it names.

I also checked the Return-Path:

`root@ubuntu-s-1vcpu-1gb-35gb-intel-sfo3-06`

This does not look consistent with the bank identity shown in the From field. It uses a `root` mailbox and the same server-style hostname that appears in other routing fields. That is suspicious in this context, although the Return-Path alone is not proof of phishing.

The message headers identify the sending IP as:

`137.184.34.4`

The Received header shows the message arriving from the host `ubuntu-s-1vcpu-1gb-35gb-intel-sfo3-06`. These are useful investigation indicators. I have not checked their current reputation or established who controlled the server when the message was sent.

## 3. Email authentication results

The Authentication-Results header contains these results:

| Check | Result | What it means |
|---|---|---|
| SPF | `temperror` | The receiving system had a temporary problem checking SPF. The Received-SPF header specifies a DNS timeout. This is not the same as `spf=fail`. |
| DKIM | `none` | The message was not DKIM-signed according to the receiving system. |
| DMARC | `temperror` | The DMARC check encountered a temporary error. This is not a definitive DMARC failure. |
| Composite authentication | `fail` | Microsoft's composite authentication result was recorded as a failure. |

These results do not provide evidence that the sender was authenticated as Bradesco. I would not describe SPF or DMARC as failed, because the recorded result is `temperror`. The DKIM signature is absent, and composite authentication failed, which adds to the concerns raised by the sender and message content.

## 4. Message content and phishing indicators

A few details stood out during the content review:

- **Brand impersonation:** The message uses the Bradesco and Livelo names to appear trustworthy.
- **Urgency:** It says the points expire “today”, putting pressure on the recipient to act quickly.
- **Reward lure:** The large balance of 92,990 points gives the recipient a reason to click.
- **Direct call to action:** The “Resgatar Agora” button takes the recipient to an external website.
- **Unrelated-looking destination:** The destination domain does not visibly match the brands used in the message.

Taken together, these are strong signs of a social-engineering attempt.

## 5. URLs identified

The HTML body contains the following URLs:

| URL | How it is used | Assessment |
|---|---|---|
| `hxxps://blog1seguimentmydomaine2bra[.]me/` | Redemption link and “Resgatar Agora” button | Suspicious. It is the main URL to investigate. |
| `fonts.googleapis.com` | Loads a font stylesheet | Appears to be a page-design resource; no reason to classify it as malicious based on this email alone. |
| `fonts.gstatic.com` | Font resource | Appears to be a page-design resource; no reason to classify it as malicious based on this email alone. |

I have not visited any of these URLs. The Google font references are included because they were present in the HTML, not because they are considered indicators of compromise.

## 6. Indicators worth recording

These are the indicators I would preserve for further investigation:

| Type | Value | Reason for recording |
|---|---|---|
| Sending IP | `137.184.34.4` | Listed in the sender and authentication headers. |
| Suspicious domain | `blog1seguimentmydomaine2bra[.]me` | Used as the redemption destination. |
| From address | `banco.bradesco@atendimento.com.br` | Address presented as the sender. |
| Return-Path | `root@ubuntu-s-1vcpu-1gb-35gb-intel-sfo3-06` | Does not visibly match the claimed bank identity. |
| Sending host | `ubuntu-s-1vcpu-1gb-35gb-intel-sfo3-06` | Appears in the Received, Return-Path and Message-ID fields. |

These are observed values from the email. Their current status and reputation have not yet been independently checked.

## 7. My assessment

**I would classify this email as likely phishing and would not recommend interacting with it.**

My assessment is based on the combination of the Bradesco/Livelo impersonation, the urgent points-expiration message, the unrelated-looking redemption domain, the unusual Return-Path and the authentication results.

The evidence available in the email is enough to justify treating it as suspicious. However, I have not confirmed who registered or operated the domain, what the website displayed, whether it collected credentials, or whether the sending IP is currently associated with malicious activity. Those questions need separate investigation.

## 8. Recommended response

If this email appeared in a company mailbox, I would:

1. Report it to the security team and preserve the original `.eml` file, including its headers.
2. Search the mail environment for the same sender, subject, domain, sending IP and Message-ID to check whether other users received it.
3. Investigate the domain and IP using approved threat-intelligence services or an isolated analysis environment. I would not browse to the live URL from my normal workstation.
4. If the domain is confirmed malicious, follow the organisation's process for blocking it and removing matching emails.
5. If anyone clicked the link or entered credentials, notify the incident-response team and follow the account-compromise procedure.

## 9. Work still to be done

This is an initial static analysis. I have not yet completed:

- Domain registration and DNS history checks.
- IP and domain reputation checks.
- Certificate and hosting analysis.
- Safe URL detonation in an isolated sandbox.
- A search for other messages from the same campaign.

These checks should be recorded as pending until they have actually been performed.

---

**Final note:** This report is based on the email sample provided for the project. The findings describe what was present in that message and distinguish those observations from checks that are still outstanding.
