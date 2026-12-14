# Phishing Email Investigation Lab

## About the Project

This project focuses on investigating a phishing email using basic email analysis techniques and Python.

I used a real-world phishing email sample impersonating Banco Bradesco and the Livelo rewards program. The goal was to examine the email, identify suspicious indicators, and automate some parts of the investigation.

## Objectives

- Examine email headers.
- Identify suspicious URLs and IP addresses.
- Review SPF, DKIM, and DMARC results.
- Extract and classify indicators of compromise (IOCs).
- Generate investigation reports using Python.

## Tools Used

- Python 3
- Visual Studio Code
- PowerShell
- Python standard libraries

## Project Structure

```text
Phishing-Threat-Investigation-Lab/
│
├── samples/
│   └── bradesco_livelo_phishing.eml
│
├── src/
│   └── email_analyzer.py
│
├── investigations/
│   ├── bradesco_livelo_investigation_report.md
│   └── investigation_summary.md
│
├── output/
│   ├── extracted_iocs.csv
│   ├── email_headers.txt
│   └── authentication_analysis.txt
│
├── screenshots/
│
├── docs/
│
├── README.md
└── requirements.txt
```

## How to Run

1. Clone or download this repository.
2. Make sure Python 3 is installed.
3. Place the `.eml` sample inside the `samples` folder.
4. Open the project directory in PowerShell.
5. Run the analyzer:

```powershell
python src/email_analyzer.py
```

The generated reports will be saved in the `output` folder.

## Investigation Findings

The investigated email contained several suspicious characteristics:

- Impersonation of Banco Bradesco and Livelo.
- An urgent claim about expiring reward points.
- A redemption link pointing to an unrelated domain.
- SPF and DMARC temporary authentication errors.
- No DKIM signature reported by the receiving system.

The email was assessed as likely phishing based on the available evidence.

## Limitations

- No live URL reputation checks were performed.
- No domain registration or infrastructure investigation was performed.
- No sandbox analysis was performed.
- The Python script performs basic extraction and rule-based classification.

## Disclaimer

This project was created for educational and cybersecurity learning purposes. The email sample was analyzed without visiting its suspicious destination.