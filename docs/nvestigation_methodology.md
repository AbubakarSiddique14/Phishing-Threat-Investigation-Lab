# Phishing Email Investigation Methodology

## 1. Purpose

This document describes the process followed during the investigation of a suspicious email impersonating Banco Bradesco and the Livelo rewards program.

The objective was to examine the email, identify suspicious indicators, and document the findings.

## 2. Investigation Process

### Step 1 – Email Collection

An `.eml` email sample was collected and stored in the project's `samples` folder for analysis.

### Step 2 – Header Examination

The email headers were examined to identify:

- Sender and recipient addresses
- Email subject and date
- Return-Path
- Message-ID
- Received headers
- Sending IP information

### Step 3 – Authentication Analysis

The available SPF, DKIM, and DMARC results were reviewed to understand the email authentication status.

Temporary authentication errors were treated separately from definitive failures.

### Step 4 – URL Extraction

A Python script was developed to extract URLs from the email body.

The extracted URLs were reviewed to identify the redemption destination and other resources.

### Step 5 – IOC Identification

The suspicious redemption domain was identified and classified using a basic rule-based approach.

URLs were defanged before being included in the investigation output.

### Step 6 – Reporting

The findings were documented in an investigation report and summary.

The Python script also generated CSV and text files containing extracted evidence.

## 3. Tools Used

- Python
- Visual Studio Code
- PowerShell
- Python email parsing library
- CSV

## 4. Investigation Limitations

The investigation focused on email content, headers, authentication results, and basic IOC extraction.

Live URL reputation checks, domain registration analysis, and sandbox testing were not performed.

## 5. Outcome

The available evidence supported classifying the email as likely phishing.

The findings and supporting artifacts were saved in the project for further review.