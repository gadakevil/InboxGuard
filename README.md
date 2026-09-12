InboxGuard

InboxGuard is a system that analyzes recent Gmail emails and identifies whether they are genuine, spam, suspicious, or potentially fraudulent.
InboxGuard was supposed to be an AI-based system, but the project was not fully completed. So we decided to conclude it.

How It Works- 
 User  →  InboxGuard Website  →  Gmail Authentication  →  Fetch Latest 10 Emails  →  Email Analysis  →  Trust Score Shown

The system evaluates each email using factors such as:
* Sender email ID
* Sender domain
* Suspicious or urgent language
* Payment requests
* External links
* Repeated/duplicate patterns
* Other indicators of phishing or fraud
Based on these factors, InboxGuard generates a Trust Score (0–100%) and categorizes the email.

Tech Stack
Python — Email analysis & risk evaluation
Gmail API — Fetching emails
Google OAuth 2.0 — Secure authentication
AI/LLM — Generating explanations
React.js — Web interface
FastAPI — Backend

Example-
Trust Score: 25%
Status: 🚨 Potential Fraud
Reason: The sender uses an unfamiliar domain, the email contains urgent language, and it requests a payment.
