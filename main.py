import os
import re
import base64

from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import InstalledAppFlow
from googleapiclient.discovery import build

SCOPES = ['https://www.googleapis.com/auth/gmail.readonly']

TRUSTED_DOMAINS = [
    "google.com",
    "gmail.com",
    "amazon.com",
    "amazon.in",
    "linkedin.com",
    "microsoft.com",
    "srmist.edu.in"
]

URGENCY_WORDS = [
    "urgent",
    "act now",
    "verify now",
    "immediately",
    "account suspended"
]

PAYMENT_WORDS = [
    "payment",
    "upi",
    "bank transfer",
    "pay now",
    "gift card",
    "bitcoin"
]


def gmail_service():
    creds = None

    if os.path.exists("token.json"):
        creds = Credentials.from_authorized_user_file(
            "token.json", SCOPES
        )

    if not creds or not creds.valid:
        if creds and creds.expired and creds.refresh_token:
            creds.refresh(Request())
        else:
            flow = InstalledAppFlow.from_client_secrets_file(
                "credentials.json",
                SCOPES
            )
            creds = flow.run_local_server(port=0)

        with open("token.json", "w") as token:
            token.write(creds.to_json())

    return build("gmail", "v1", credentials=creds)


def extract_body(payload):

    if "parts" in payload:
        for part in payload["parts"]:
            if part["mimeType"] == "text/plain":
                data = part["body"].get("data")

                if data:
                    return base64.urlsafe_b64decode(
                        data.encode()
                    ).decode("utf-8", errors="ignore")

    data = payload.get("body", {}).get("data")

    if data:
        return base64.urlsafe_b64decode(
            data.encode()
        ).decode("utf-8", errors="ignore")

    return ""


def calculate_trust_score(sender, subject, body):

    score = 100
    reasons = []

    text = (subject + " " + body).lower()

    # Domain check
    domain = sender.split("@")[-1].replace(">", "").lower()

    if domain not in TRUSTED_DOMAINS:
        score -= 30
        reasons.append("Unknown sender domain")

    # Urgency phrases
    for word in URGENCY_WORDS:
        if word.lower() in text:
            score -= 20
            reasons.append(f"Urgency phrase found: {word}")

    # Payment phrases
    for word in PAYMENT_WORDS:
        if word.lower() in text:
            score -= 25
            reasons.append(f"Payment-related term found: {word}")

    # Link count
    links = re.findall(r'https?://\S+', body)

    if len(links) > 2:
        score -= 15
        reasons.append("Contains multiple links")

    # ALL CAPS subject
    if subject.isupper() and len(subject) > 5:
        score -= 10
        reasons.append("Subject is in ALL CAPS")

    score = max(0, min(score, 100))

    if score >= 80:
        status = "SAFE"
    elif score >= 60:
        status = "LIKELY GENUINE"
    elif score >= 40:
        status = "SUSPICIOUS"
    else:
        status = "FRAUD"

    return {
        "trust_score": score,
        "status": status,
        "reasons": reasons
    }


def analyze_latest_emails():

    service = gmail_service()

    results = service.users().messages().list(
        userId="me",
        maxResults=10
    ).execute()

    messages = results.get("messages", [])

    for index, msg in enumerate(messages, start=1):

        message = service.users().messages().get(
            userId="me",
            id=msg["id"],
            format="full"
        ).execute()

        sender = "Unknown"
        subject = "No Subject"

        headers = message["payload"]["headers"]

        for header in headers:
            if header["name"] == "From":
                sender = header["value"]

            elif header["name"] == "Subject":
                subject = header["value"]

        body = extract_body(message["payload"])

        result = calculate_trust_score(
            sender,
            subject,
            body
        )

        print("\n" + "=" * 80)
        print(f"EMAIL #{index}")
        print("=" * 80)
        
        print("\nTrust Score :", result["trust_score"])
        print("Status      :", result["status"])

        print("Sender      :", sender)
        print("Subject     :", subject)

        print("\nReasons:")
        if result["reasons"]:
            for reason in result["reasons"]:
                print(" -", reason)
        else:
            print(" - No suspicious indicators found")


if __name__ == "__main__":
    analyze_latest_emails()