from __future__ import annotations

import email
import html
import ipaddress
import re
from dataclasses import dataclass
from email import policy
from typing import Any
from urllib.parse import urlparse

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.naive_bayes import ComplementNB
from sklearn.pipeline import Pipeline

from training_data import TRAINING_SAMPLES

FREE_EMAIL_PROVIDERS = {
    "gmail.com",
    "outlook.com",
    "hotmail.com",
    "hotmail.fr",
    "yahoo.com",
    "yahoo.fr",
    "proton.me",
    "protonmail.com",
    "icloud.com",
    "gmx.com",
    "gmx.fr",
    "aol.com",
}

KNOWN_BRANDS = {
    "microsoft",
    "office",
    "outlook",
    "google",
    "gmail",
    "banque",
    "credit",
    "paypal",
    "amazon",
    "dhl",
    "ups",
    "fedex",
    "apple",
    "docusing",
    "linkedin",
    "whatsapp",
    "poste",
    "impots",
    "administration",
    "ministere",
}

SUSPICIOUS_TLDS = {
    ".top",
    ".xyz",
    ".click",
    ".shop",
    ".buzz",
    ".monster",
    ".rest",
    ".country",
    ".gq",
    ".tk",
    ".ml",
    ".cf",
}

SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.ly",
    "rb.gy",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
}

SUSPICIOUS_ATTACHMENTS = {
    ".exe",
    ".scr",
    ".js",
    ".vbs",
    ".bat",
    ".cmd",
    ".ps1",
    ".zip",
    ".rar",
    ".iso",
    ".html",
    ".htm",
    ".docm",
    ".xlsm",
    ".lnk",
}

URGENT_PATTERNS = [
    r"\burgent\b",
    r"immédiatement",
    r"immediatement",
    r"action requise",
    r"derni[eè]re tentative",
    r"dernier rappel",
    r"sous 24 heures",
    r"avant désactivation",
    r"avant suspension",
    r"final notice",
]

CREDENTIAL_PATTERNS = [
    r"mot de passe",
    r"password",
    r"identifiants?",
    r"identité",
    r"login",
    r"connexion",
    r"connectez-vous",
    r"v[ée]rifiez votre compte",
    r"confirmez votre compte",
    r"code mfa",
]

PAYMENT_PATTERNS = [
    r"virement",
    r"iban",
    r"carte bancaire",
    r"coordonn[ée]es bancaires",
    r"paiement",
    r"facture impay[ée]e",
    r"gift card",
    r"cartes? cadeau",
    r"amende",
    r"frais additionnels",
]

PRESSURE_PATTERNS = [
    r"ne t[ée]l[ée]phonez pas",
    r"ne pas appeler",
    r"confidentiel",
    r"discret",
    r"r[ée]pondez vite",
    r"tout de suite",
]

CLICK_PATTERNS = [
    r"cliquez ici",
    r"ouvrez la pi[eè]ce jointe",
    r"t[ée]l[ée]chargez",
    r"scannez ce qr code",
    r"activez le contenu",
    r"mettre [àa] jour vos informations",
]


@dataclass
class Finding:
    label: str
    details: str
    points: int


class PhishingDetector:
    def __init__(self) -> None:
        texts = [item["text"] for item in TRAINING_SAMPLES]
        labels = [item["label"] for item in TRAINING_SAMPLES]
        self.model = Pipeline(
            [
                (
                    "tfidf",
                    TfidfVectorizer(
                        lowercase=True,
                        strip_accents="unicode",
                        ngram_range=(1, 2),
                        min_df=1,
                    ),
                ),
                ("clf", ComplementNB(alpha=0.7)),
            ]
        )
        self.model.fit(texts, labels)

    def analyze(self, content: str, filename: str | None = None) -> dict[str, Any]:
        parsed = self._parse_email_content(content, filename)
        subject = parsed["subject"]
        sender = parsed["from"]
        reply_to = parsed["reply_to"]
        return_path = parsed["return_path"]
        body = parsed["body"]
        headers = parsed["headers"]
        attachments = parsed["attachments"]
        urls = self._extract_urls(body)

        findings: list[Finding] = []
        text_blob = f"{subject}\n{body}".strip()
        lowered = text_blob.lower()

        findings.extend(self._pattern_findings(lowered, URGENT_PATTERNS, "Ton urgent", 12))
        findings.extend(self._pattern_findings(lowered, CREDENTIAL_PATTERNS, "Demande d'identifiants", 18))
        findings.extend(self._pattern_findings(lowered, PAYMENT_PATTERNS, "Demande financière", 18))
        findings.extend(self._pattern_findings(lowered, PRESSURE_PATTERNS, "Pression psychologique", 14))
        findings.extend(self._pattern_findings(lowered, CLICK_PATTERNS, "Incitation au clic", 10))

        if urls:
            findings.append(Finding("Liens présents", f"{len(urls)} lien(s) détecté(s) dans le message.", 6))
        if len(urls) >= 3:
            findings.append(Finding("Beaucoup de liens", "Le message contient plusieurs liens, ce qui augmente le risque.", 8))

        findings.extend(self._analyze_urls(urls, sender))
        findings.extend(self._analyze_sender(sender, reply_to, return_path, subject))
        findings.extend(self._analyze_headers(headers))
        findings.extend(self._analyze_attachments(attachments, body))
        findings.extend(self._analyze_style(body))

        rule_score = min(sum(item.points for item in findings), 100)
        ml_probability = float(self.model.predict_proba([text_blob])[0][1])
        ml_score = round(ml_probability * 100)
        final_score = int(round((rule_score * 0.72) + (ml_score * 0.28)))

        if final_score >= 70:
            verdict = "Phishing probable"
            level = "high"
        elif final_score >= 45:
            verdict = "Message suspect"
            level = "medium"
        else:
            verdict = "Plutôt légitime"
            level = "low"

        sorted_findings = sorted(findings, key=lambda item: item.points, reverse=True)

        return {
            "verdict": verdict,
            "level": level,
            "score": final_score,
            "rule_score": rule_score,
            "ml_score": ml_score,
            "ml_probability": ml_probability,
            "subject": subject or "(aucun objet)",
            "from": sender or "(expéditeur inconnu)",
            "reply_to": reply_to or "(absent)",
            "return_path": return_path or "(absent)",
            "body_preview": body[:1200] if body else "(aucun contenu)",
            "urls": urls,
            "attachments": attachments,
            "findings": [
                {"label": item.label, "details": item.details, "points": item.points}
                for item in sorted_findings
            ],
        }

    def _parse_email_content(self, content: str, filename: str | None = None) -> dict[str, Any]:
        stripped = content.strip()
        looks_like_email = False
        if filename and filename.lower().endswith(".eml"):
            looks_like_email = True
        if re.search(r"^from:\s?.+", stripped, flags=re.IGNORECASE | re.MULTILINE):
            looks_like_email = True
        if re.search(r"^subject:\s?.+", stripped, flags=re.IGNORECASE | re.MULTILINE):
            looks_like_email = True

        if looks_like_email:
            message = email.message_from_string(content, policy=policy.default)
            body = self._extract_body_from_message(message)
            return {
                "subject": str(message.get("Subject", "")).strip(),
                "from": str(message.get("From", "")).strip(),
                "reply_to": str(message.get("Reply-To", "")).strip(),
                "return_path": str(message.get("Return-Path", "")).strip(),
                "body": body,
                "headers": {
                    "authentication_results": str(message.get("Authentication-Results", "")).strip(),
                    "received_spf": str(message.get("Received-SPF", "")).strip(),
                },
                "attachments": self._get_attachment_names(message),
            }

        return {
            "subject": "",
            "from": "",
            "reply_to": "",
            "return_path": "",
            "body": stripped,
            "headers": {"authentication_results": "", "received_spf": ""},
            "attachments": [],
        }

    def _extract_body_from_message(self, message: email.message.EmailMessage) -> str:
        parts: list[str] = []
        if message.is_multipart():
            for part in message.walk():
                content_type = part.get_content_type()
                disposition = str(part.get_content_disposition() or "")
                if disposition == "attachment":
                    continue
                if content_type == "text/plain":
                    try:
                        parts.append(part.get_content())
                    except Exception:
                        pass
                elif content_type == "text/html" and not parts:
                    try:
                        html_body = part.get_content()
                        parts.append(self._html_to_text(html_body))
                    except Exception:
                        pass
        else:
            try:
                if message.get_content_type() == "text/html":
                    return self._html_to_text(message.get_content())
                return str(message.get_content())
            except Exception:
                return ""
        return "\n".join(part for part in parts if part).strip()

    def _get_attachment_names(self, message: email.message.EmailMessage) -> list[str]:
        names: list[str] = []
        for attachment in message.iter_attachments():
            filename = attachment.get_filename()
            if filename:
                names.append(str(filename))
        return names

    def _html_to_text(self, html_content: str) -> str:
        text = re.sub(r"<script.*?>.*?</script>", " ", html_content, flags=re.DOTALL | re.IGNORECASE)
        text = re.sub(r"<style.*?>.*?</style>", " ", text, flags=re.DOTALL | re.IGNORECASE)
        text = re.sub(r"<[^>]+>", " ", text)
        return html.unescape(re.sub(r"\s+", " ", text)).strip()

    def _pattern_findings(self, text: str, patterns: list[str], label: str, points: int) -> list[Finding]:
        hits = []
        matched = []
        for pattern in patterns:
            found = re.findall(pattern, text, flags=re.IGNORECASE)
            if found:
                matched.extend(found)
        if matched:
            details = "Indices trouvés: " + ", ".join(sorted(set(matched))[:4])
            hits.append(Finding(label, details, points))
        return hits

    def _extract_urls(self, text: str) -> list[str]:
        return re.findall(r'https?://[^\s<>"\)]+', text, flags=re.IGNORECASE)

    def _extract_domain(self, value: str) -> str:
        match = re.search(r"@([A-Za-z0-9.-]+\.[A-Za-z]{2,})", value)
        if match:
            return match.group(1).lower()
        if value.startswith("http"):
            return urlparse(value).netloc.lower()
        return ""

    def _analyze_urls(self, urls: list[str], sender: str) -> list[Finding]:
        findings: list[Finding] = []
        sender_domain = self._extract_domain(sender)
        for url in urls[:8]:
            parsed = urlparse(url)
            domain = parsed.netloc.lower()
            if any(domain.endswith(shortener) or domain == shortener for shortener in SHORTENERS):
                findings.append(Finding("Lien raccourci", f"Le lien {domain} masque la destination réelle.", 18))
            if "xn--" in domain:
                findings.append(Finding("Domaine punycode", f"Le domaine {domain} peut imiter une marque via des caractères spéciaux.", 20))
            if self._is_ip_address(domain):
                findings.append(Finding("Lien vers une adresse IP", f"Le lien utilise une IP directe: {domain}", 20))
            if any(domain.endswith(tld) for tld in SUSPICIOUS_TLDS):
                findings.append(Finding("Extension de domaine douteuse", f"Le domaine {domain} utilise une extension souvent abusée.", 12))
            if sender_domain and domain and sender_domain not in domain and domain not in sender_domain:
                findings.append(Finding("Domaine différent de l'expéditeur", f"Le lien pointe vers {domain} alors que l'expéditeur semble être {sender_domain}.", 12))
        return findings

    def _analyze_sender(self, sender: str, reply_to: str, return_path: str, subject: str) -> list[Finding]:
        findings: list[Finding] = []
        sender_domain = self._extract_domain(sender)
        reply_domain = self._extract_domain(reply_to)
        return_domain = self._extract_domain(return_path)
        sender_lower = sender.lower()
        subject_lower = subject.lower()

        if sender_domain in FREE_EMAIL_PROVIDERS and any(brand in sender_lower or brand in subject_lower for brand in KNOWN_BRANDS):
            findings.append(Finding("Marque connue depuis email gratuit", f"L'expéditeur semble utiliser {sender_domain}, peu crédible pour un service officiel.", 16))

        if reply_domain and sender_domain and reply_domain != sender_domain:
            findings.append(Finding("Reply-To différent", f"Le Reply-To ({reply_domain}) est différent du domaine expéditeur ({sender_domain}).", 18))

        if return_domain and sender_domain and return_domain != sender_domain:
            findings.append(Finding("Return-Path différent", f"Le Return-Path ({return_domain}) diffère du domaine expéditeur ({sender_domain}).", 10))

        if not sender_domain:
            findings.append(Finding("Expéditeur peu clair", "Impossible d'identifier clairement le domaine expéditeur.", 8))

        return findings

    def _analyze_headers(self, headers: dict[str, str]) -> list[Finding]:
        findings: list[Finding] = []
        auth = (headers.get("authentication_results") or "").lower()
        spf = (headers.get("received_spf") or "").lower()

        if "spf=fail" in auth or spf.startswith("fail"):
            findings.append(Finding("SPF en échec", "L'authentification SPF a échoué.", 16))
        if "dkim=fail" in auth:
            findings.append(Finding("DKIM en échec", "La signature DKIM a échoué.", 16))
        if "dmarc=fail" in auth:
            findings.append(Finding("DMARC en échec", "La politique DMARC a échoué.", 16))
        if "spf=none" in auth or "dkim=none" in auth or "dmarc=none" in auth:
            findings.append(Finding("Authentification absente", "Les contrôles SPF, DKIM ou DMARC semblent absents.", 8))

        return findings

    def _analyze_attachments(self, attachments: list[str], body: str) -> list[Finding]:
        findings: list[Finding] = []
        for attachment in attachments:
            lower = attachment.lower()
            for ext in SUSPICIOUS_ATTACHMENTS:
                if lower.endswith(ext):
                    findings.append(Finding("Pièce jointe risquée", f"La pièce jointe {attachment} peut être dangereuse ({ext}).", 20))
                    break

        if re.search(r"\.zip\b|\.exe\b|\.html\b|\.docm\b|\.xlsm\b", body, flags=re.IGNORECASE):
            findings.append(Finding("Référence à une pièce jointe sensible", "Le mail mentionne un fichier potentiellement dangereux.", 14))

        return findings

    def _analyze_style(self, body: str) -> list[Finding]:
        findings: list[Finding] = []
        upper_ratio = self._uppercase_ratio(body)
        exclamations = body.count("!")
        if upper_ratio > 0.25 and len(body) > 60:
            findings.append(Finding("Style agressif", "Le message contient beaucoup de MAJUSCULES, fréquent dans les arnaques.", 6))
        if exclamations >= 3:
            findings.append(Finding("Ponctuation excessive", "Le message abuse des points d'exclamation.", 4))
        return findings

    def _uppercase_ratio(self, text: str) -> float:
        letters = [c for c in text if c.isalpha()]
        if not letters:
            return 0.0
        upper = sum(1 for c in letters if c.isupper())
        return upper / len(letters)

    def _is_ip_address(self, domain: str) -> bool:
        try:
            ipaddress.ip_address(domain)
            return True
        except ValueError:
            return False
