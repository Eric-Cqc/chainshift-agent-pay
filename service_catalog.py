"""Compare simulated reinspection offers and bind them to the case evidence."""

from datetime import datetime, timedelta, timezone

from demo import EXCEPTION, review_order
from primitives import report_fingerprint


LEGACY_QUOTE = {
    "quote_id": "SIM-LAB-QUOTE-9202", "merchant_id": "SIM-INDEPENDENT-LAB",
    "case_id": EXCEPTION, "service": "工业芯片第三方批次复检",
    "batch": "WX7-24B", "currency": "CNY", "amount_minor": 99_000,
}

CAPABILITY = "chip_batch_reinspection"
PROVIDERS = (
    {"merchant_id": LEGACY_QUOTE["merchant_id"], "merchant_name": "华辰独立检测",
     "capability": CAPABILITY, "unit_limit": 100, "eta_hours": 8, "amount_minor": 99_000, "available": True},
    {"merchant_id": "SIM-REGIONAL-LAB", "merchant_name": "联创工业材料实验室",
     "capability": CAPABILITY, "unit_limit": 50, "eta_hours": 24, "amount_minor": 79_000, "available": True},
    {"merchant_id": "SIM-VISUAL-CHECK", "merchant_name": "远通来料外观快检",
     "capability": "visual_sorting", "unit_limit": 100, "eta_hours": 4, "amount_minor": 49_000, "available": True},
    {"merchant_id": "SIM-VALUATION-LAB", "merchant_name": "嘉域检测",
     "capability": CAPABILITY, "unit_limit": 20, "eta_hours": 30, "amount_minor": 68_000, "available": False},
)
ISSUE_INTERVAL = timedelta(minutes=5)
VALIDITY = timedelta(minutes=15)
OFFER_PREFIX = "SIM-REINSPECT-"


def quote_now():
    return datetime.now(timezone.utc)


def quote_window(instant):
    return instant.replace(minute=instant.minute // 5 * 5, second=0, microsecond=0)


def discover(head, issued_at, report_issuers=None):
    case = head["case_id"]
    target = review_order(case)
    correction = next((item for item in head["intake"] if item["status"] == "signed"), None)
    requirements = {"batch": target["batch"], "quantity": correction["quantity"] if correction else target["accepted_quantity"],
                    "currency": "CNY", "capability": CAPABILITY, "max_amount_minor": 150_000, "max_eta_hours": 24}
    scope = {"case_id": case, "case_revision": head["revision"], "evidence_fingerprint": head["evidence_fingerprint"],
             "attestations_fingerprint": head["attestations_fingerprint"], "requirements": requirements}
    offers, excluded = [], []
    for provider in PROVIDERS:
        reasons = []
        if provider["capability"] != CAPABILITY:
            reasons.append("CAPABILITY_MISMATCH")
        if provider["unit_limit"] < requirements["quantity"]:
            reasons.append("QUANTITY_UNSUPPORTED")
        if provider["eta_hours"] > requirements["max_eta_hours"]:
            reasons.append("ETA_EXCEEDED")
        if provider["amount_minor"] > requirements["max_amount_minor"]:
            reasons.append("BUDGET_EXCEEDED")
        if not provider["available"]:
            reasons.append("CAPACITY_UNAVAILABLE")
        if report_issuers is not None and provider["merchant_id"] not in report_issuers:
            reasons.append("REPORT_ISSUER_NOT_CONFIGURED")
        identity = {key: provider[key] for key in ("merchant_id", "merchant_name")}
        if reasons:
            excluded.append({**identity, "reason_codes": reasons})
            continue
        quote = {**identity, "case_id": case, "service": LEGACY_QUOTE["service"], "batch": target["batch"],
                 "currency": "CNY", "amount_minor": provider["amount_minor"], "eta_hours": provider["eta_hours"],
                 "quantity": requirements["quantity"], "expires_at": (issued_at + VALIDITY).isoformat(),
                 "mode": "simulation"}
        if report_issuers is not None:
            quote["report_issuer_key_id"] = report_issuers[provider["merchant_id"]]
        quote_id = OFFER_PREFIX + report_fingerprint({"scope": scope, "quote": quote})[:24].upper()
        offers.append({**quote, "quote_id": quote_id})
    offers.sort(key=lambda quote: (quote["eta_hours"], quote["amount_minor"], quote["merchant_id"]))
    return {"mode": "simulation", "requirements": requirements, "offers": offers, "excluded": excluded,
            "recommended_quote_id": offers[0]["quote_id"] if offers else None}


def legacy_available(discovery):
    return any(all(offer[key] == LEGACY_QUOTE[key] for key in ("merchant_id", "batch", "currency", "amount_minor"))
               for offer in discovery["offers"])
