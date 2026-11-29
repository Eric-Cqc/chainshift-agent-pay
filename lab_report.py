"""Offline laboratory report signing and independent attachment verification."""

from base64 import b64decode, b64encode
from datetime import datetime
from hashlib import sha256
from pathlib import Path
import re
from subprocess import DEVNULL, PIPE, run
from tempfile import TemporaryDirectory

from pydantic import BaseModel, ConfigDict, Field

from primitives import canonical_json_bytes, verify_issuer_signature
from sandbox_signers import read_partner_key

NAMESPACE = "chainshift-sim-lab-report"
MAX_PDF = 1_000_000
MAX_ENVELOPE = 1_390_000
SIM_IDENTIFIER = r"^SIM-[A-Za-z0-9_-]{1,100}$"


class LabClaims(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    case_id: str = Field(pattern=SIM_IDENTIFIER)
    order_id: str = Field(pattern=SIM_IDENTIFIER)
    merchant_id: str = Field(pattern=SIM_IDENTIFIER)
    quote_fingerprint: str = Field(pattern=r"^[a-f0-9]{64}$")
    linked_trade_no: str = Field(pattern=SIM_IDENTIFIER)
    batch: str = Field(pattern=r"^[A-Z0-9-]{1,64}$")
    report_id: str = Field(pattern=SIM_IDENTIFIER)
    sample_ids: list[str] = Field(min_length=1, max_length=100)
    finding: str = Field(min_length=1, max_length=500)
    issued_at: str = Field(max_length=40)
    pdf_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")


class LabReportEnvelope(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    claims: LabClaims
    signature_b64: str = Field(min_length=1, max_length=4096)
    pdf_b64: str = Field(min_length=1, max_length=1_333_336)


def checked_report(claims, pdf):
    expected = LabClaims.model_validate(claims).model_dump()
    samples = expected["sample_ids"]
    if (datetime.fromisoformat(expected["issued_at"]).utcoffset() is None
            or len(samples) != len(set(samples))
            or any(not re.fullmatch(SIM_IDENTIFIER, row) for row in samples)
            or not expected["finding"].strip() or not 1 <= len(pdf) <= MAX_PDF
            or not re.match(rb"%PDF-(?:1\.[0-7]|2\.0)[\r\n]", pdf) or not pdf.rstrip().endswith(b"%%EOF")
            or sha256(pdf).hexdigest() != expected["pdf_sha256"]):
        raise ValueError("invalid laboratory report claims or original PDF")
    return expected


def sign_lab_report(claims, pdf, key):
    signed = checked_report({**claims, "pdf_sha256": sha256(pdf).hexdigest()}, pdf)
    signature = run(["ssh-keygen", "-Y", "sign", "-f", str(key), "-n", NAMESPACE],
                    input=canonical_json_bytes(signed), stdout=PIPE, stderr=DEVNULL, timeout=10, check=True)
    return {"claims": signed, "signature_b64": b64encode(signature.stdout).decode("ascii"),
            "pdf_b64": b64encode(pdf).decode("ascii")}


class LabReportTrust:
    def __init__(self, public_keys):
        if any(not re.fullmatch(SIM_IDENTIFIER, merchant) for merchant in public_keys):
            raise ValueError("only synthetic merchant IDs are supported")
        self.keys = {merchant: read_partner_key(Path(key)) for merchant, key in public_keys.items()}

    @property
    def ids(self):
        return {merchant: key_id for merchant, (_, key_id) in self.keys.items()}

    def verify(self, claims, pdf, signature_b64):
        signed = checked_report(claims, pdf)
        issuer = signed["merchant_id"]
        if issuer not in self.keys:
            raise ValueError("laboratory issuer is not trusted")
        public, key_id = self.keys[issuer]
        signature = b64decode(signature_b64, validate=True)
        with TemporaryDirectory() as temporary:
            allowed = Path(temporary) / "allowed_signers"
            detached = allowed.with_name("report.sig")
            allowed.write_text(f"{issuer} {public}\n")
            detached.write_bytes(signature)
            verify_issuer_signature(canonical_json_bytes(signed), signature=detached, trusted_signers=allowed,
                                    signer=issuer, namespace=NAMESPACE)
        return {"claims": signed, "signature_b64": signature_b64, "issuer_key_id": key_id}


if __name__ == "__main__":
    import argparse
    import json

    parser = argparse.ArgumentParser(description=__doc__)
    operations = parser.add_subparsers(dest="operation", required=True)
    signer = operations.add_parser("sign")
    signer.add_argument("claims", type=Path)
    signer.add_argument("pdf", type=Path)
    signer.add_argument("key", type=Path)
    signer.add_argument("output", type=Path)
    signer.add_argument("--confirm-reviewed", action="store_true", required=True)
    verifier = operations.add_parser("verify")
    verifier.add_argument("proof", type=Path)
    verifier.add_argument("pdf", type=Path)
    verifier.add_argument("public_key", type=Path)
    args = parser.parse_args()
    if args.operation == "sign":
        claims = json.loads(args.claims.read_text())
        envelope = sign_lab_report(claims, args.pdf.read_bytes(), args.key)
        with args.output.open("x", encoding="utf-8") as output:
            json.dump(envelope, output, ensure_ascii=False, indent=2)
    else:
        proof = json.loads(args.proof.read_text())
        trust = LabReportTrust({proof["claims"]["merchant_id"]: args.public_key})
        checked = trust.verify(proof["claims"], args.pdf.read_bytes(), proof["signature_b64"])
        if checked != proof:
            parser.error("proof does not match the independently trusted original")
        print(json.dumps({"verified": True, "report_id": checked["claims"]["report_id"],
                          "pdf_sha256": checked["claims"]["pdf_sha256"]}))
