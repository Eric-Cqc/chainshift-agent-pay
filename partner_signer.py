"""Offline warehouse signer. It sends no data and operates on operator-supplied files."""

from base64 import b64encode
from datetime import datetime, timezone
import json
from pathlib import Path
from subprocess import DEVNULL, PIPE, run

from payable_sources import SIGNED_PAYABLE_NAMESPACE
from primitives import canonical_json_bytes, report_fingerprint


def sign_challenge(challenge, key):
    context, claims = challenge["context"], challenge["claims"]
    event = claims["event"]
    expected = report_fingerprint(context)
    if (challenge["challenge_id"] != expected or event["event_id"] != "REV-" + expected.upper()[:48]
            or event["kind"] != "receipt_reversal" or claims["case_id"] != context["case_id"]
            or claims["currency"] != "CNY" or claims["issuer"] != "partner-warehouse"
            or event["facts"] != context["correction"]):
        raise ValueError("invalid signing challenge or correction")
    if datetime.fromisoformat(context["expires_at"]) <= datetime.now(timezone.utc):
        raise ValueError("challenge has expired")
    signature = run(["ssh-keygen", "-Y", "sign", "-f", str(key), "-n", SIGNED_PAYABLE_NAMESPACE],
                    input=canonical_json_bytes(claims), stdout=PIPE, stderr=DEVNULL, timeout=10, check=True)
    return {"challenge_id": expected, "signature_b64": b64encode(signature.stdout).decode("ascii")}


def main():
    import argparse

    parser = argparse.ArgumentParser(description="Sign a reviewed correction using the warehouse-held key")
    parser.add_argument("challenge", type=Path)
    parser.add_argument("key", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--confirm-reviewed", action="store_true", required=True,
                        help="Confirm that you compared the source records and all challenge fields before signing")
    args = parser.parse_args()
    challenge = json.loads(args.challenge.read_text())
    signature = sign_challenge(challenge, args.key)
    with args.output.open("x", encoding="utf-8") as destination:
        json.dump(signature, destination, ensure_ascii=False, indent=2)
        destination.write("\n")


if __name__ == "__main__":
    main()
