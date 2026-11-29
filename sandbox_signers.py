"""Local simulation issuers. No external or production signers reside here."""

from base64 import b64decode, b64encode
from hashlib import sha256
from subprocess import DEVNULL, PIPE, run

from payable_sources import SIGNED_PAYABLE_NAMESPACE
from primitives import canonical_json_bytes

PARTNER_ISSUER = "partner-warehouse"


def read_partner_key(path):
    parts = path.read_text(encoding="ascii").split()
    if len(parts) < 2 or parts[0] != "ssh-ed25519":
        raise ValueError("warehouse public key must use OpenSSH Ed25519 format")
    data = b64decode(parts[1], validate=True)
    if len(data) != 51 or not data.startswith(b"\0\0\0\x0bssh-ed25519\0\0\0 "):
        raise ValueError("warehouse public key is invalid")
    return " ".join(parts[:2]), sha256(data).hexdigest()


class SandboxSigners:
    issuers = {
        "purchase_order": "sim-purchasing",
        "accepted_receipt": "sim-warehouse",
        "receipt_reversal": "sim-warehouse",
        "invoice": "sim-supplier",
        "verified_prepayment": "sim-bank",
    }

    def __init__(self, directory, *, warehouse_pubkey=None):
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.directory = directory
        self.trust_path = directory / "allowed_signers"
        self.issuers = dict(type(self).issuers)
        self.partner_key_id = None
        partner_line = None
        if warehouse_pubkey is not None:
            pubkey, self.partner_key_id = read_partner_key(warehouse_pubkey)
            self.issuers["receipt_reversal"] = PARTNER_ISSUER
            partner_line = f"{PARTNER_ISSUER} {pubkey}"
        if not self.trust_path.exists():
            lines = []
            for issuer in sorted(set(self.issuers.values())):
                if issuer == PARTNER_ISSUER:
                    lines.append(partner_line)
                    continue
                key = directory / issuer
                if not key.exists():
                    run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
                        check=True, timeout=10, stdout=DEVNULL, stderr=DEVNULL)
                public = key.with_suffix(".pub").read_text().split()
                lines.append(" ".join([issuer, *public[:2]]))
            self.trust_path.write_text("\n".join(lines) + "\n")
        pinned = [line for line in self.trust_path.read_text().splitlines() if line.startswith(PARTNER_ISSUER + " ")]
        if pinned != ([partner_line] if partner_line else []):
            raise ValueError("warehouse public key does not match the pinned state")

    def sign(self, case_id, event):
        issuer = self.issuers[event["kind"]]
        if issuer == PARTNER_ISSUER:
            raise ValueError("the warehouse correction must be signed by its independent holder")
        claims = {"case_id": case_id, "currency": "CNY", "event": event, "issuer": issuer}
        result = run(["ssh-keygen", "-Y", "sign", "-f", str(self.directory / issuer),
                      "-n", SIGNED_PAYABLE_NAMESPACE], input=canonical_json_bytes(claims),
                     stdout=PIPE, stderr=DEVNULL, timeout=10, check=True)
        return {"issuer": issuer, "event": event, "signature_b64": b64encode(result.stdout).decode()}
