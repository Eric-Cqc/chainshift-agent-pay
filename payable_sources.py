"""Validate role-bound source attestations for a synthetic payable decision."""

from base64 import b64decode
from binascii import Error as Base64Error
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from primitives import canonical_json_bytes, report_fingerprint, verify_issuer_signature
from payable_exception import preview_payable_exception


SIGNED_PAYABLE_NAMESPACE = 'chainshift-payable-evidence-v1'


def preview_signed_payable(packet, *, trusted_signers, issuers):
    """Read a signed fixture using trust and issuer roles configured outside the packet."""
    if not isinstance(packet, dict) or set(packet) != {'case_id', 'currency', 'as_of', 'events'}:
        raise ValueError('signed review requires case_id, currency, as_of and events')
    if not isinstance(packet['case_id'], str) or packet['currency'] != 'CNY':
        raise ValueError('valid synthetic case and currency required')
    wrapped = packet['events']
    if not isinstance(wrapped, list) or len(wrapped) > 64:
        raise ValueError('signed intake supports at most 64 evidence records')
    facts, proofs = [], []
    with TemporaryDirectory(prefix='chainshift-payable-signature-') as directory:
        signature_file = Path(directory) / 'source.sig'
        for row in wrapped:
            if not isinstance(row, dict) or set(row) != {'issuer', 'event', 'signature_b64'}:
                raise ValueError('source attestation fields must be exact')
            event, issuer, encoded = row['event'], row['issuer'], row['signature_b64']
            kind = event.get('kind') if isinstance(event, dict) else None
            if (not isinstance(kind, str) or not isinstance(issuer, str)
                    or issuer != issuers.get(kind)):
                raise ValueError('issuer is not the trusted owner of this evidence type')
            if not isinstance(encoded, str) or not 1 <= len(encoded) <= 4096:
                raise ValueError('invalid source signature size')
            try:
                signature = b64decode(encoded, validate=True)
            except (Base64Error, ValueError) as error:
                raise ValueError('invalid source signature encoding') from error
            claims = {'case_id': packet['case_id'], 'currency': packet['currency'],
                      'event': event, 'issuer': issuer}
            signature_file.write_bytes(signature)
            verified = verify_issuer_signature(canonical_json_bytes(claims), signature=signature_file,
                                               trusted_signers=trusted_signers, signer=issuer,
                                               namespace=SIGNED_PAYABLE_NAMESPACE)
            facts.append(event)
            proofs.append({'event_id': event.get('event_id'), 'issuer': issuer,
                           'attestation_sha256': verified['packet_sha256'],
                           'signature_sha256': sha256(signature).hexdigest()})
    decision = preview_payable_exception({**packet, 'events': facts})
    visible_ids = {event['event_id'] for event in decision['evidence']}
    proofs_by_id = {}
    for proof in proofs:
        key = proof['event_id']
        if key in visible_ids:
            if key in proofs_by_id and proofs_by_id[key] != proof:
                raise ValueError('event has conflicting attestations')
            proofs_by_id[key] = proof
    proofs = [proofs_by_id[key] for key in sorted(proofs_by_id)]
    return {'mode': 'signed_synthetic_read_only', 'decision': decision, 'attestations': proofs,
            'attestations_fingerprint': report_fingerprint(proofs)}
