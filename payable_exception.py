"""Replay a synthetic PO, receipt, invoice and bank snapshot as of a decision cutoff."""

from datetime import datetime, timezone
import json
import re
from secrets import token_hex

from primitives import canonical_json_bytes, report_fingerprint, transaction


_CASE_ID = re.compile(r'SIM-PO-[0-9]{4,12}\Z')
_EVENT_ID = re.compile(r'[A-Z][A-Z0-9_-]{0,63}\Z')
_EVENT_FIELDS = {
    'purchase_order': {'quantity', 'unit_price_minor', 'allow_partial'},
    'accepted_receipt': {'quantity'},
    'receipt_reversal': {'quantity', 'reverses'},
    'invoice': {'quantity', 'unit_price_minor'},
    'verified_prepayment': {'amount_minor'},
}
_SINGLETONS = ('purchase_order', 'invoice', 'verified_prepayment')


def _parse_time(raw, label):
    if not isinstance(raw, str):
        raise ValueError(f'{label} must be an ISO timestamp with an offset')
    try:
        stamp = datetime.fromisoformat(raw)
    except ValueError as error:
        raise ValueError(f'{label} must be an ISO timestamp with an offset') from error
    if stamp.utcoffset() is None:
        raise ValueError(f'{label} requires a timezone offset')
    return stamp


def _integer(value, label, *, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f'{label} must be an integer between {low} and {high}')
    return value


def _validated_events(raw_events, cutoff):
    if not isinstance(raw_events, list) or len(raw_events) > 2000:
        raise ValueError('events must be a list of at most 2000 records')
    known = {}
    for row in raw_events:
        if not isinstance(row, dict) or set(row) != {'event_id', 'kind', 'occurred_at', 'observed_at', 'facts'}:
            raise ValueError('event fields must be exact')
        identifier, kind, facts = row['event_id'], row['kind'], row['facts']
        if not isinstance(identifier, str) or not _EVENT_ID.fullmatch(identifier):
            raise ValueError('invalid event ID')
        if not isinstance(kind, str) or kind not in _EVENT_FIELDS:
            raise ValueError('unrecognized event kind')
        occurred_at = _parse_time(row['occurred_at'], 'occurred_at')
        observed_at = _parse_time(row['observed_at'], 'observed_at')
        if occurred_at > observed_at:
            raise ValueError('an event cannot be observed before it occurred')
        if observed_at > cutoff:
            continue
        if not isinstance(facts, dict) or set(facts) != _EVENT_FIELDS[kind]:
            raise ValueError(f'{kind} facts must match their evidence type')
        if 'quantity' in facts:
            _integer(facts['quantity'], 'quantity', low=1, high=1_000_000)
        if 'unit_price_minor' in facts:
            _integer(facts['unit_price_minor'], 'unit_price_minor', low=1, high=1_000_000_000)
        if kind == 'purchase_order' and type(facts['allow_partial']) is not bool:
            raise ValueError('allow_partial must state the contract permission')
        if kind == 'receipt_reversal' and not isinstance(facts['reverses'], str):
            raise ValueError('receipt reversal requires an earlier receipt ID')
        if kind == 'verified_prepayment':
            _integer(facts['amount_minor'], 'verified prepayment', low=0, high=1_000_000_000_000)
        if identifier in known and known[identifier][1] != row:
            raise ValueError(f'event ID conflicts: {identifier}')
        known[identifier] = (occurred_at, row)
    return sorted(known.values(), key=lambda item: (item[0], item[1]['event_id']))


def _replay_evidence(entries):
    documents = {}
    receipt_quantities = {}
    for _, row in entries:
        kind, identifier, facts = row['kind'], row['event_id'], row['facts']
        if kind in _SINGLETONS:
            if kind in documents:
                raise ValueError(f'multiple active {kind} records require independent reconciliation')
            documents[kind] = facts
        elif kind == 'accepted_receipt':
            receipt_quantities[identifier] = facts['quantity']
        else:
            original = facts['reverses']
            if original not in receipt_quantities:
                raise ValueError('receipt reversal requires an earlier receipt ID')
            if facts['quantity'] > receipt_quantities[original]:
                raise ValueError('receipt reversal exceeds the unrevoked quantity')
            receipt_quantities[original] -= facts['quantity']
    return documents, receipt_quantities


def preview_payable_exception(payload):
    """Return a reviewable amount and blockers. Never authorize a payment or a write."""
    if not isinstance(payload, dict) or set(payload) != {'case_id', 'currency', 'as_of', 'events'}:
        raise ValueError('payable preview requires case_id, currency, as_of and events')
    case_id = payload['case_id']
    if not isinstance(case_id, str) or not _CASE_ID.fullmatch(case_id) or payload['currency'] != 'CNY':
        raise ValueError('payable preview requires one synthetic SIM-PO case in CNY')
    cutoff = _parse_time(payload['as_of'], 'as_of')
    entries = _validated_events(payload['events'], cutoff)
    documents, quantities = _replay_evidence(entries)
    contract = documents.get('purchase_order')
    invoice = documents.get('invoice')
    bank = documents.get('verified_prepayment')
    accepted = sum(quantities.values())
    billed = invoice['quantity'] * invoice['unit_price_minor'] if invoice else None
    prepaid = bank['amount_minor'] if bank else None
    blockers = [
        code for present, code in (
            (contract is not None, 'missing_purchase_order'),
            (invoice is not None, 'missing_invoice'),
            (bank is not None, 'missing_bank_verification'),
            (accepted > 0, 'no_current_accepted_quantity'),
        ) if not present
    ]
    matched = 0
    if contract and invoice:
        if accepted > contract['quantity']:
            blockers.append('receipt_exceeds_purchase_order')
        elif contract['unit_price_minor'] != invoice['unit_price_minor']:
            blockers.append('unit_price_dispute')
        else:
            matched = min(accepted, invoice['quantity']) * contract['unit_price_minor']
        if matched < billed and not contract['allow_partial']:
            blockers.append('partial_settlement_unauthorized')
    applied = min(matched, prepaid) if prepaid is not None else None
    amount_under_review = max(matched - prepaid, 0) if prepaid is not None else None
    disputed = billed - matched if billed is not None else None
    evidence = [row for _, row in entries]
    identity = {'case_id': case_id, 'currency': 'CNY', 'as_of': payload['as_of'], 'events': evidence}

    status = 'held' if blockers else 'partial_review_required' if disputed else 'review_required'
    return {
        'mode': 'synthetic_read_only',
        'case_id': case_id,
        'currency': 'CNY',
        'as_of': payload['as_of'],
        'status': status,
        'blockers': blockers,
        'purchase_order_quantity': contract['quantity'] if contract else None,
        'accepted_quantity': accepted,
        'invoice_minor': billed,
        'matched_invoice_minor': matched if billed is not None else None,
        'disputed_invoice_minor': disputed,
        'verified_prepayment_minor': prepaid,
        'applied_prepayment_minor': applied,
        'unapplied_prepayment_minor': prepaid - applied if applied is not None else None,
        'verified_payable_minor': 0 if blockers else amount_under_review,
        'evidence_fingerprint': report_fingerprint(identity),
        'evidence': [{'event_id': row['event_id'], 'kind': row['kind'], 'observed_at': row['observed_at'],
                      'event_sha256': report_fingerprint(row)} for row in evidence],
        'may_pay': False,
        'may_write_erp': False,
    }


class PayableRevisionConflict(ValueError):
    """A newer review version won the compare-and-swap."""


class PayableDecisionNotFound(ValueError):
    """The specified review is not in this case's journal."""


class PayableAuthorizationError(ValueError):
    """A simulated release no longer has an unused and current approval."""


class PayableCaseJournal:
    """Store immutable synthetic decisions and derive eligibility from the latest one."""

    def __init__(self, path, *, trusted_signers=None, issuers=None):
        if (trusted_signers is None) != (issuers is None):
            raise ValueError('trusted signers and roles must be set together')
        self.path = path
        self.trusted_signers = trusted_signers
        self.issuers = dict(issuers) if issuers is not None else None
        with transaction(self.path) as db:
            db.execute('''CREATE TABLE IF NOT EXISTS payable_decisions (
                case_id TEXT NOT NULL,
                revision INTEGER NOT NULL,
                fingerprint TEXT NOT NULL,
                previous_fingerprint TEXT,
                decision BLOB NOT NULL,
                PRIMARY KEY (case_id, revision),
                UNIQUE (case_id, fingerprint)
            )''')
            db.execute('CREATE TABLE IF NOT EXISTS payable_trust (id INTEGER PRIMARY KEY, fingerprint TEXT)')
            config = None
            if self.trusted_signers is not None:
                config = report_fingerprint({
                    'policy': self.trusted_signers.read_text(),
                    'issuers': self.issuers,
                })
            existing = db.execute('SELECT fingerprint FROM payable_trust WHERE id=1').fetchone()
            if existing and existing[0] != config:
                raise PayableAuthorizationError('journal trust policy cannot be changed implicitly')
            if not existing:
                if config and db.execute('SELECT 1 FROM payable_decisions LIMIT 1').fetchone():
                    raise PayableAuthorizationError('an unsigned ledger cannot become a trusted ledger')
                db.execute('INSERT INTO payable_trust VALUES (1, ?)', (config,))
            self._trust_fingerprint = config
            db.execute('''CREATE TABLE IF NOT EXISTS payable_mock_approvals (
                authorization_id TEXT PRIMARY KEY,
                case_id TEXT NOT NULL,
                fingerprint TEXT NOT NULL,
                amount_minor INTEGER NOT NULL,
                UNIQUE (case_id, fingerprint)
            )''')
            db.execute('''CREATE TABLE IF NOT EXISTS payable_approval_actors (
                authorization_id TEXT PRIMARY KEY, actor BLOB NOT NULL, approved_at TEXT
            )''')
            if 'approved_at' not in {column[1] for column in db.execute('PRAGMA table_info(payable_approval_actors)')}:
                db.execute('ALTER TABLE payable_approval_actors ADD COLUMN approved_at TEXT')
            db.execute('''CREATE TABLE IF NOT EXISTS payable_mock_releases (
                request_id TEXT PRIMARY KEY,
                authorization_id TEXT NOT NULL UNIQUE,
                receipt BLOB NOT NULL
            )''')

    @staticmethod
    def _head(db, case_id):
        return db.execute('''SELECT revision, fingerprint, previous_fingerprint, decision
            FROM payable_decisions WHERE case_id=? ORDER BY revision DESC LIMIT 1''', (case_id,)).fetchone()

    @staticmethod
    def _view(row, *, current):
        revision, _, previous, encoded = row
        decision = json.loads(encoded)
        return {'revision': revision, 'previous_evidence_fingerprint': previous,
                'current': current, 'decision': decision,
                'may_submit_for_review': current and decision['verified_payable_minor'] > 0}

    def record(self, payload, *, expected_revision):
        if self.trusted_signers is not None:
            raise PayableAuthorizationError('signed evidence required')
        return self._record(preview_payable_exception(payload), expected_revision=expected_revision)

    def record_signed(self, payload, *, expected_revision, actor=None, warehouse_signature=None, before_commit=None):
        from payable_sources import preview_signed_payable

        if self.trusted_signers is None:
            raise PayableAuthorizationError('signed ledger trust is not configured')
        if self._trust_fingerprint != report_fingerprint({
            'policy': self.trusted_signers.read_text(), 'issuers': self.issuers,
        }):
            raise PayableAuthorizationError('trusted signer configuration changed')
        verified = preview_signed_payable(payload, trusted_signers=self.trusted_signers, issuers=self.issuers)
        decision = {
            **verified['decision'],
            'attestations_fingerprint': verified['attestations_fingerprint'],
            'attestations': verified['attestations'],
        }
        if actor is not None:
            decision['reviewed_by'] = actor
        if warehouse_signature is not None:
            decision['warehouse_signature'] = warehouse_signature
        return self._record(decision, expected_revision=expected_revision, before_commit=before_commit)

    def _record(self, decision, *, expected_revision, before_commit=None):
        if type(expected_revision) is not int or expected_revision < 0:
            raise ValueError('expected_revision must be a non-negative integer')
        case_id, fingerprint = decision['case_id'], decision['evidence_fingerprint']
        with transaction(self.path) as db:
            if before_commit is not None:
                before_commit(db)
            head = self._head(db, case_id)
            revision = head[0] if head else 0
            previous_fingerprint = head[1] if head else None
            if fingerprint == previous_fingerprint:
                if json.loads(head[3]).get('attestations_fingerprint') != decision.get('attestations_fingerprint'):
                    raise ValueError('existing evidence has a different attestation')
                return self._view(head, current=True)
            if revision != expected_revision:
                raise PayableRevisionConflict('current review revision changed')
            if head:
                previous = json.loads(head[3])
                prior_cutoff = _parse_time(previous['as_of'], 'previous cutoff')
                if _parse_time(decision['as_of'], 'as_of') <= prior_cutoff:
                    raise ValueError('new review cutoff must advance')
                previous_events = {event['event_id']: event for event in previous['evidence']}
                current_events = {event['event_id']: event for event in decision['evidence']}
                if any(current_events.get(key) != event for key, event in previous_events.items()):
                    raise ValueError('payable evidence history is append-only')
                previous_proofs = {proof['event_id']: proof for proof in previous.get('attestations', [])}
                current_proofs = {proof['event_id']: proof for proof in decision.get('attestations', [])}
                if any(current_proofs.get(key) != proof for key, proof in previous_proofs.items()):
                    raise ValueError('attestation history is append-only')
                new_ids = current_events.keys() - previous_events.keys()
                if not new_ids:
                    return self._view(head, current=True)
                if any(_parse_time(current_events[key]['observed_at'], 'observed_at') <= prior_cutoff
                       for key in new_ids):
                    raise ValueError('new evidence must have been observed after the previous cutoff')
            row = (revision + 1, fingerprint, previous_fingerprint, canonical_json_bytes(decision))
            db.execute('INSERT INTO payable_decisions VALUES (?, ?, ?, ?, ?)', (case_id, *row))
            return self._view(row, current=True)

    def read(self, case_id, fingerprint=None):
        with transaction(self.path) as db:
            head = self._head(db, case_id)
            if head is None:
                raise PayableDecisionNotFound('payable case has no recorded decisions')
            if fingerprint is None or fingerprint == head[1]:
                return self._view(head, current=True)
            row = db.execute('''SELECT revision, fingerprint, previous_fingerprint, decision
                FROM payable_decisions WHERE case_id=? AND fingerprint=?''', (case_id, fingerprint)).fetchone()
            if row is None:
                raise PayableDecisionNotFound('payable decision does not exist for this case')
            return self._view(row, current=False)

    def _require_approvable(self, db, case_id, fingerprint, amount_minor):
        head = self._head(db, case_id)
        if head is None or head[1] != fingerprint:
            raise PayableAuthorizationError('payable review evidence is obsolete')
        current = self._view(head, current=True)
        if self.trusted_signers is not None and not current['decision'].get('attestations_fingerprint'):
            raise PayableAuthorizationError('current evidence lacks source attestations')
        if (not current['may_submit_for_review']
                or current['decision']['verified_payable_minor'] != amount_minor):
            raise PayableAuthorizationError('requires the exact current reviewable amount')
        return current['revision']

    def approve_mock_review(self, case_id, fingerprint, *, amount_minor, actor=None):
        """Record a synthetic approval of the exact current evidence and amount."""
        _integer(amount_minor, 'approval amount', low=1, high=1_000_000_000_000_000)
        with transaction(self.path) as db:
            revision = self._require_approvable(db, case_id, fingerprint, amount_minor)
            existing = db.execute('''SELECT authorization_id FROM payable_mock_approvals
                WHERE case_id=? AND fingerprint=?''', (case_id, fingerprint)).fetchone()
            authorization_id = existing[0] if existing else 'SIM-AP-APPROVAL-' + token_hex(16)
            if not existing:
                prior_release = db.execute('''SELECT 1 FROM payable_mock_releases AS release
                    JOIN payable_mock_approvals AS approval USING (authorization_id)
                    WHERE approval.case_id=?''', (case_id,)).fetchone()
                if prior_release:
                    raise PayableAuthorizationError('reconcile the prior mock release before a new approval')
                db.execute('INSERT INTO payable_mock_approvals VALUES (?, ?, ?, ?)',
                           (authorization_id, case_id, fingerprint, amount_minor))
                if actor is not None:
                    db.execute('INSERT INTO payable_approval_actors VALUES (?, ?, ?)',
                               (authorization_id, canonical_json_bytes(actor), datetime.now(timezone.utc).isoformat()))
            approved_by = db.execute('SELECT actor, approved_at FROM payable_approval_actors WHERE authorization_id=?',
                                     (authorization_id,)).fetchone()
            return {'mode': 'synthetic_approval', 'authorization_id': authorization_id,
                    'case_id': case_id, 'revision': revision, 'amount_minor': amount_minor,
                    'evidence_fingerprint': fingerprint, 'role': 'finance', 'may_pay': False,
                    'actor': json.loads(approved_by[0]) if approved_by else None,
                    'at': approved_by[1] if approved_by else None,
                    'attestations_fingerprint': json.loads(self._head(db, case_id)[3]).get('attestations_fingerprint')}

    def stored_approval(self, case_id, fingerprint):
        """Read the committed approval even if the run stopped before updating the view."""
        with transaction(self.path) as db:
            row = db.execute('''SELECT approval.authorization_id, approval.amount_minor, actor.actor, actor.approved_at
                FROM payable_mock_approvals AS approval
                LEFT JOIN payable_approval_actors AS actor USING (authorization_id)
                WHERE approval.case_id=? AND approval.fingerprint=?''', (case_id, fingerprint)).fetchone()
        if row:
            return {'authorization_id': row[0], 'amount_minor': row[1], 'evidence_fingerprint': fingerprint,
                    'actor': json.loads(row[2]) if row[2] else None, 'at': row[3]}

    def stored_release(self, case_id, request_id):
        with transaction(self.path) as db:
            row = db.execute('''SELECT release.receipt FROM payable_mock_releases AS release
                JOIN payable_mock_approvals AS approval USING (authorization_id)
                WHERE approval.case_id=? AND release.request_id=?''', (case_id, request_id)).fetchone()
        return json.loads(row[0]) if row else None

    def record_mock_release(self, case_id, authorization_id, *, request_id, actor=None):
        """Record at most one simulated release. Retries replay a stored receipt."""
        if not isinstance(request_id, str) or not _EVENT_ID.fullmatch(request_id):
            raise ValueError('invalid mock release request ID')
        if not isinstance(authorization_id, str):
            raise ValueError('mock release authorization ID is required')
        with transaction(self.path) as db:
            approval = db.execute('''SELECT fingerprint, amount_minor FROM payable_mock_approvals
                WHERE case_id=? AND authorization_id=?''', (case_id, authorization_id)).fetchone()
            if approval is None:
                raise PayableAuthorizationError('mock approval is unavailable for this case')
            prior = db.execute('''SELECT authorization_id, receipt FROM payable_mock_releases
                WHERE request_id=?''', (request_id,)).fetchone()
            if prior:
                if prior[0] != authorization_id:
                    raise PayableAuthorizationError('mock release request ID is already bound')
                return json.loads(prior[1])
            if db.execute('SELECT 1 FROM payable_mock_releases WHERE authorization_id=?',
                          (authorization_id,)).fetchone():
                raise PayableAuthorizationError('mock approval has already been consumed')
            fingerprint, amount_minor = approval
            revision = self._require_approvable(db, case_id, fingerprint, amount_minor)
            receipt = {'mode': 'synthetic_release', 'status': 'mock_release_recorded',
                       'case_id': case_id, 'revision': revision, 'request_id': request_id,
                       'authorization_id': authorization_id, 'amount_minor': amount_minor,
                       'evidence_fingerprint': fingerprint, 'money_moved': False, 'erp_written': False,
                       'actor': actor,
                       'at': datetime.now(timezone.utc).isoformat(),
                       'attestations_fingerprint': json.loads(self._head(db, case_id)[3]).get('attestations_fingerprint')}
            db.execute('INSERT INTO payable_mock_releases VALUES (?, ?, ?)',
                       (request_id, authorization_id, canonical_json_bytes(receipt)))
            return receipt
