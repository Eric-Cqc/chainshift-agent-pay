"""Field binding for a single-pay delegation rehearsal. No SDK or network calls."""

from datetime import timedelta, timezone
import json
import re

PRODUCT = "UAM_AGENT_AUTH_MULTI_P"
LOCAL_ZONE = timezone(timedelta(hours=8))
MAX_MINOR = 5_000_000
METHODS = {
    "authorization": "alipay.user.agreement.delegation.apply",
    "grant_query": "alipay.user.agreement.delegation.query",
    "cancel": "alipay.user.agreement.delegation.cancel",
    "prepay": "alipay.trade.order.prepay",
    "pay": "alipay.trade.agent.delegation.pay",
    "trade_query": "alipay.trade.query",
    "refund": "alipay.trade.refund",
    "refund_query": "alipay.trade.fastpay.refund.query",
}


def yuan(minor):
    if type(minor) is not int or not 1 <= minor <= MAX_MINOR:
        raise ValueError("amount outside the single delegation limit")
    return f"{minor // 100}.{minor % 100:02d}"


class DelegationPlan:
    def __init__(self, order_id, quote, created_at):
        if (not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", order_id) or quote["currency"] != "CNY"
                or created_at.utcoffset() is None):
            raise ValueError("invalid external order, currency or timestamp")
        self.order_id = order_id
        self.quote = dict(quote)
        self.amount = yuan(quote["amount_minor"])
        self.day_start = created_at.astimezone(LOCAL_ZONE).replace(hour=0, minute=0, second=0, microsecond=0)
        self.day_end = self.day_start + timedelta(days=1, seconds=-1)
        self.local_expires_at = min(created_at + timedelta(minutes=10), self.day_end)

    def authorization(self, agent_id):
        return {
            "agent_id": agent_id,
            "personal_product_code": PRODUCT,
            "conversation_history": json.dumps({"request": self.quote["service"], "batch": self.quote["batch"]},
                                               ensure_ascii=False, separators=(",", ":")),
            "access_params": {"channel": "ALIPAYAPP"},
            "delegation_params": {
                "delegation_tag": "独立复检",
                "max_total_amount": self.amount, "times_limit": "1",
                "validity_start_time": self.day_start.strftime("%Y-%m-%d %H:%M:%S"),
                "validity_end_time": self.day_end.strftime("%Y-%m-%d %H:%M:%S"),
                "external_delegation_id": self.order_id,
                "delegation_desc": self.quote["service"],
                "delegation_scene": "STANDARD_DELEGATION_SINGLE_PAY",
                "goods_sku_info": self.quote["quote_id"],
            },
        }

    def grant_query(self, agent_id):
        return {"agent_id": agent_id, "external_delegation_id": self.order_id,
                "external_agreement_no": agent_id, "product_code": PRODUCT}

    def merchant_prepay(self, goods_category):
        service = self.quote["service"]
        return {
            "product_code": "QUICK_MSECURITY_PAY", "payment_type": "agent_pay",
            "out_trade_no": self.order_id, "total_amount": self.amount,
            "seller_id": self.quote["merchant_id"], "subject": service,
            "goods_detail": [{"goods_id": self.quote["quote_id"], "goods_name": service, "quantity": "1",
                              "body": f"{service} · {self.quote['batch']}", "price": self.amount,
                              "goods_category": goods_category}],
        }

    def pay(self, agent_id, grant, prepay):
        if (grant.get("status") != "NORMAL" or grant.get("external_delegation_id") != self.order_id
                or grant.get("remaining_minor", 0) < self.quote["amount_minor"]
                or grant.get("remaining_times") != 1 or prepay.get("out_trade_no") != self.order_id
                or prepay.get("seller_id") != self.quote["merchant_id"]):
            raise ValueError("grant or merchant pre-order does not cover this order")
        return {"prepay_id": prepay["prepay_id"], "agreement_no": grant["agreement_no"],
                "delegation_id": grant["delegation_id"], "agent_id": agent_id}

    def cancel(self, delegation_id):
        return {"product_code": PRODUCT, "delegation_id": delegation_id}

    def trade_query(self):
        return {"out_trade_no": self.order_id}

    def refund(self, request_id, amount_minor):
        if not re.fullmatch(r"[A-Za-z0-9_-]{3,64}", request_id):
            raise ValueError("invalid refund request identifier")
        if type(amount_minor) is not int or not 1 <= amount_minor <= self.quote["amount_minor"]:
            raise ValueError("refund amount outside order amount")
        return {
            "out_trade_no": self.order_id,
            "out_request_no": request_id,
            "refund_amount": yuan(amount_minor),
        }

    def refund(self, request_id, amount_minor):
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", request_id):
            raise ValueError("invalid refund request identifier")
        if type(amount_minor) is not int or not 1 <= amount_minor <= self.quote["amount_minor"]:
            raise ValueError("refund amount outside paid order scope")
        return {
            "out_trade_no": self.order_id,
            "out_request_no": request_id,
            "refund_amount": yuan(amount_minor),
        }
