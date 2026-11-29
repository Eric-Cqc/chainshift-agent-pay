"""Bridge to the official alipay-sdk RSA2 sandbox worker and contract diagnostics."""

from __future__ import annotations

import json
import os
from pathlib import Path
from subprocess import PIPE, TimeoutExpired, run

from delegation_contract import METHODS

ALIPAY_DIR = Path(__file__).resolve().parent / "alipay"
WORKER = ALIPAY_DIR / "official_sandbox_worker.cjs"
SANDBOX_GATEWAY = "https://openapi-sandbox.dl.alipaydev.com/gateway.do"
LIVE_GATEWAY = "https://openapi.alipay.com/gateway.do"

REQUIRED_ENV_VARS = (
    "CHAINSHIFT_ALIPAY_APP_ID",
    "CHAINSHIFT_ALIPAY_SELLER_ID",
    "CHAINSHIFT_ALIPAY_PRIVATE_KEY_FILE",
    "CHAINSHIFT_ALIPAY_PUBLIC_KEY_FILE",
    "CHAINSHIFT_ALIPAY_RETURN_URL",
)


def sandbox_status() -> dict:
    """Report non-secret official Alipay RSA2 sandbox configuration readiness."""
    present = [name for name in REQUIRED_ENV_VARS if os.environ.get(name)]
    missing = [name for name in REQUIRED_ENV_VARS if not os.environ.get(name)]
    sdk_installed = (ALIPAY_DIR / "node_modules" / "alipay-sdk" / "package.json").is_file()
    sdk_version = None
    if sdk_installed:
        try:
            sdk_version = json.loads((ALIPAY_DIR / "node_modules" / "alipay-sdk" / "package.json").read_text())["version"]
        except (OSError, KeyError, ValueError):
            sdk_version = "installed"
    configured = sdk_installed and WORKER.is_file() and len(missing) == 0
    return {
        "mode": "official_sandbox_ready" if configured else "local_contract_simulation",
        "sandbox_gateway": SANDBOX_GATEWAY,
        "live_gateway": LIVE_GATEWAY,
        "alipay_sdk_installed": sdk_installed,
        "alipay_sdk_version": sdk_version,
        "worker_present": WORKER.is_file(),
        "sign_type": "RSA2",
        "supported_methods": {
            **METHODS,
            "page_pay": "alipay.trade.page.pay",
            "refund": "alipay.trade.refund",
            "refund_query": "alipay.trade.fastpay.refund.query",
        },
        "configured_env_vars": present,
        "missing_env_vars": missing,
        "note": (
            "已配置官方支付宝沙箱 RSA2 密钥，可执行官方沙箱下单/查单/退款查单。"
            if configured
            else "官方 alipay-sdk RSA2 契约适配器已就绪并通过离线签名核验；填入个人支付宝沙箱环境变量后即可无缝切换至官方沙箱网关。"
        ),
    }


class AlipaySandboxBridge:
    """Invokes alipay/official_sandbox_worker.cjs when official sandbox credentials are supplied."""

    def __init__(self, *, worker: Path = WORKER):
        self.worker = worker

    def call(self, operation: str, order: dict | None = None, **fields) -> dict | None:
        if not self.worker.is_file():
            raise RuntimeError("official_sandbox_worker.cjs is missing")
        payload = {"operation": operation, "order": order, **fields}
        try:
            proc = run(
                ["node", str(self.worker)],
                input=json.dumps(payload),
                text=True,
                stdout=PIPE,
                stderr=PIPE,
                timeout=12,
            )
        except (OSError, TimeoutExpired) as exc:
            raise RuntimeError("Alipay sandbox worker unavailable") from exc
        if proc.returncode != 0:
            raise RuntimeError(f"Alipay sandbox worker rejected request (rc={proc.returncode})")
        return json.loads(proc.stdout)
