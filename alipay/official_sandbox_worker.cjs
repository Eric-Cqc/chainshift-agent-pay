// Private stdin/stdout bridge, pinned to the official Alipay sandbox.
const { createHash } = require('node:crypto');
const { readFileSync } = require('node:fs');
const { createEvidenceQueries } = require('./query_evidence.cjs');

async function sandboxRefund(adapter, mapped, order, input) {
  const planned = new Map([
    [`SIM-REFUND-first-${order.merchant_order_id}`, 390],
    [`SIM-REFUND-second-${order.merchant_order_id}`, 600],
  ]);
  if (!planned.has(input.request_id) || planned.get(input.request_id) !== input.requested_amount
      || !['paid', 'refunded'].includes(order.status)) {
    throw new TypeError('verified checkout and matching sandbox refund plan required');
  }
  const proof = await adapter.refund({...mapped, tradeNo:order.trade_id,
    requestId:input.request_id.replaceAll('-', '_'), requestedAmountMinor:input.requested_amount});
  return proof ? {...proof, request_id:input.request_id} : null;
}

async function run() {
  const input = JSON.parse(readFileSync(0, 'utf8'));
  const appId = process.env.CHAINSHIFT_SB_APP_ID;
  const sellerId = process.env.CHAINSHIFT_SB_SELLER_ID;
  const checkoutReturnUrl = process.env.CHAINSHIFT_SB_RETURN_HTTPS;
  const ledgerMerchantId = 'SIM-MERCHANT';
  const adapter = createEvidenceQueries({ environment:'sandbox', appId, sellerId, ledgerMerchantId, checkoutReturnUrl,
    applicationPrivateKey:process.env.CHAINSHIFT_SB_APP_PRIVATE_KEY,
    alipayPublicKey:process.env.CHAINSHIFT_SB_ALIPAY_PUBLIC_KEY });
  if (!checkoutReturnUrl) throw new TypeError('checkout return route is required');
  if (input.operation === 'scope') {
    return {scope:createHash('sha256').update(JSON.stringify(['sandbox', appId, sellerId])).digest('hex')};
  }
  const order = input.order;
  if (order?.mode !== 'simulation' || order.merchant_id !== ledgerMerchantId
      || !/^SIM-FEE-[a-f0-9]{32}$/.test(order.merchant_order_id) || order.amount_minor !== 990) {
    throw new TypeError('one scoped synthetic ledger order is required');
  }
  const mapped = {mode:'sandbox', merchantId:ledgerMerchantId, merchantOrderId:order.merchant_order_id,
    outTradeNo:order.merchant_order_id.replaceAll('-', '_'), amountMinor:order.amount_minor,
    currency:order.currency, acceptedVersion:order.accepted_version,
    resultFingerprint:order.result_fingerprint, status:order.status};
  if (input.operation === 'checkout') return adapter.checkout(mapped);
  if (input.operation === 'verify') return adapter.payment(mapped);
  if (input.operation === 'verify-refund') return sandboxRefund(adapter, mapped, order, input);
  throw new TypeError('unsupported sandbox operation');
}

if (require.main === module) {
  run().then(result => process.stdout.write(JSON.stringify(result))).catch(() => {
    // Raw SDK errors, process credentials and signed request parameters stay out of logs.
    process.stderr.write('Sandbox configuration or order request rejected.\n');
    process.exitCode = 2;
  });
}

module.exports = { sandboxRefund };
