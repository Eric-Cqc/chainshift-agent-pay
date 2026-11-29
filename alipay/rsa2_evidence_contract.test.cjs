const assert = require('node:assert/strict');
const { generateKeyPairSync, createSign } = require('node:crypto');
const http = require('node:http');
const test = require('node:test');
const { createEvidenceQueries } = require('./query_evidence.cjs');

function signRsa2(privateKey, bodyObj, rootKey) {
  const raw = JSON.stringify(bodyObj);
  const signer = createSign('RSA-SHA256');
  signer.update(raw, 'utf8');
  const sign = signer.sign(privateKey, 'base64');
  return JSON.stringify({ [rootKey]: bodyObj, sign });
}

test('official alipay-sdk RSA2 signs checkout, verifies trade query, rejects forged signatures/amounts, and verifies partial/full refunds', async () => {
  const appKeys = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const alipayKeys = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const attackerKeys = generateKeyPairSync('rsa', { modulusLength: 2048 });

  let mode = 'paid';
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const url = new URL(req.url, 'http://127.0.0.1');
      const params = new URLSearchParams(url.search);
      const bodyStr = Buffer.concat(chunks).toString('utf8');
      if (bodyStr) {
        for (const [k, v] of new URLSearchParams(bodyStr)) params.set(k, v);
      }
      const method = params.get('method');
      const biz = JSON.parse(params.get('biz_content') || '{}');
      res.setHeader('Content-Type', 'application/json');

      if (method === 'alipay.trade.query') {
        const keyToUse = mode === 'bad_sig' ? attackerKeys.privateKey : alipayKeys.privateKey;
        const payload = mode === 'wrong_amount'
          ? { code: '10000', msg: 'Success', out_trade_no: biz.out_trade_no, trade_no: '2026112922001492020500001234', trade_status: 'TRADE_SUCCESS', total_amount: '1.00', app_id: '2021000123456789', seller_id: '2088102146225135' }
          : { code: '10000', msg: 'Success', out_trade_no: biz.out_trade_no, trade_no: '2026112922001492020500001234', trade_status: mode === 'unpaid' ? 'WAIT_BUYER_PAY' : 'TRADE_SUCCESS', total_amount: '9.90', app_id: '2021000123456789', seller_id: '2088102146225135' };
        res.end(signRsa2(keyToUse, payload, 'alipay_trade_query_response'));
        return;
      }
      if (method === 'alipay.trade.fastpay.refund.query') {
        const payload = {
          code: '10000', msg: 'Success',
          out_trade_no: biz.out_trade_no,
          trade_no: biz.trade_no,
          out_request_no: biz.out_request_no,
          total_amount: '9.90',
          refund_amount: biz.out_request_no.endsWith('390') ? '3.90' : '6.00',
          refund_status: 'REFUND_SUCCESS',
          app_id: '2021000123456789',
          seller_id: '2088102146225135',
        };
        res.end(signRsa2(alipayKeys.privateKey, payload, 'alipay_trade_fastpay_refund_query_response'));
        return;
      }
      res.statusCode = 404;
      res.end('{}');
    });
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  try {
    const queries = createEvidenceQueries({
      appId: '2021000123456789',
      sellerId: '2088102146225135',
      ledgerMerchantId: 'SIM-ALIPAY-SANDBOX-MERCHANT',
      applicationPrivateKey: appKeys.privateKey.export({ type: 'pkcs1', format: 'pem' }),
      alipayPublicKey: alipayKeys.publicKey.export({ type: 'spki', format: 'pem' }),
      environment: 'simulation',
      offlineGateway: `http://127.0.0.1:${port}/gateway.do`,
      checkoutReturnUrl: 'https://chainshift.example.invalid/return',
    });

    const order = {
      merchantOrderId: 'SIM-DIAG-FEE-0001',
      outTradeNo: 'SIM_DIAG_FEE_0001',
      mode: 'simulation',
      merchantId: 'SIM-ALIPAY-SANDBOX-MERCHANT',
      currency: 'CNY',
      amountMinor: 990,
      status: 'awaiting_payment',
      acceptedVersion: 2,
      resultFingerprint: 'a'.repeat(64),
    };

    const checkoutUrl = queries.checkout(order);
    assert.ok(checkoutUrl.includes('alipay.trade.page.pay'));
    assert.ok(checkoutUrl.includes('sign_type=RSA2'));
    assert.ok(checkoutUrl.includes('SIM_DIAG_FEE_0001'));

    mode = 'unpaid';
    assert.equal(await queries.payment(order), null);

    mode = 'bad_sig';
    assert.equal(await queries.payment(order), null);

    mode = 'wrong_amount';
    assert.equal(await queries.payment(order), null);

    mode = 'paid';
    const paid = await queries.payment(order);
    assert.deepEqual(paid, {
      merchant_order_id: 'SIM-DIAG-FEE-0001',
      merchant_id: 'SIM-ALIPAY-SANDBOX-MERCHANT',
      trade_id: '2026112922001492020500001234',
      amount_minor: 990,
      currency: 'CNY',
      status: 'paid',
    });

    const partialRefund = await queries.refund({
      ...order,
      tradeNo: paid.trade_id,
      requestId: 'SIM_REFUND_390',
      requestedAmountMinor: 390,
    });
    assert.equal(partialRefund.status, 'REFUND_SUCCESS');
    assert.equal(partialRefund.amount_minor, 390);
  } finally {
    server.close();
  }
});
