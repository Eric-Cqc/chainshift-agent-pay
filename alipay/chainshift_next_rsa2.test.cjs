const test = require('node:test');
const assert = require('node:assert/strict');
const { createSign, generateKeyPairSync } = require('node:crypto');
const http = require('node:http');
const { createEvidenceQueries } = require('./query_evidence.cjs');

function signRsa2(privateKey, payload) {
  const signer = createSign('RSA-SHA256');
  signer.update(payload, 'utf8');
  signer.end();
  return signer.sign(privateKey, 'base64');
}

function formatSignContent(params) {
  return Object.keys(params)
    .filter(k => k !== 'sign' && k !== 'sign_type' && params[k] !== undefined && params[k] !== '')
    .sort()
    .map(k => `${k}=${params[k]}`)
    .join('&');
}

test('official alipay-sdk@4.14.0 enforces RSA2 signature verification on checkout, payment query, notify, and refund query', async () => {
  const appKeys = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const alipayKeys = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const rogueKeys = generateKeyPairSync('rsa', { modulusLength: 2048 });

  const appId = '2026000011223344';
  const sellerId = '2088102179012345';
  const merchantId = 'SIM-CHAINSHIFT-LAB';
  const outTradeNo = 'SIM_DIAG_FEE_9202_001';
  const tradeNo = '2026112922001400000123456789';
  let responseMode = 'valid_paid';

  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => {
      const url = new URL(req.url, 'http://127.0.0.1');
      const bodyStr = Buffer.concat(chunks).toString('utf8');
      const params = new URLSearchParams(url.search || bodyStr);
      const method = params.get('method');
      let keyName = 'alipay_trade_query_response';
      let responseBody;

      if (method === 'alipay.trade.query') {
        keyName = 'alipay_trade_query_response';
        if (responseMode === 'valid_paid') {
          responseBody = {
            code: '10000', msg: 'Success', app_id: appId, seller_id: sellerId,
            out_trade_no: outTradeNo, trade_no: tradeNo, trade_status: 'TRADE_SUCCESS', total_amount: '9.90',
          };
        } else if (responseMode === 'wrong_amount') {
          responseBody = {
            code: '10000', msg: 'Success', app_id: appId, seller_id: sellerId,
            out_trade_no: outTradeNo, trade_no: tradeNo, trade_status: 'TRADE_SUCCESS', total_amount: '0.01',
          };
        } else {
          responseBody = {
            code: '10000', msg: 'Success', app_id: appId, seller_id: sellerId,
            out_trade_no: outTradeNo, trade_no: tradeNo, trade_status: 'TRADE_SUCCESS', total_amount: '9.90',
          };
        }
      } else if (method === 'alipay.trade.fastpay.refund.query') {
        keyName = 'alipay_trade_fastpay_refund_query_response';
        responseBody = {
          code: '10000', msg: 'Success', app_id: appId, seller_id: sellerId,
          out_trade_no: outTradeNo, trade_no: tradeNo, out_request_no: 'REFUND_PARTIAL_390',
          refund_status: 'REFUND_SUCCESS', total_amount: '9.90', refund_amount: '3.90',
        };
      }

      const serialized = JSON.stringify(responseBody);
      const signingKey = responseMode === 'rogue_sig' ? rogueKeys.privateKey : alipayKeys.privateKey;
      const sign = signRsa2(signingKey, serialized);
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ [keyName]: responseBody, sign }));
    });
  });

  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();

  try {
    const queries = createEvidenceQueries({
      appId,
      sellerId,
      ledgerMerchantId: merchantId,
      applicationPrivateKey: appKeys.privateKey.export({ type: 'pkcs1', format: 'pem' }),
      alipayPublicKey: alipayKeys.publicKey.export({ type: 'spki', format: 'pem' }),
      environment: 'simulation',
      offlineGateway: `http://127.0.0.1:${port}/gateway.do`,
      checkoutReturnUrl: 'https://chainshift.example.invalid/return',
    });

    const order = {
      merchantOrderId: 'SIM-DIAG-FEE-9202-001',
      outTradeNo,
      mode: 'simulation',
      merchantId,
      currency: 'CNY',
      amountMinor: 990,
      status: 'awaiting_payment',
      acceptedVersion: 2,
      resultFingerprint: 'a'.repeat(64),
    };

    // 1. Official page.pay signed checkout URL
    const checkoutUrl = queries.checkout(order);
    assert.ok(checkoutUrl.includes('alipay.trade.page.pay'));
    assert.ok(checkoutUrl.includes('sign_type=RSA2'));
    assert.ok(checkoutUrl.includes(outTradeNo));

    // 2. Reject rogue-signed trade query response
    responseMode = 'rogue_sig';
    assert.equal(await queries.payment(order), null);

    // 3. Reject mismatched amount even with valid Alipay RSA2 signature
    responseMode = 'wrong_amount';
    assert.equal(await queries.payment(order), null);

    // 4. Accept authentic RSA2 signed trade query matching exact order & amount
    responseMode = 'valid_paid';
    const paid = await queries.payment(order);
    assert.deepEqual(paid, {
      merchant_order_id: order.merchantOrderId,
      merchant_id: merchantId,
      trade_id: tradeNo,
      amount_minor: 990,
      currency: 'CNY',
      status: 'paid',
    });

    // 5. Verify RSA2 signed async notification + independent query confirmation
    const notifyFields = {
      app_id: appId,
      seller_id: sellerId,
      out_trade_no: outTradeNo,
      trade_no: tradeNo,
      trade_status: 'TRADE_SUCCESS',
      total_amount: '9.90',
      sign_type: 'RSA2',
    };
    const notifySign = signRsa2(alipayKeys.privateKey, formatSignContent(notifyFields));
    const notifyForm = new URLSearchParams({ ...notifyFields, sign: notifySign }).toString();
    const notified = await queries.paymentAfterNotification(order, notifyForm);
    assert.equal(notified?.trade_id, tradeNo);

    // Tampered notification rejected
    const badForm = new URLSearchParams({ ...notifyFields, total_amount: '1.00', sign: notifySign }).toString();
    assert.equal(await queries.paymentAfterNotification(order, badForm), null);

    // 6. Official RSA2 refund query verification
    const refund = await queries.refund({
      ...order,
      tradeNo,
      requestId: 'REFUND_PARTIAL_390',
      requestedAmountMinor: 390,
    });
    assert.deepEqual(refund, {
      merchant_order_id: order.merchantOrderId,
      merchant_id: merchantId,
      trade_id: tradeNo,
      request_id: 'REFUND_PARTIAL_390',
      amount_minor: 390,
      currency: 'CNY',
      status: 'REFUND_SUCCESS',
    });
  } finally {
    server.close();
  }
});
