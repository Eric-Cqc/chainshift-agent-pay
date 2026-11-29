const assert = require('node:assert/strict');
const { execFileSync, spawn, spawnSync } = require('node:child_process');
const { createHash, generateKeyPairSync, sign, verify } = require('node:crypto');
const { mkdtempSync, rmSync } = require('node:fs');
const { once } = require('node:events');
const { createServer } = require('node:http');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { createInterface } = require('node:readline');
const test = require('node:test');
const { createEvidenceQueries } = require('./query_evidence.cjs');

function keyPair() {
  return generateKeyPairSync('rsa', { modulusLength: 2048 });
}

const appId = '2026000000000001';
const sellerId = '2088000000000001';
const tradeNo = '202611240000000000000001';

function orderMapping(order) {
  return {merchantOrderId:order.merchant_order_id, outTradeNo:order.merchant_order_id.replaceAll('-', '_'),
    amountMinor:order.amount_minor, merchantId:order.merchant_id, currency:order.currency,
    acceptedVersion:order.accepted_version, resultFingerprint:order.result_fingerprint, status:order.status, mode:order.mode};
}

test('real SDK verifies RSA2 query responses before ChainShift can record payment or refund', async t => {
  const directory = mkdtempSync(join(tmpdir(), 'chainshift-signed-query-'));
  t.after(() => rmSync(directory, {recursive:true, force:true}));
  const probe = join(__dirname, 'ledger_contract_probe.py');
  const order = JSON.parse(execFileSync('python3', ['-B', probe, 'prepare', directory], {encoding:'utf8', timeout:10000}));
  const expected = orderMapping(order);
  const application = keyPair();
  const provider = keyPair();
  const localConfig = {
    appId, sellerId, ledgerMerchantId: 'SIM-MERCHANT',
    checkoutReturnUrl: 'https://chainshift.example.test/payment/return',
    applicationPrivateKey: application.privateKey.export({ type: 'pkcs1', format: 'pem' }),
    alipayPublicKey: provider.publicKey.export({ type: 'spki', format: 'pem' }),
  };
  assert.throws(() => createEvidenceQueries(localConfig), /explicit payment environment/);
  assert.throws(() => createEvidenceQueries({ ...localConfig, environment:'sandbox', alipayPublicKey:'' }));
  assert.throws(() => createEvidenceQueries({ ...localConfig, environment:'sandbox',
    checkoutReturnUrl:'http://chainshift.example.test/return' }), /HTTPS route/);
  const liveSdk = createEvidenceQueries({...localConfig, environment:'live'});
  const sandboxSdk = createEvidenceQueries({...localConfig, environment:'sandbox'});
  assert.throws(() => liveSdk.checkout(expected), /matching merchant and environment/);
  assert.equal(new URL(sandboxSdk.checkout({...expected, mode:'sandbox'})).origin,
               'https://openapi-sandbox.dl.alipaydev.com');
  assert.equal(new URL(liveSdk.checkout({...expected, mode:'live'})).origin, 'https://openapi.alipay.com');
  await assert.rejects(sandboxSdk.payment({...expected, mode:'live'}), TypeError);
  await assert.rejects(liveSdk.payment({...expected, mode:'sandbox'}), TypeError);
  await assert.rejects(liveSdk.refund({...expected, mode:'sandbox', tradeNo, requestId:'R1', requestedAmountMinor:390}), TypeError);
  assert.throws(() => createEvidenceQueries({...localConfig, environment:'sandbox',
     offlineGateway:'http://127.0.0.1:9000/gateway.do'}), /matching gateway/);
  const response = {};
  const seen = [];
  const server = createServer(async (request, reply) => {
    const chunks = [];
    for await (const chunk of request) chunks.push(chunk);
    const fields = new URLSearchParams(new URL(request.url, 'http://localhost').search);
    for (const [key, value] of new URLSearchParams(Buffer.concat(chunks).toString())) fields.set(key, value);
    const method = fields.get('method');
    if (!response.method || method !== response.method) {
      reply.writeHead(400).end();
      return;
    }
    const signedRequest = [...fields.keys()].filter(key => key !== 'sign').sort()
      .map(key => `${key}=${fields.get(key)}`).join('&');
    const requestSignatureVerified = verify('RSA-SHA256', Buffer.from(signedRequest), application.publicKey,
      Buffer.from(fields.get('sign') || '', 'base64'));
    seen.push({method, appId:fields.get('app_id'), data:JSON.parse(fields.get('biz_content')), requestSignatureVerified});
    const key = `${method.replaceAll('.', '_')}_response`;
    const onWire = JSON.stringify(response.body);
    const signedBody = response.signedBody ? JSON.stringify(response.signedBody) : onWire;
    const signature = sign('RSA-SHA256', Buffer.from(signedBody), provider.privateKey).toString('base64');
    reply.writeHead(200, { 'content-type': 'application/json' });
    reply.end(`{"${key}":${onWire}${response.unsigned ? '' : `,"sign":${JSON.stringify(signature)}`}}`);
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const adapter = createEvidenceQueries({ ...localConfig, offlineGateway: `http://127.0.0.1:${server.address().port}/gateway.do` });
  for (const change of [{status:'paid'}, {status:'refunded'}, {merchantId:'OTHER'}, {currency:'USD'},
                        {acceptedVersion:1}, {resultFingerprint:'forged'}, {mode:'live'}]) {
    assert.throws(() => adapter.checkout({...expected, ...change}), /eligible persisted/);
  }
  const checkout = new URL(adapter.checkout(expected));
  assert.equal(checkout.origin, `http://127.0.0.1:${server.address().port}`);
  assert.equal(checkout.pathname, '/gateway.do');
  const fields = checkout.searchParams;
  assert.equal(fields.get('method'), 'alipay.trade.page.pay');
  assert.equal(fields.get('return_url'), localConfig.checkoutReturnUrl);
  assert.equal(fields.get('app_id'), appId);
  const signedCheckout = [...fields.keys()].filter(key => key !== 'sign').sort()
    .map(key => `${key}=${fields.get(key)}`).join('&');
  assert.ok(verify('RSA-SHA256', Buffer.from(signedCheckout), application.publicKey, Buffer.from(fields.get('sign'), 'base64')));
  const checkoutBody = JSON.parse(fields.get('biz_content'));
  assert.deepEqual(checkoutBody, {out_trade_no:expected.outTradeNo, total_amount:'9.90',
    product_code:'FAST_INSTANT_TRADE_PAY', subject:'ChainShift 采购修订审计包'});
  assert.equal(JSON.parse(new URL(adapter.checkout(expected)).searchParams.get('biz_content')).out_trade_no, expected.outTradeNo);
  assert.equal(seen.length, 0, 'rendering checkout must not contact the gateway or settle a transaction');
  response.method = 'alipay.trade.query';
  const paymentBody = {code:'10000', out_trade_no: expected.outTradeNo, trade_no: tradeNo,
    trade_status:'TRADE_SUCCESS', total_amount:'9.90'};
  response.body = paymentBody;
  response.unsigned = true;
  assert.equal(await adapter.payment(expected), null);
  response.unsigned = false;
  response.signedBody = {...paymentBody, total_amount:'8.90'};
  assert.equal(await adapter.payment(expected), null);
  response.signedBody = null;
  for (const change of [{total_amount:'9.91'}, {out_trade_no:'OTHER'}, {seller_id:'OTHER'},
                        {app_id:'OTHER'}, {trade_status:'TRADE_CLOSED'}, {code:'40004'}]) {
    response.body = {...paymentBody, ...change};
    assert.equal(await adapter.payment(expected), null);
  }
  response.body = paymentBody;
  const notice = { app_id:appId, seller_id:sellerId, out_trade_no:expected.outTradeNo,
    trade_no:tradeNo, trade_status:'TRADE_SUCCESS', total_amount:'9.90', subject:'采购修订 50% + 核验' };
  function signedNotice(fields) {
    const canonical = Object.keys(fields).sort().map(key => `${key}=${fields[key]}`).join('&');
    const signature = sign('RSA-SHA256', Buffer.from(canonical), provider.privateKey).toString('base64');
    return new URLSearchParams({...fields, sign_type:'RSA2', sign:signature}).toString();
  }
  const validNotice = signedNotice(notice);
  const callsBeforeNotice = seen.length;
  for (const change of [{app_id:'OTHER'}, {seller_id:'OTHER'}, {out_trade_no:'OTHER'},
                        {total_amount:'9.91'}, {trade_status:'WAIT_BUYER_PAY'}]) {
    assert.equal(await adapter.paymentAfterNotification(expected, signedNotice({...notice, ...change})), null);
  }
  for (const form of [
    validNotice.replace('RSA2', 'RSA'),
    validNotice.replace('50%25', '51%25'),
    `${validNotice}&%61pp_id=${appId}`,
    `${validNotice}&extra=%FF`,
  ]) {
    assert.equal(await adapter.paymentAfterNotification(expected, form), null);
  }
  assert.equal(seen.length, callsBeforeNotice, 'rejected notifications must not initiate a gateway query');
  response.body = {...paymentBody, trade_no:'202611240000000000000002'};
  assert.equal(await adapter.paymentAfterNotification(expected, validNotice), null);
  response.body = {...paymentBody, trade_status:'WAIT_BUYER_PAY'};
  assert.equal(await adapter.paymentAfterNotification(expected, validNotice), null);
  response.body = paymentBody;
  const payment = await adapter.paymentAfterNotification(expected, validNotice);
  assert.equal(payment.trade_id, tradeNo);
  assert.equal(payment.amount_minor, 990);
  assert.equal(payment.merchant_order_id, expected.merchantOrderId);

  response.method = 'alipay.trade.fastpay.refund.query';
  const refundBody = {code:'10000', out_trade_no:expected.outTradeNo, trade_no:tradeNo,
    out_request_no:'CS_REFUND_01', total_amount:'9.90', refund_amount:'3.90', refund_status:'REFUND_SUCCESS'};
  const refund = {...expected, tradeNo, requestId:refundBody.out_request_no, requestedAmountMinor:390};
  for (const change of [{refund_status:undefined}, {out_request_no:'OTHER'}, {total_amount:'8.90'},
                        {trade_no:'202611240000000000000002'}, {refund_amount:'-1.00'},
                        {refund_amount:'3.89'}, {refund_amount:'9.90'}]) {
    response.body = {...refundBody, ...change};
    assert.equal(await adapter.refund(refund), null);
  }
  response.body = refundBody;
  const part = await adapter.refund(refund);
  response.body = {...refundBody, out_request_no:'CS_REFUND_02', refund_amount:'6.00'};
  const final = await adapter.refund({...refund, requestId:'CS_REFUND_02', requestedAmountMinor:600});
  assert.equal(seen.length, 20);
  assert.ok(seen.every(item => item.requestSignatureVerified && item.appId === appId
    && item.data.out_trade_no === expected.outTradeNo));
  assert.deepEqual(seen.at(-1).data, {out_trade_no:expected.outTradeNo, trade_no:tradeNo, out_request_no:'CS_REFUND_02'});
  const raw = execFileSync('python3', ['-B', probe, 'apply', directory],
                          {input: JSON.stringify({payment, refunds:[part, final]}), encoding:'utf8', timeout:10000});
  assert.deepEqual(JSON.parse(raw), {paid:'paid', beforeMinor:0, partialMinor:390,
                                    fullMinor:990, deliveryRevoked:true, repeatedPaymentRevoked:true});
  const callsBeforeInvalidRefunds = seen.length;
  for (const requestedAmountMinor of [undefined, 0, -1, 991, '390', 390.5]) {
    await assert.rejects(adapter.refund({...refund, requestedAmountMinor}), TypeError);
  }
  assert.equal(seen.length, callsBeforeInvalidRefunds, 'invalid local refund requests never reach the gateway');

  const bridge = createServer(async (request, reply) => {
    try {
      const chunks = [];
      for await (const chunk of request) chunks.push(chunk);
      const input = JSON.parse(Buffer.concat(chunks));
      const mapped = orderMapping(input.order);
      let output;
      if (input.operation === 'checkout') {
        output = adapter.checkout(mapped);
      } else if (input.operation === 'payment') {
        output = await adapter.payment(mapped);
      } else {
        assert.equal(input.operation, 'refund');
        const evidence = await adapter.refund({...mapped, tradeNo:input.order.trade_id,
          requestId:input.request_id.replaceAll('-', '_'), requestedAmountMinor:input.requested_amount});
        output = evidence && {...evidence, request_id:input.request_id};
      }
      reply.writeHead(200, {'content-type':'application/json'}).end(JSON.stringify(output));
    } catch {
      reply.writeHead(500).end();
    }
  });
  await new Promise(resolve => bridge.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => bridge.close(resolve)));
  const independent = mkdtempSync(join(tmpdir(), 'chainshift-signed-http-'));
  t.after(() => rmSync(independent, {recursive:true, force:true}));
  let service;
  let exited;
  async function startService(operation) {
    service = spawn('python3', ['-B', probe, operation, independent, String(bridge.address().port)],
                    {stdio:['ignore', 'pipe', 'inherit']});
    exited = once(service, 'exit');
    const stdout = createInterface({input:service.stdout});
    const [line] = await Promise.race([
      once(stdout, 'line'),
      exited.then(() => { throw Error('signed HTTP probe failed to start'); }),
    ]);
    return JSON.parse(line);
  }
  async function stopService() {
    if (service && service.exitCode === null && service.signalCode === null) service.kill();
    if (exited) await exited;
  }
  t.after(stopService);
  let ready = await startService('serve');
  const unsignedRestart = spawnSync('python3', ['-B', probe, 'prepare', independent], {encoding:'utf8', timeout:5000});
  assert.notEqual(unsignedRestart.status, 0);
  assert.match(unsignedRestart.stderr, /payment verification mode cannot change/);
  const ordersPath = '/api/cases/SIM-PO-1042/service-fee-orders';
  const post = (path, body) => fetch(`http://127.0.0.1:${ready.port}${path}`, {
    method:'POST', body:JSON.stringify(body), headers:{'content-type':'application/json'}, signal:AbortSignal.timeout(10000),
  });
  const buyer = {role:'buyer'};
  const issue = () => post(ordersPath, {...buyer, ...ready.binding});
  assert.equal(ready.order, null);
  const duplicates = await Promise.all(Array.from({length:8}, issue).map(async result => {
    const response = await result;
    assert.equal(response.status, 200);
    return response.json();
  }));
  for (const duplicate of duplicates) assert.deepEqual(duplicate, duplicates[0]);
  const httpOrder = orderMapping(duplicates[0]);
  const callsBeforeCheckout = seen.length;
  const route = (action, body) => post(`${ordersPath}/${httpOrder.merchantOrderId}/${action}`, body);
  assert.equal((await route('checkout', {role:'supplier:P'})).status, 409);
  const checkoutResult = await route('checkout', buyer);
  assert.equal(checkoutResult.status, 200);
  const checkoutUrl = new URL((await checkoutResult.json()).checkout_url);
  assert.equal(JSON.parse(checkoutUrl.searchParams.get('biz_content')).out_trade_no, httpOrder.outTradeNo);
  assert.equal((await route('verify', {...buyer, simulate_paid:true})).status, 409);
  assert.equal(seen.length, callsBeforeCheckout);
  assert.equal((await route('export', buyer)).status, 409);
  response.method = 'alipay.trade.query';
  response.body = {...paymentBody, out_trade_no:httpOrder.outTradeNo, trade_status:'WAIT_BUYER_PAY'};
  assert.equal((await (await route('verify', buyer)).json()).delivery, null);
  assert.equal((await route('export', buyer)).status, 409);
  response.body = {...response.body, trade_status:'TRADE_SUCCESS'};
  response.signedBody = {...response.body, total_amount:'9.99'};
  assert.equal((await (await route('verify', buyer)).json()).delivery, null);
  assert.equal((await route('export', buyer)).status, 409);
  response.signedBody = null;
  response.body = {...response.body, trade_status:'TRADE_SUCCESS'};
  const granted = await (await route('verify', buyer)).json();
  assert.equal(granted.delivery.result_fingerprint, httpOrder.resultFingerprint);
  assert.equal((await route('checkout', buyer)).status, 409);
  const delivered = await route('export', buyer);
  assert.equal(delivered.status, 200);
  const packet = Buffer.from(await delivered.arrayBuffer());
  assert.equal(delivered.headers.get('content-digest'), `sha-256=:${createHash('sha256').update(packet).digest('base64')}:`);

  response.method = 'alipay.trade.fastpay.refund.query';
  response.body = {...refundBody, out_trade_no:httpOrder.outTradeNo, refund_amount:'3.90',
    out_request_no:`SIM-REFUND-first-${httpOrder.merchantOrderId}`.replaceAll('-', '_'), refund_status:'PENDING'};
  const finance = {role:'finance'};
  assert.equal((await (await route('verify-refund', {...finance, stage:'pending'})).json()).order.refunded_amount_minor, 0);
  response.body = {...response.body, refund_status:'REFUND_SUCCESS'};
  assert.equal((await (await route('verify-refund', {...finance, stage:'partial'})).json()).order.refunded_amount_minor, 390);
  const partialExport = await route('export', buyer);
  assert.equal(partialExport.status, 200);
  const partialPacket = Buffer.from(await partialExport.arrayBuffer());
  const binding = ready.binding;
  await stopService();
  ready = await startService('resume');
  assert.deepEqual(ready.binding, binding);
  assert.equal(ready.order.merchant_order_id, httpOrder.merchantOrderId);
  assert.equal(ready.order.entitlement_id, granted.delivery.entitlement_id);
  assert.equal(ready.order.refunded_amount_minor, 390);
  const resumedExport = await route('export', buyer);
  assert.equal(resumedExport.status, 200);
  assert.equal(resumedExport.headers.get('cache-control'), 'no-store');
  assert.deepEqual(Buffer.from(await resumedExport.arrayBuffer()), partialPacket);
  response.body = {...response.body, refund_amount:'6.00',
    out_request_no:`SIM-REFUND-second-${httpOrder.merchantOrderId}`.replaceAll('-', '_')};
  const refunded = await (await route('verify-refund', {...finance, stage:'remaining'})).json();
  assert.equal(refunded.order.status, 'refunded');
  assert.equal(refunded.order.refunded_amount_minor, 990);
  assert.equal((await route('export', buyer)).status, 409);
  await stopService();
  ready = await startService('resume');
  assert.deepEqual(ready.order, refunded.order);
  const repeatedIssue = await issue();
  assert.equal(repeatedIssue.status, 200);
  assert.deepEqual(await repeatedIssue.json(), refunded.order);
  assert.equal((await route('checkout', buyer)).status, 409);
  assert.equal((await route('export', buyer)).status, 409);
  response.method = 'alipay.trade.query';
  response.body = {...paymentBody, out_trade_no:httpOrder.outTradeNo};
  const stale = await (await route('verify', buyer)).json();
  assert.deepEqual(stale.order, refunded.order);
  assert.equal(stale.delivery, null);
  t.diagnostic('8 concurrent first-issue requests created one order; partial refund survived restart with an identical download; full refund survived restart and rejected checkout and download');
});
