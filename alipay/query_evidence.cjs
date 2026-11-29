const { createPrivateKey, createPublicKey } = require('node:crypto');
const { AlipaySdk } = require('alipay-sdk');

const COMPLETED = new Set(['TRADE_SUCCESS', 'TRADE_FINISHED']);
const LIVE_GATEWAY = 'https://openapi.alipay.com/gateway.do';
const SANDBOX_GATEWAY = 'https://openapi-sandbox.dl.alipaydev.com/gateway.do';
const identifier = value => typeof value === 'string' && /^[A-Za-z0-9_]{1,64}$/.test(value);
const tradeIdentifier = value => typeof value === 'string' && /^\d{16,64}$/.test(value);

function amountMinor(value) {
  const match = typeof value === 'string' && /^(\d{1,9})(?:\.(\d{1,2}))?$/.exec(value);
  return match ? Number(match[1]) * 100 + Number((match[2] || '').padEnd(2, '0')) : null;
}

function parseNotification(form) {
  if (typeof form !== 'string' || !form || Buffer.byteLength(form, 'utf8') > 32768) return null;
  const fields = Object.create(null);
  const decode = value => decodeURIComponent(value.replaceAll('+', ' '));
  try {
    for (const pair of form.split('&')) {
      const separator = pair.indexOf('=');
      if (separator < 1) return null;
      const key = decode(pair.slice(0, separator));
      if (!/^[a-z][a-z0-9_]{0,63}$/.test(key) || Object.hasOwn(fields, key)) return null;
      fields[key] = decode(pair.slice(separator + 1));
    }
  } catch {
    return null;
  }
  return fields;
}

function paymentReturnUrl(value) {
  const url = new URL(value);
  if (url.protocol !== 'https:' || url.username || url.password || url.hash || url.search) {
    throw new TypeError('checkout return URL must be configured server-side as an HTTPS route');
  }
  return url.href;
}

function providerRoute(environment, offlineGateway) {
  const mode = environment ?? (offlineGateway === undefined ? null : 'simulation');
  if (mode === 'simulation') {
    if (typeof offlineGateway !== 'string' || !/^http:\/\/127\.0\.0\.1:[0-9]{1,5}\/gateway\.do$/.test(offlineGateway)) {
      throw new TypeError('offline fixture gateway must be loopback');
    }
    const url = new URL(offlineGateway);
    if (!url.port || Number(url.port) === 0) throw new TypeError('a nondefault fixture port is required');
    return {mode, gateway:offlineGateway};
  }
  if (offlineGateway !== undefined || (mode !== 'sandbox' && mode !== 'live')) {
    throw new TypeError('explicit payment environment and matching gateway required');
  }
  return {mode, gateway:mode === 'sandbox' ? SANDBOX_GATEWAY : LIVE_GATEWAY};
}

function createEvidenceQueries(config) {
  const { appId, sellerId, ledgerMerchantId, applicationPrivateKey, alipayPublicKey,
    environment, offlineGateway, checkoutReturnUrl } = config;
  const {mode, gateway} = providerRoute(environment, offlineGateway);
  if (!identifier(appId) || !identifier(sellerId) || typeof ledgerMerchantId !== 'string'
      || !ledgerMerchantId || ledgerMerchantId.length > 128) {
    throw new TypeError('server-bound merchant scope is required');
  }
  const keys = [createPrivateKey(applicationPrivateKey), createPublicKey(alipayPublicKey)];
  if (keys.some(key => key.asymmetricKeyType !== 'rsa' || key.asymmetricKeyDetails.modulusLength < 2048)) {
    throw new TypeError('RSA2 requires an application key and a pinned provider key');
  }
  const sdk = new AlipaySdk({appId, privateKey:keys[0].export({type:'pkcs1', format:'pem'}),
    alipayPublicKey:keys[1].export({type:'spki', format:'pem'}),
    gateway, signType:'RSA2', camelcase:false, timeout:5000});
  const returnUrl = checkoutReturnUrl === undefined ? null : paymentReturnUrl(checkoutReturnUrl);

  async function query(method, params) {
    try {
      const response = await sdk.exec(method, {bizContent:params}, {validateSign:true});
      if (!response || typeof response !== 'object' || Array.isArray(response) || response.code !== '10000'
          || ('app_id' in response && response.app_id !== appId)
          || ('seller_id' in response && response.seller_id !== sellerId)) return null;
      return response;
    } catch {
      // SDK errors may contain raw gateway responses. Keep these out of app logs.
      return null;
    }
  }

  function bound(order) {
    return order && typeof order.merchantOrderId === 'string' && order.merchantOrderId.length > 0
      && order.merchantOrderId.length <= 128 && identifier(order.outTradeNo)
      && order.mode === mode && order.merchantId === ledgerMerchantId && order.currency === 'CNY'
      && Number.isSafeInteger(order.amountMinor) && order.amountMinor > 0;
  }

  async function payment(order) {
    if (!bound(order)) throw new TypeError('persisted payment order mapping required');
    const value = await query('alipay.trade.query', {out_trade_no:order.outTradeNo});
    if (!value || value.out_trade_no !== order.outTradeNo || !tradeIdentifier(value.trade_no)
        || !COMPLETED.has(value.trade_status) || amountMinor(value.total_amount) !== order.amountMinor) return null;
    return {merchant_order_id:order.merchantOrderId, merchant_id:ledgerMerchantId, trade_id:value.trade_no,
      amount_minor:order.amountMinor, currency:'CNY', status:'paid'};
  }

  return {
    checkout(order) {
      if (!returnUrl || !bound(order) || order.status !== 'awaiting_payment'
          || !Number.isSafeInteger(order.acceptedVersion) || order.acceptedVersion < 2
          || typeof order.resultFingerprint !== 'string' || !/^[a-f0-9]{64}$/.test(order.resultFingerprint)
          || order.amountMinor > 10_000_000_000) {
        throw new TypeError('eligible persisted accepted-result order with matching merchant and environment required');
      }
      const units = Math.floor(order.amountMinor / 100);
      const cents = String(order.amountMinor % 100).padStart(2, '0');
      // Only the opaque provider order number and price leave the service.
      return sdk.pageExecute('alipay.trade.page.pay', 'GET', {returnUrl, bizContent: {
        out_trade_no:order.outTradeNo, total_amount:`${units}.${cents}`, product_code:'FAST_INSTANT_TRADE_PAY',
        subject:'ChainShift 采购修订审计包',
      }});
    },
    payment,
    async paymentAfterNotification(order, form) {
      if (!bound(order)) throw new TypeError('persisted payment order mapping required');
      const notice = parseNotification(form);
      if (!notice || notice.sign_type !== 'RSA2' || notice.app_id !== appId
          || notice.seller_id !== sellerId || notice.out_trade_no !== order.outTradeNo
          || !tradeIdentifier(notice.trade_no) || !COMPLETED.has(notice.trade_status)
          || amountMinor(notice.total_amount) !== order.amountMinor) return null;
      try {
        if (!sdk.checkNotifySignV2(notice)) return null;
      } catch {
        return null;
      }
      const confirmed = await payment(order);
      return confirmed?.trade_id === notice.trade_no ? confirmed : null;
    },
    async refund(order) {
      if (!bound(order) || !tradeIdentifier(order.tradeNo) || !identifier(order.requestId)
          || !Number.isSafeInteger(order.requestedAmountMinor) || order.requestedAmountMinor <= 0
          || order.requestedAmountMinor > order.amountMinor) {
        throw new TypeError('persisted payment trade, refund request and requested refund amount required');
      }
      const value = await query('alipay.trade.fastpay.refund.query', {
        out_trade_no:order.outTradeNo, trade_no:order.tradeNo, out_request_no:order.requestId,
      });
      if (!value || value.out_trade_no !== order.outTradeNo || value.trade_no !== order.tradeNo
          || value.out_request_no !== order.requestId || value.refund_status !== 'REFUND_SUCCESS'
          || amountMinor(value.total_amount) !== order.amountMinor) return null;
      const amount = amountMinor(value.refund_amount);
      if (amount !== order.requestedAmountMinor) return null;
      return {merchant_order_id:order.merchantOrderId, merchant_id:ledgerMerchantId, trade_id:order.tradeNo,
        request_id:order.requestId, amount_minor:amount, currency:'CNY', status:'REFUND_SUCCESS'};
    },
  };
}

module.exports = { createEvidenceQueries };
