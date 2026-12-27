import test from 'node:test';
import assert from 'node:assert';
import crypto from 'node:crypto';
import { UzPayment } from '../dist/index.js';

test('UzPayment Node SDK - Click Invoice URL generation and encoding', () => {
  const gateway = new UzPayment({
    click: {
      serviceId: '12345',
      merchantId: '67890',
      secretKey: 'my_secret_key'
    }
  });

  const url = gateway.createClickInvoiceUrl({
    amount: 150000,
    orderId: 'ORD 001&x=2',
    returnUrl: 'https://mysite.uz/success?ok=1'
  });

  const parsed = new URL(url);
  assert.strictEqual(parsed.searchParams.get('service_id'), '12345');
  assert.strictEqual(parsed.searchParams.get('amount'), '150000');
  assert.strictEqual(parsed.searchParams.get('transaction_param'), 'ORD 001&x=2');
  assert.strictEqual(parsed.searchParams.get('return_url'), 'https://mysite.uz/success?ok=1');

  const tiynUrl = gateway.createClickInvoiceUrl({ amount: 150050, orderId: 'ORD-T', unit: 'tiyn' });
  assert.strictEqual(new URL(tiynUrl).searchParams.get('amount'), '1500.50');
});

test('UzPayment Node SDK - Payme Invoice URL (testMode, returnUrl, exact tiyn, guards)', () => {
  const gateway = new UzPayment({
    payme: {
      merchantId: 'payme_merchant_1',
      secretKey: 'payme_secret',
      testMode: true
    }
  });

  const url = gateway.createPaymeInvoiceUrl({
    amount: 450000,
    orderId: 'ORD-777',
    returnUrl: 'https://mysite.uz/success?ok=1'
  });

  assert.ok(url.startsWith('https://test.paycom.uz/'));
  const decoded = Buffer.from(url.replace('https://test.paycom.uz/', ''), 'base64').toString('utf-8');
  assert.strictEqual(decoded, 'm=payme_merchant_1;ac.order_id=ORD-777;a=45000000;c=https://mysite.uz/success?ok=1');

  const tiynUrl = gateway.createPaymeInvoiceUrl({ amount: 450000, orderId: 'ORD-T', unit: 'tiyn' });
  const tiynDecoded = Buffer.from(tiynUrl.replace('https://test.paycom.uz/', ''), 'base64').toString('utf-8');
  assert.strictEqual(tiynDecoded, 'm=payme_merchant_1;ac.order_id=ORD-T;a=450000');

  assert.throws(() => gateway.createPaymeInvoiceUrl({ amount: 1000, orderId: 'ORD;a=1' }));
  assert.throws(() => gateway.createPaymeInvoiceUrl({ amount: 1000, orderId: 'ORD=1' }));
  assert.throws(() => gateway.createPaymeInvoiceUrl({ amount: 1000, orderId: 'ORD', returnUrl: 'https://x.uz;a=1' }));
  assert.throws(() => gateway.createPaymeInvoiceUrl({ amount: 0, orderId: 'ORD' }));
  assert.throws(() => gateway.createPaymeInvoiceUrl({ amount: NaN, orderId: 'ORD' }));
});

test('UzPayment Node SDK - Uzum Invoice URL (units and encoding)', () => {
  const gateway = new UzPayment({
    uzum: {
      terminalId: 'term 1',
      secretKey: 'uz_sec'
    }
  });

  const url = gateway.createUzumInvoiceUrl({
    amount: 150000,
    orderId: 'ORD&1=2',
    returnUrl: 'https://mysite.uz/done?s=ok'
  });
  const parsed = new URL(url);
  assert.strictEqual(parsed.searchParams.get('serviceId'), 'term 1');
  assert.strictEqual(parsed.searchParams.get('amount'), '15000000');
  assert.strictEqual(parsed.searchParams.get('orderId'), 'ORD&1=2');
  assert.strictEqual(parsed.searchParams.get('returnUrl'), 'https://mysite.uz/done?s=ok');

  const tiynUrl = gateway.createUzumInvoiceUrl({ amount: 150000, orderId: 'ORD-T', unit: 'tiyn' });
  assert.strictEqual(new URL(tiynUrl).searchParams.get('amount'), '150000');
});

test('UzPayment Node SDK - verifyClickSignature (action 0/1, prepareId, serviceId, empty secret)', () => {
  const secret = 'click_secret';
  const gateway = new UzPayment({
    click: { serviceId: '100', merchantId: '200', secretKey: secret }
  });

  const prepRaw = `111100${secret}ORD-15000002026-09-05`;
  const prepSign = crypto.createHash('md5').update(prepRaw).digest('hex');
  assert.strictEqual(
    gateway.verifyClickSignature({
      clickTransId: '111',
      serviceId: '100',
      merchantTransId: 'ORD-1',
      amount: 50000,
      action: 0,
      signTime: '2026-09-05',
      signString: prepSign
    }),
    true
  );

  // Wrong serviceId -> false
  assert.strictEqual(
    gateway.verifyClickSignature({
      clickTransId: '111',
      serviceId: '999',
      merchantTransId: 'ORD-1',
      amount: 50000,
      action: 0,
      signTime: '2026-09-05',
      signString: crypto.createHash('md5').update(`111999${secret}ORD-15000002026-09-05`).digest('hex')
    }),
    false
  );

  // action=1 Complete with merchantPrepareId
  const compSign = crypto.createHash('md5').update(`111100${secret}ORD-1PREP-75000012026-09-05`).digest('hex');
  assert.strictEqual(
    gateway.verifyClickSignature({
      clickTransId: '111',
      serviceId: '100',
      merchantTransId: 'ORD-1',
      merchantPrepareId: 'PREP-7',
      amount: 50000,
      action: 1,
      signTime: '2026-09-05',
      signString: compSign
    }),
    true
  );

  // action=1 missing merchantPrepareId -> false
  assert.strictEqual(
    gateway.verifyClickSignature({
      clickTransId: '111',
      serviceId: '100',
      merchantTransId: 'ORD-1',
      amount: 50000,
      action: 1,
      signTime: '2026-09-05',
      signString: compSign
    }),
    false
  );

  // Empty secret -> false
  const emptyGw = new UzPayment({ click: { serviceId: '100', merchantId: '200', secretKey: '' } });
  assert.strictEqual(
    emptyGw.verifyClickSignature({
      clickTransId: '111',
      serviceId: '100',
      merchantTransId: 'ORD-1',
      amount: 50000,
      action: 0,
      signTime: '2026-09-05',
      signString: prepSign
    }),
    false
  );
});

test('UzPayment Node SDK - verifyPaymeAuth strict checks', () => {
  const secret = 'sec:ret:123';
  const gateway = new UzPayment({ payme: { merchantId: 'm1', secretKey: secret } });
  const ok = 'Basic ' + Buffer.from(`Paycom:${secret}`).toString('base64');
  const badUser = 'Basic ' + Buffer.from(`evil:${secret}`).toString('base64');

  assert.strictEqual(gateway.verifyPaymeAuth(ok), true);
  assert.strictEqual(gateway.verifyPaymeAuth(badUser), false);
  assert.strictEqual(gateway.verifyPaymeAuth('Basic !!!bad!!!'), false);
  assert.strictEqual(gateway.verifyPaymeAuth('Bearer token'), false);

  const emptyGw = new UzPayment({ payme: { merchantId: 'm1', secretKey: '' } });
  assert.strictEqual(emptyGw.verifyPaymeAuth('Basic ' + Buffer.from('Paycom:').toString('base64')), false);
});

test('UzPayment Node SDK - Soliq OFD Fiscal receipt (12% default and 0% VAT preserved)', () => {
  const gateway = new UzPayment({});
  const receipt = {
    orderId: 'ORD-555',
    items: [
      {
        name: "Dasturiy ta'minot litsenziyasi",
        spic: '08623001001000000',
        packageCode: '796',
        price: 50000000,
        count: 1,
        vatPercent: 12
      },
      {
        name: 'QQSsiz xizmat',
        spic: '08623001001000000',
        packageCode: '796',
        price: 10000000,
        count: 1,
        vatPercent: 0
      },
      {
        name: 'Default VAT',
        spic: '08623001001000000',
        packageCode: '796',
        price: 10000000
      }
    ]
  };

  const paymeDetail = gateway.createPaymeFiscalDetail(receipt);
  assert.strictEqual(paymeDetail.receipt_type, 0);
  assert.strictEqual(paymeDetail.items.length, 3);
  assert.strictEqual(paymeDetail.items[0].vat_percent, 12);
  assert.strictEqual(paymeDetail.items[0].vat, 5357143);
  assert.strictEqual(paymeDetail.items[1].vat_percent, 0);
  assert.strictEqual(paymeDetail.items[1].vat, 0);
  assert.strictEqual(paymeDetail.items[2].vat_percent, 12);

  assert.throws(() =>
    gateway.createPaymeFiscalDetail({
      orderId: 'BAD',
      items: [{ name: 'Bad', spic: '123', packageCode: '796', price: 100 }]
    })
  );
});
