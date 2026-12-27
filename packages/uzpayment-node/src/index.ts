import * as crypto from 'crypto';

export type AmountUnit = 'uzs' | 'tiyn';

export interface PaymeConfig {
  merchantId: string;
  secretKey: string;
  testMode?: boolean;
}

export interface ClickConfig {
  serviceId: string;
  merchantId: string;
  secretKey: string;
}

export interface UzumConfig {
  terminalId: string;
  secretKey: string;
}

export interface PaynetConfig {
  serviceId: string;
  secretKey: string;
}

export interface UzPaymentOptions {
  payme?: PaymeConfig;
  click?: ClickConfig;
  uzum?: UzumConfig;
  paynet?: PaynetConfig;
}

export interface CreateInvoiceOptions {
  /** Strictly positive amount in `unit` (defaults to 'uzs'). */
  amount: number;
  orderId: string;
  returnUrl?: string;
  description?: string;
  /** Explicit amount unit: 'uzs' (default, 1 UZS = 100 tiyn) or 'tiyn'. */
  unit?: AmountUnit;
}

export interface OfdItem {
  name: string;        // Tovar yoki xizmat nomi
  spic: string;        // MXIK / IKPU 17-xonali identifikatsiya kodi
  packageCode: string; // O'lchov birligi kodi (masalan, '796')
  price: number;       // Tiyinlarda (1 UZS = 100 tiyin)
  count?: number;      // Soni (default: 1)
  vatPercent?: number; // QQS (12 yoki 0)
}

export interface OfdFiscalReceipt {
  orderId: string;
  items: OfdItem[];
  clientPhone?: string;
}

export interface ClickSignatureParams {
  clickTransId: string | number;
  serviceId: string | number;
  secretKey?: string;
  merchantTransId: string;
  /** Required when action is 1 (Complete). */
  merchantPrepareId?: string | number;
  amount: string | number;
  action: string | number;
  signTime: string;
  signString: string;
  /** Optional override; defaults to configured click.serviceId when present. */
  expectedServiceId?: string | number;
}

const BASE64_PATTERN = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const DIGITS_17_PATTERN = /^\d{17}$/;
const DIGITS_PATTERN = /^\d+$/;

function timingSafeStringEqual(a: string, b: string): boolean {
  const digestA = crypto.createHash('sha256').update(a, 'utf8').digest();
  const digestB = crypto.createHash('sha256').update(b, 'utf8').digest();
  return crypto.timingSafeEqual(digestA, digestB);
}

function toTiyn(amount: number, unit: AmountUnit = 'uzs'): number {
  if (unit !== 'uzs' && unit !== 'tiyn') {
    throw new Error(`UzPayment: Unsupported amount unit "${String(unit)}". Expected "uzs" or "tiyn".`);
  }
  if (typeof amount !== 'number' || !Number.isFinite(amount) || amount <= 0) {
    throw new Error('UzPayment: amount must be a finite positive number.');
  }
  if (unit === 'tiyn') {
    if (!Number.isSafeInteger(amount)) {
      throw new Error('UzPayment: amount in tiyn must be a safe integer.');
    }
    return amount;
  }
  const scaled = amount * 100;
  const rounded = Math.round(scaled);
  if (Math.abs(scaled - rounded) > 1e-6 || !Number.isSafeInteger(rounded) || rounded <= 0) {
    throw new Error('UzPayment: amount in UZS cannot have more than 2 decimal places or exceed safe integer range.');
  }
  return rounded;
}

function toUzsString(amount: number, unit: AmountUnit = 'uzs'): string {
  const tiyn = toTiyn(amount, unit);
  if (tiyn % 100 === 0) {
    return String(tiyn / 100);
  }
  return (tiyn / 100).toFixed(2);
}

function assertNoPaymeDelimiter(value: string, fieldName: string, allowEquals = false): string {
  if (!value || /[\r\n;]/.test(value) || (!allowEquals && value.includes('='))) {
    throw new Error(`UzPayment: ${fieldName} contains forbidden delimiter or control characters.`);
  }
  return value;
}

export class UzPayment {
  private config: UzPaymentOptions;

  constructor(config: UzPaymentOptions) {
    this.config = config;
  }

  /**
   * Generates a Click checkout URL.
   * Accepts `amount` in `unit` (defaults to 'uzs') and sends amount in UZS.
   */
  public createClickInvoiceUrl(options: CreateInvoiceOptions): string {
    if (!this.config.click) {
      throw new Error('UzPayment: Click configuration is required to generate Click invoice URL.');
    }
    const { serviceId, merchantId } = this.config.click;
    const amountUzs = toUzsString(options.amount, options.unit ?? 'uzs');
    let url =
      `https://my.click.uz/services/pay?service_id=${encodeURIComponent(serviceId)}` +
      `&merchant_id=${encodeURIComponent(merchantId)}` +
      `&amount=${encodeURIComponent(amountUzs)}` +
      `&transaction_param=${encodeURIComponent(options.orderId)}`;
    if (options.returnUrl) {
      url += `&return_url=${encodeURIComponent(options.returnUrl)}`;
    }
    return url;
  }

  /**
   * Generates a Payme (Paycom) checkout URL with Base64 encoded payload.
   * Accepts `amount` in `unit` (defaults to 'uzs') and sends amount in tiyn (1 UZS = 100 tiyn).
   * Respects `payme.testMode` and `options.returnUrl`.
   */
  public createPaymeInvoiceUrl(options: CreateInvoiceOptions): string {
    if (!this.config.payme) {
      throw new Error('UzPayment: Payme configuration is required to generate Payme invoice URL.');
    }
    const { merchantId, testMode } = this.config.payme;
    const amountInTiyin = toTiyn(options.amount, options.unit ?? 'uzs');
    const cleanMerchantId = assertNoPaymeDelimiter(merchantId, 'merchantId');
    const cleanOrderId = assertNoPaymeDelimiter(options.orderId, 'orderId');
    let params = `m=${cleanMerchantId};ac.order_id=${cleanOrderId};a=${amountInTiyin}`;
    if (options.returnUrl) {
      const cleanReturnUrl = assertNoPaymeDelimiter(options.returnUrl, 'returnUrl', true);
      params += `;c=${cleanReturnUrl}`;
    }
    const base64Params = Buffer.from(params, 'utf-8').toString('base64');
    const baseUrl = testMode ? 'https://test.paycom.uz' : 'https://checkout.paycom.uz';
    return `${baseUrl}/${base64Params}`;
  }

  /**
   * Generates an Uzum Bank payment URL.
   * Standardized with Python `UzumProvider.generate_payment_link`:
   * accepts `amount` in `unit` (defaults to 'uzs') and sends amount in **tiyn** (1 UZS = 100 tiyn).
   */
  public createUzumInvoiceUrl(options: CreateInvoiceOptions): string {
    if (!this.config.uzum) {
      throw new Error('UzPayment: Uzum configuration is required to generate Uzum invoice URL.');
    }
    const { terminalId } = this.config.uzum;
    const amountInTiyin = toTiyn(options.amount, options.unit ?? 'uzs');
    let url =
      `https://www.uzumbank.uz/open-service?serviceId=${encodeURIComponent(terminalId)}` +
      `&amount=${encodeURIComponent(String(amountInTiyin))}` +
      `&orderId=${encodeURIComponent(options.orderId)}`;
    if (options.returnUrl) {
      url += `&returnUrl=${encodeURIComponent(options.returnUrl)}`;
    }
    return url;
  }

  /**
   * Verifies Click MD5 Prepare (action=0) / Complete (action=1) signature (fail-closed, constant-time).
   * For action=1, `merchantPrepareId` is required and unconditionally included in MD5.
   */
  public verifyClickSignature(params: ClickSignatureParams): boolean {
    const secret = params.secretKey ?? this.config.click?.secretKey;
    if (!secret || typeof secret !== 'string') return false;
    if (!params.signString || typeof params.signString !== 'string') return false;

    const serviceId = String(params.serviceId ?? '');
    const expectedServiceId = params.expectedServiceId ?? this.config.click?.serviceId;
    if (expectedServiceId !== undefined) {
      const expectedSvcStr = String(expectedServiceId);
      if (!expectedSvcStr || !timingSafeStringEqual(serviceId, expectedSvcStr)) {
        return false;
      }
    }

    const action = String(params.action ?? '');
    let raw: string;
    if (action === '1') {
      const prepareId = params.merchantPrepareId === undefined || params.merchantPrepareId === null
        ? ''
        : String(params.merchantPrepareId).trim();
      if (!prepareId) return false;
      raw = `${params.clickTransId}${serviceId}${secret}${params.merchantTransId}${prepareId}${params.amount}${action}${params.signTime}`;
    } else if (action === '0') {
      raw = `${params.clickTransId}${serviceId}${secret}${params.merchantTransId}${params.amount}${action}${params.signTime}`;
    } else {
      return false;
    }

    const hash = crypto.createHash('md5').update(raw, 'utf8').digest('hex').toLowerCase();
    return timingSafeStringEqual(hash, params.signString.trim().toLowerCase());
  }

  /**
   * Verifies Payme Basic Auth header (fail-closed, constant-time, supports ':' in secretKey).
   */
  public verifyPaymeAuth(authHeader: string): boolean {
    const secretKey = this.config.payme?.secretKey;
    if (!secretKey || typeof secretKey !== 'string') return false;
    if (!authHeader || typeof authHeader !== 'string') return false;

    const parts = authHeader.trim().split(/\s+/);
    if (parts.length !== 2 || parts[0].toLowerCase() !== 'basic') return false;

    const encoded = parts[1];
    if (!encoded || !BASE64_PATTERN.test(encoded)) return false;

    const credentials = Buffer.from(encoded, 'base64').toString('utf-8');
    const colonIndex = credentials.indexOf(':');
    if (colonIndex === -1) return false;

    const login = credentials.slice(0, colonIndex);
    const key = credentials.slice(colonIndex + 1);
    return timingSafeStringEqual(login, 'Paycom') && timingSafeStringEqual(key, secretKey);
  }

  /**
   * Generates Soliq OFD Fiscal receipt payload for Payme JSON-RPC.
   */
  public createPaymeFiscalDetail(receipt: OfdFiscalReceipt) {
    return {
      receipt_type: 0,
      items: receipt.items.map(item => {
        if (!DIGITS_17_PATTERN.test(item.spic)) {
          throw new Error('UzPayment: OFD item spic (MXIK/IKPU) must be exactly 17 digits.');
        }
        if (!DIGITS_PATTERN.test(item.packageCode)) {
          throw new Error('UzPayment: OFD item packageCode must be a non-empty numeric string.');
        }
        const count = item.count ?? 1;
        if (!Number.isSafeInteger(count) || count <= 0) {
          throw new Error('UzPayment: OFD item count must be a positive integer.');
        }
        if (!Number.isSafeInteger(item.price) || item.price < 0) {
          throw new Error('UzPayment: OFD item price must be a non-negative integer (tiyn).');
        }
        const vatPercent = item.vatPercent ?? 12;
        if (!Number.isSafeInteger(vatPercent) || vatPercent < 0 || vatPercent > 100) {
          throw new Error('UzPayment: OFD item vatPercent must be an integer between 0 and 100.');
        }
        const total = item.price * count;
        const vat = vatPercent > 0 ? Math.round((total * vatPercent) / (100 + vatPercent)) : 0;
        return {
          title: item.name,
          price: item.price,
          count: count,
          code: item.spic,
          units: Number(item.packageCode),
          vat_percent: vatPercent,
          package_code: item.packageCode,
          vat: vat
        };
      })
    };
  }
}

export default UzPayment;
