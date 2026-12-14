/**
 * Login and requests for Deco firmware that does not offer the LuCI JSON login
 * (seen on the Deco S7). Such a router answers HTTP 401 to the normal key
 * request and instead serves the API through the encrypted session of its own
 * web interface.
 *
 * Ported from amosyuen/ha-tplink-deco (pull request 589, by pmoranga and
 * dkwolf1), used under the MIT License:
 *
 * Copyright (c) 2021 amosyuen
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */
import crypto, { KeyObject } from 'crypto';
import type { HttpClient, AppLogger } from './http';
import { AESKey, generateAESKey, AES128Encrypt, AES128Decrypt } from './utils/aes';
import { generateRsaKey, encryptRsa } from './utils/rsa';

/** Fields this firmware returns as text although the app treats them as numbers. */
const NUMERIC_FIELDS = ['error_code', 'up_speed', 'down_speed', 'remain_time', 'cpu_usage', 'mem_usage'];

function toNumbers(key: string, value: unknown): unknown {
  if (NUMERIC_FIELDS.includes(key) && typeof value === 'string' && value !== '' && !Number.isNaN(Number(value))) {
    return Number(value);
  }
  return value;
}

/** The web interface's challenge function ($.su.encrypt). */
function securityEncode(left: string, right: string, alphabet: string): string {
  let encoded = '';
  for (let i = 0; i < Math.max(left.length, right.length); i++) {
    const a = i < left.length ? left.charCodeAt(i) : 187;
    const b = i < right.length ? right.charCodeAt(i) : 187;
    encoded += alphabet[(a ^ b) % alphabet.length];
  }
  return encoded;
}

function rsaHex(text: string, key: KeyObject): string {
  const blockSize = (key.asymmetricKeyDetails?.modulusLength ?? 512) / 8 - 11;
  let out = '';
  for (let i = 0; i < text.length; i += blockSize) {
    out += encryptRsa(text.substring(i, i + blockSize), key);
  }
  return out;
}

const lines = (text: string) => text.replace(/[\r\n]+$/, '').split(/\r?\n/);

export default class LegacySession {
  private constructor(
    private readonly http: HttpClient,
    private readonly logger: AppLogger,
    private readonly id: string,
    private readonly aes: AESKey,
    private readonly rsa: KeyObject,
    private readonly sequence: number,
  ) {}

  /**
   * Performs the handshake. The session is only returned once every step has
   * succeeded, so requests from other devices never see a half-built one.
   * Nothing derived from the password is logged.
   */
  static async login(http: HttpClient, password: string, logger: AppLogger): Promise<LegacySession> {
    const fail = (step: string, status: number) => new Error(
      `NETWORK: The Deco login failed at step "${step}" (HTTP ${status}). Please send a diagnostic report from this app.`,
    );
    const post = async (step: string, query: string, body = '') => {
      const response = await http.postText(`/?${query}`, body);
      logger.log(`legacy.ts: ${step}: HTTP ${response.status}, status line ${lines(response.text)[0]?.slice(0, 5)}`);
      return response;
    };

    const challenge = await post('challenge', 'code=7&asyn=1');
    const challengeLines = lines(challenge.text);
    if (challengeLines.length < 5) throw fail('challenge', challenge.status);

    const enable = await post('enable', 'code=16&asyn=0', 'enable');
    if (!enable.text.startsWith('00000')) throw fail('enable', enable.status);

    const keys = await post('keys', 'code=16&asyn=0', 'get');
    const [result, exponent, modulus, sequence] = lines(keys.text);
    const rsa = result === '00000' && modulus ? generateRsaKey([modulus, exponent]) : null;
    if (!rsa || !Number.isFinite(Number(sequence))) throw fail('keys', keys.status);

    const passwordMd5 = crypto.createHash('md5').update(password).digest('hex');
    const id = securityEncode(challengeLines[3], passwordMd5, challengeLines[4]);
    const query = `asyn=0&id=${encodeURIComponent(id)}`;

    const login = await post('password', `code=7&${query}`, rsaHex(password, rsa));
    if (login.status !== 200 || !login.text.startsWith('00000')) {
      throw new Error(
        'CREDENTIALS: The Deco turned down the password. Use the local admin password from the Deco app (not your TP-Link account password), and log out of the Deco web page before trying again.',
      );
    }

    const aes = generateAESKey();
    const setKey = await post('set key', `code=16&${query}`, `set ${rsaHex(`k=${aes.key}&i=${aes.iv}`, rsa)}`);
    if (!setKey.text.startsWith('00000')) throw fail('set key', setKey.status);

    logger.log('legacy.ts: login successful');
    return new LegacySession(http, logger, id, aes, rsa, Number(sequence));
  }

  /** Sends one API request; `path` is the normal `;stok=.../admin/...` path. */
  async request(path: string, form: string, body: string): Promise<any> {
    const endpoint = path.replace(/^;stok=[^/]*/, '');
    const data = AES128Encrypt(body, this.aes);
    const sign = rsaHex(`k=${this.aes.key}&i=${this.aes.iv}&s=${this.sequence + data.length}`, this.rsa);
    this.logger.log(`legacy.ts: POST ${endpoint}?form=${form}`);

    const response = await this.http.postText(
      `${endpoint}?form=${encodeURIComponent(form)}&id=${encodeURIComponent(this.id)}`,
      `sign=${sign}&data=${data}`,
      form === 'client_list' ? 30000 : undefined,
    );
    // Same meaning as with the normal login: an endpoint this node does not
    // answer, or a stale session (the device logs in again if it persists).
    if (response.status === 200 && !response.text) {
      return { error_code: -9001, result: {} };
    }
    const decoded = response.status === 200 && response.text ? AES128Decrypt(response.text, this.aes) : '';
    if (!decoded) {
      // An expired session answers with an error page or nothing at all.
      this.logger.error(`legacy.ts: ${endpoint}?form=${form} rejected: HTTP ${response.status}, ${response.text.length}B`);
      throw Object.assign(new Error(`HTTP ${response.status}: the Deco session is no longer valid`), { httpStatus: response.status });
    }
    return JSON.parse(decoded, toNumbers);
  }
}
