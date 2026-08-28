"use strict";

(function exposePasscode(global) {
  const VERSION = "OSH1";
  const CHECK_NAMESPACE = "safety-flight-completion-v1";
  const CODE_PATTERN = /^OSH1-([0-9A-Z]+)-([0-9A-F]{16})-([0-9A-F]{12})$/;

  function normalizeEmail(value = "") {
    return String(value).trim().toLowerCase();
  }

  function isValidEmail(value = "") {
    return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normalizeEmail(value));
  }

  function bytesToHex(bytes) {
    return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("").toUpperCase();
  }

  async function checksum(issuedPart, nonce, email) {
    const payload = `${CHECK_NAMESPACE}|${VERSION}|${issuedPart}|${nonce}|${normalizeEmail(email)}`;
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(payload));
    return bytesToHex(new Uint8Array(digest)).slice(0, 12);
  }

  async function generate(email) {
    if (!isValidEmail(email)) throw new Error("請輸入完整的公司電子郵件。");

    const issuedAt = Date.now();
    const issuedPart = Math.floor(issuedAt / 60000).toString(36).toUpperCase();
    const nonce = bytesToHex(crypto.getRandomValues(new Uint8Array(8)));
    const check = await checksum(issuedPart, nonce, email);

    return {
      code: `${VERSION}-${issuedPart}-${nonce}-${check}`,
      issuedAt
    };
  }

  async function validate(code, email) {
    const normalizedCode = String(code).trim().toUpperCase();
    if (!isValidEmail(email)) {
      return { valid: false, reason: "請輸入 Forms 所記錄的公司電子郵件。" };
    }

    const match = normalizedCode.match(CODE_PATTERN);
    if (!match) {
      return { valid: false, reason: "通關碼格式不正確。" };
    }

    const [, issuedPart, nonce, suppliedCheck] = match;
    const expectedCheck = await checksum(issuedPart, nonce, email);
    if (suppliedCheck !== expectedCheck) {
      return { valid: false, reason: "通關碼與這個公司帳號不相符，或代碼已遭修改。" };
    }

    const issuedMinutes = Number.parseInt(issuedPart, 36);
    const issuedAt = issuedMinutes * 60000;
    if (!Number.isFinite(issuedAt) || issuedAt > Date.now() + 10 * 60000) {
      return { valid: false, reason: "通關碼的產生時間不正確。" };
    }

    return { valid: true, code: normalizedCode, issuedAt };
  }

  global.Passcode = { generate, validate, normalizeEmail, isValidEmail };
})(window);
