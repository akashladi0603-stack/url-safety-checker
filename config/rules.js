// Centralised configuration for URL safety rules.
// Add new keywords, TLDs, or thresholds here instead of scattering
// magic values across the codebase.

const BAD_DOMAIN_KEYWORDS = [
  "paypa1",
  "g00gle",
  "fb-login",
  "confirm-pay",
  "secure-payments",
];

const SUSPICIOUS_TLDS = [".xyz", ".info"];

const MAX_URL_LENGTH = 100;

module.exports = { BAD_DOMAIN_KEYWORDS, SUSPICIOUS_TLDS, MAX_URL_LENGTH };
