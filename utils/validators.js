const {
  BAD_DOMAIN_KEYWORDS,
  SUSPICIOUS_TLDS,
  MAX_URL_LENGTH,
} = require("../config/rules");
const { parseUrl } = require("./urlParser");

// Shared utility: returns true when `str` contains any of `keywords`.
// Eliminates the duplicated `list.some(k => s.includes(k))` pattern that
// was repeated for bad-domain and suspicious-TLD checks.
function containsAny(str, keywords) {
  return keywords.some((k) => str.includes(k));
}

// Each rule is { name, check(lc, parsed) -> bool }.
// `lc` is the lower-cased URL string; `parsed` is from parseUrl().
const rules = [
  {
    name: "unparseable",
    check: (_lc, parsed) => parsed === null,
  },
  {
    name: "bad-domain-keyword",
    check: (lc) => containsAny(lc, BAD_DOMAIN_KEYWORDS),
  },
  {
    name: "excessive-length",
    check: (lc) => lc.length > MAX_URL_LENGTH,
  },
  {
    name: "suspicious-tld",
    check: (_lc, parsed) =>
      parsed !== null && containsAny(parsed.hostname, SUSPICIOUS_TLDS),
  },
  {
    name: "not-https",
    check: (lc) => !lc.startsWith("https://"),
  },
];

// Run every rule against a URL and return the first matching rule name,
// or null if none match (i.e. the URL looks safe).
function evaluate(url) {
  const lc = url.toLowerCase();
  const parsed = parseUrl(lc);

  for (const rule of rules) {
    if (rule.check(lc, parsed)) {
      return rule.name;
    }
  }
  return null;
}

module.exports = { containsAny, rules, evaluate };
