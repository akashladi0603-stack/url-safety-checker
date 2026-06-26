const { URL } = require("url");

// Parse a URL string into a structured object, returning null on failure.
function parseUrl(raw) {
  try {
    const parsed = new URL(raw);
    return {
      hostname: parsed.hostname,
      protocol: parsed.protocol,
      full: raw,
    };
  } catch {
    return null;
  }
}

module.exports = { parseUrl };
