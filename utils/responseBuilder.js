// Build a consistent API response from a validation result.
function buildResponse(url, matchedRule) {
  const isSuspicious = matchedRule !== null;
  const riskLevel = isSuspicious ? "High" : "Low";
  const explanation = isSuspicious
    ? "This URL looks suspicious (non\u2011HTTPS, strange domain, or phishing\u2011like pattern). Do not open unless you are sure."
    : "This URL looks relatively safe based on basic checks. Still, be cautious with unknown links.";

  return { url, riskLevel, explanation };
}

module.exports = { buildResponse };
