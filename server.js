const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const { URL } = require("url");

const app = express();
const PORT = process.env.PORT || 3000;

const ALLOWED_ORIGINS = process.env.ALLOWED_ORIGINS
  ? process.env.ALLOWED_ORIGINS.split(",")
  : [];

app.use(helmet());
app.use(express.json({ limit: "10kb" }));
app.use(
  cors({
    origin: ALLOWED_ORIGINS.length > 0 ? ALLOWED_ORIGINS : false,
    methods: ["POST"],
  })
);

const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 100,
  standardHeaders: true,
  legacyHeaders: false,
});
app.use("/api/", apiLimiter);

// Simple mock list of “bad” domains (you can extend)
const BAD_DOMAIN_KEYWORDS = ["paypa1", "g00gle", "fb-login", "confirm-pay", "secure-payments"];

// Helper: extract domain from URL
function getDomain(u) {
  try {
    const parsed = new URL(u);
    return parsed.hostname;
  } catch (e) {
    return null;
  }
}

// Helper: check if URL is suspicious (very basic rule‑based)
function isSuspicious(url) {
  const lc = url.toLowerCase();
  const domain = getDomain(lc);
  if (!domain) return true;

  // Check for obvious phishing‑style domains
  if (BAD_DOMAIN_KEYWORDS.some(k => lc.includes(k))) {
    return true;
  }

  // Check for very long or weird URLs
  if (lc.length > 100) {
    return true;
  }

  // Check for obviously fake extensions
  if (domain.includes(".xyz") || domain.includes(".info")) {
    return true;
  }

  // Check if it uses HTTP instead of HTTPS (for demo)
  if (!lc.startsWith("https://")) {
    return true;
  }

  return false;
}

// API route
const MAX_URL_LENGTH = 2048;

app.post("/api/check-url", (req, res) => {
  const { url } = req.body;

  if (!url || typeof url !== "string") {
    return res.status(400).json({ error: "Provide a valid URL" });
  }

  if (url.length > MAX_URL_LENGTH) {
    return res.status(400).json({ error: "URL exceeds maximum allowed length" });
  }

  const isSusp = isSuspicious(url);
  const riskLevel = isSusp ? "High" : "Low";
  const explanation = isSusp
    ? "This URL looks suspicious (non‑HTTPS, strange domain, or phishing‑like pattern). Do not open unless you are sure."
    : "This URL looks relatively safe based on basic checks. Still, be cautious with unknown links.";

  return res.json({
    url,
    riskLevel,
    explanation,
  });
});

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});