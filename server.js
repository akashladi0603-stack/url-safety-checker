const express = require("express");
const cors = require("cors");
const { URL } = require("url");

const app = express();
const PORT = process.env.PORT || 3000;

app.use((req, res, next) => {
  express.json()(req, res, (err) => {
    if (err) {
      console.error("JSON parse error:", err.message);
      return res.status(400).json({ error: "Malformed JSON in request body" });
    }
    next();
  });
});
app.use(cors());

// Simple mock list of “bad” domains (you can extend)
const BAD_DOMAIN_KEYWORDS = ["paypa1", "g00gle", "fb-login", "confirm-pay", "secure-payments"];

// Helper: extract domain from URL
function getDomain(u) {
  try {
    const parsed = new URL(u);
    return parsed.hostname;
  } catch (err) {
    console.error(`Failed to parse URL "${u}": ${err.message}`);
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
app.post("/api/check-url", (req, res) => {
  try {
    const { url } = req.body;

    if (!url || typeof url !== "string") {
      return res.status(400).json({ error: "Provide a valid URL" });
    }

    const domain = getDomain(url);
    if (!domain) {
      return res.status(400).json({
        url,
        error: "The provided URL could not be parsed. Please provide a valid URL (e.g. https://example.com).",
      });
    }

    const isSusp = isSuspicious(url);
    const riskLevel = isSusp ? "High" : "Low";
    const explanation = isSusp
      ? "This URL looks suspicious (non\u2011HTTPS, strange domain, or phishing\u2011like pattern). Do not open unless you are sure."
      : "This URL looks relatively safe based on basic checks. Still, be cautious with unknown links.";

    return res.json({
      url,
      riskLevel,
      explanation,
    });
  } catch (err) {
    console.error("Unexpected error in /api/check-url:", err);
    return res.status(500).json({ error: "Internal server error" });
  }
});

// Global error-handling middleware
app.use((err, req, res, _next) => {
  console.error("Unhandled error:", err);
  res.status(500).json({ error: "Internal server error" });
});

const server = app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});

server.on("error", (err) => {
  if (err.code === "EADDRINUSE") {
    console.error(`Port ${PORT} is already in use. Choose a different port or stop the other process.`);
  } else {
    console.error("Server failed to start:", err);
  }
  process.exit(1);
});

process.on("uncaughtException", (err) => {
  console.error("Uncaught exception:", err);
  process.exit(1);
});

process.on("unhandledRejection", (reason) => {
  console.error("Unhandled promise rejection:", reason);
  process.exit(1);
});