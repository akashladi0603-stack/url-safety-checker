const express = require("express");
const { evaluate } = require("../utils/validators");
const { buildResponse } = require("../utils/responseBuilder");

const router = express.Router();

router.post("/check-url", (req, res) => {
  const { url } = req.body;

  if (!url || typeof url !== "string") {
    return res.status(400).json({ error: "Provide a valid URL" });
  }

  const matchedRule = evaluate(url);
  return res.json(buildResponse(url, matchedRule));
});

module.exports = router;
