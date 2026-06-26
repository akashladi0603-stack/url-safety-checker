const request = require("supertest");
const { app, getDomain, isSuspicious, BAD_DOMAIN_KEYWORDS } = require("./server");

// ─── getDomain tests ────────────────────────────────────────────────────────

describe("getDomain", () => {
  it("returns hostname for a valid HTTPS URL", () => {
    expect(getDomain("https://example.com/path")).toBe("example.com");
  });

  it("returns hostname for a valid HTTP URL", () => {
    expect(getDomain("http://sub.domain.org:8080/page?q=1")).toBe("sub.domain.org");
  });

  it("returns hostname for URL with port", () => {
    expect(getDomain("https://localhost:3000")).toBe("localhost");
  });

  it("returns hostname for URL with authentication info", () => {
    expect(getDomain("https://user:pass@host.com/path")).toBe("host.com");
  });

  it("returns null for an invalid URL (no scheme)", () => {
    expect(getDomain("not-a-url")).toBeNull();
  });

  it("returns null for an empty string", () => {
    expect(getDomain("")).toBeNull();
  });

  it("returns null for a string with only whitespace", () => {
    expect(getDomain("   ")).toBeNull();
  });

  it("returns hostname for URL with fragment", () => {
    expect(getDomain("https://example.com/page#section")).toBe("example.com");
  });

  it("returns hostname for URL with query params", () => {
    expect(getDomain("https://search.example.com?q=test&lang=en")).toBe("search.example.com");
  });
});

// ─── isSuspicious tests ─────────────────────────────────────────────────────

describe("isSuspicious", () => {
  describe("returns true for invalid/unparseable URLs", () => {
    it("marks invalid URL as suspicious", () => {
      expect(isSuspicious("not-a-valid-url")).toBe(true);
    });

    it("marks empty string as suspicious", () => {
      expect(isSuspicious("")).toBe(true);
    });
  });

  describe("bad domain keywords", () => {
    BAD_DOMAIN_KEYWORDS.forEach((keyword) => {
      it(`marks URL containing '${keyword}' as suspicious`, () => {
        expect(isSuspicious(`https://${keyword}.com/login`)).toBe(true);
      });
    });

    it("is case-insensitive for keyword matching", () => {
      expect(isSuspicious("https://PAYPA1.com/login")).toBe(true);
      expect(isSuspicious("https://G00GLE.net/auth")).toBe(true);
    });
  });

  describe("URL length check", () => {
    it("marks URLs longer than 100 characters as suspicious", () => {
      const longPath = "a".repeat(81);
      const longUrl = `https://example.com/${longPath}`;
      expect(longUrl.length).toBeGreaterThan(100);
      expect(isSuspicious(longUrl)).toBe(true);
    });

    it("does not flag URLs at exactly 100 characters as suspicious (if otherwise safe)", () => {
      // Build a safe URL that is exactly 100 characters
      const base = "https://example.com/";
      const padding = "x".repeat(100 - base.length);
      const url = base + padding;
      expect(url.length).toBe(100);
      expect(isSuspicious(url)).toBe(false);
    });
  });

  describe("suspicious TLD check", () => {
    it("marks .xyz domains as suspicious", () => {
      expect(isSuspicious("https://sketchy.xyz/free-money")).toBe(true);
    });

    it("marks .info domains as suspicious", () => {
      expect(isSuspicious("https://sketchy.info/claim")).toBe(true);
    });
  });

  describe("HTTPS enforcement", () => {
    it("marks HTTP URLs as suspicious", () => {
      expect(isSuspicious("http://example.com")).toBe(true);
    });

    it("marks ftp URLs as suspicious", () => {
      expect(isSuspicious("ftp://files.example.com/doc.pdf")).toBe(true);
    });

    it("does not flag HTTPS URLs (if otherwise safe)", () => {
      expect(isSuspicious("https://example.com")).toBe(false);
    });
  });

  describe("safe URLs", () => {
    it("marks well-formed HTTPS URL with .com TLD as safe", () => {
      expect(isSuspicious("https://google.com")).toBe(false);
    });

    it("marks well-formed HTTPS URL with path as safe", () => {
      expect(isSuspicious("https://github.com/user/repo")).toBe(false);
    });

    it("marks HTTPS URL with common TLD as safe", () => {
      expect(isSuspicious("https://example.org/page")).toBe(false);
    });
  });
});

// ─── API endpoint tests ─────────────────────────────────────────────────────

describe("POST /api/check-url", () => {
  it("returns 400 when no url is provided", async () => {
    const res = await request(app).post("/api/check-url").send({});
    expect(res.status).toBe(400);
    expect(res.body.error).toBe("Provide a valid URL");
  });

  it("returns 400 when url is not a string", async () => {
    const res = await request(app).post("/api/check-url").send({ url: 123 });
    expect(res.status).toBe(400);
    expect(res.body.error).toBe("Provide a valid URL");
  });

  it("returns 400 when url is null", async () => {
    const res = await request(app).post("/api/check-url").send({ url: null });
    expect(res.status).toBe(400);
    expect(res.body.error).toBe("Provide a valid URL");
  });

  it("returns High risk for a suspicious URL", async () => {
    const res = await request(app)
      .post("/api/check-url")
      .send({ url: "http://paypa1.com/login" });

    expect(res.status).toBe(200);
    expect(res.body.url).toBe("http://paypa1.com/login");
    expect(res.body.riskLevel).toBe("High");
    expect(res.body.explanation).toContain("suspicious");
  });

  it("returns Low risk for a safe URL", async () => {
    const res = await request(app)
      .post("/api/check-url")
      .send({ url: "https://google.com" });

    expect(res.status).toBe(200);
    expect(res.body.url).toBe("https://google.com");
    expect(res.body.riskLevel).toBe("Low");
    expect(res.body.explanation).toContain("safe");
  });

  it("returns the original URL in the response", async () => {
    const testUrl = "https://example.com/path?q=hello";
    const res = await request(app)
      .post("/api/check-url")
      .send({ url: testUrl });

    expect(res.status).toBe(200);
    expect(res.body.url).toBe(testUrl);
  });

  it("returns High risk for .xyz domain over HTTPS", async () => {
    const res = await request(app)
      .post("/api/check-url")
      .send({ url: "https://malicious.xyz/steal" });

    expect(res.status).toBe(200);
    expect(res.body.riskLevel).toBe("High");
  });

  it("returns High risk for extremely long URL", async () => {
    const longUrl = "https://example.com/" + "a".repeat(90);
    const res = await request(app)
      .post("/api/check-url")
      .send({ url: longUrl });

    expect(res.status).toBe(200);
    expect(res.body.riskLevel).toBe("High");
  });
});
