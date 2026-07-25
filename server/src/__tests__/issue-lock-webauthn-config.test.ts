import { afterEach, beforeEach, describe, expect, it } from "vitest";
import type { Request } from "express";
import { resolveCookieSecure, resolveRp } from "../routes/issue-lock-webauthn.js";

// MAT-131 — superagent-security findings on PR #10240:
//  - RP ID / origin must not be derived from the client-controlled Host header.
//  - The unlock cookie `Secure` flag must not depend on the unreliable req.protocol.
// These are pure config resolvers, so they can be unit-tested without a DB.

const WEBAUTHN_ENV_KEYS = [
  "WEBAUTHN_RP_ID",
  "WEBAUTHN_ORIGIN",
  "WEBAUTHN_COOKIE_SECURE",
  "COOKIE_SECURE",
  "NODE_ENV",
] as const;

function fakeReq(host: string, protocol: "http" | "https"): Request {
  return {
    protocol,
    get: (name: string) => (name.toLowerCase() === "host" ? host : undefined),
  } as unknown as Request;
}

describe("issue-lock WebAuthn config resolvers", () => {
  const saved: Record<string, string | undefined> = {};

  beforeEach(() => {
    for (const key of WEBAUTHN_ENV_KEYS) {
      saved[key] = process.env[key];
      delete process.env[key];
    }
  });

  afterEach(() => {
    for (const key of WEBAUTHN_ENV_KEYS) {
      if (saved[key] === undefined) delete process.env[key];
      else process.env[key] = saved[key];
    }
  });

  describe("resolveRp", () => {
    it("prefers statically configured RP ID and origin over the request host", () => {
      process.env.WEBAUTHN_RP_ID = "app.example.com";
      process.env.WEBAUTHN_ORIGIN = "https://app.example.com";
      // Attacker-controlled Host header must be ignored.
      const rp = resolveRp(fakeReq("evil.attacker.test", "http"));
      expect(rp).toEqual({ rpID: "app.example.com", origin: "https://app.example.com" });
    });

    it("derives rpID from a configured origin when only the origin is set", () => {
      process.env.WEBAUTHN_ORIGIN = "https://app.example.com:8443";
      const rp = resolveRp(fakeReq("evil.attacker.test", "http"));
      expect(rp).toEqual({ rpID: "app.example.com", origin: "https://app.example.com:8443" });
    });

    it("reconstructs an https origin when only the RP ID is configured", () => {
      process.env.WEBAUTHN_RP_ID = "app.example.com";
      const rp = resolveRp(fakeReq("evil.attacker.test", "http"));
      expect(rp).toEqual({ rpID: "app.example.com", origin: "https://app.example.com" });
    });

    it("falls back to the request host only for local development", () => {
      const rp = resolveRp(fakeReq("localhost:3000", "http"));
      expect(rp).toEqual({ rpID: "localhost", origin: "http://localhost:3000" });
    });
  });

  describe("resolveCookieSecure", () => {
    it("honours an explicit WEBAUTHN_COOKIE_SECURE override", () => {
      process.env.NODE_ENV = "development";
      process.env.WEBAUTHN_COOKIE_SECURE = "true";
      expect(resolveCookieSecure()).toBe(true);
    });

    it("honours an explicit COOKIE_SECURE=false override in production", () => {
      process.env.NODE_ENV = "production";
      process.env.COOKIE_SECURE = "false";
      expect(resolveCookieSecure()).toBe(false);
    });

    it("defaults to secure in production", () => {
      process.env.NODE_ENV = "production";
      expect(resolveCookieSecure()).toBe(true);
    });

    it("defaults to not-secure in development", () => {
      process.env.NODE_ENV = "development";
      expect(resolveCookieSecure()).toBe(false);
    });
  });
});
