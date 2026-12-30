import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { rootCertificates } from "node:tls";
import { describe, expect, it } from "vitest";
import type { LdapConfig } from "./ldap";
import { ldaptsClientOptions, normalizeLdaptsEntry } from "./ldap-client";

const config = (url: string, tlsRejectUnauthorized = true): LdapConfig => ({
  url,
  userBaseDn: "ou=people,dc=example,dc=org",
  userFilter: "(uid={{username}})",
  groupFilter: "(member={{dn}})",
  useMemberOf: false,
  tlsRejectUnauthorized,
  sessionHours: 8,
  timeoutMs: 10_000,
  connectTimeoutMs: 5_000,
});

describe("ldaptsClientOptions", () => {
  it("never sets tlsOptions for ldap:// (ldapts would open a TLS socket on a plain port)", () => {
    const options = ldaptsClientOptions(config("ldap://directory.example.org:389"));
    expect(options).not.toHaveProperty("tlsOptions");
    expect(options).toMatchObject({
      url: "ldap://directory.example.org:389",
      timeout: 10_000,
      connectTimeout: 5_000,
      strictDN: true,
    });
  });

  it("sets TLS verification and a TLS 1.2 floor for ldaps://, whatever the case", () => {
    expect(ldaptsClientOptions(config("ldaps://directory.example.org")).tlsOptions).toEqual({
      rejectUnauthorized: true,
      minVersion: "TLSv1.2",
    });
    expect(ldaptsClientOptions(config("LDAPS://directory.example.org", false)).tlsOptions).toEqual({
      rejectUnauthorized: false,
      minVersion: "TLSv1.2",
    });
  });

  it("adds a private CA on top of the system store, for ldaps:// only", () => {
    const caFile = join(mkdtempSync(join(tmpdir(), "tocsin-ca-")), "ca.pem");
    writeFileSync(caFile, "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n");
    const ca = ldaptsClientOptions({ ...config("ldaps://directory.example.org"), tlsCaFile: caFile }).tlsOptions
      ?.ca as string[];
    expect(ca).toHaveLength(rootCertificates.length + 1);
    expect(ca.at(-1)).toContain("TEST");
    expect(ldaptsClientOptions({ ...config("ldap://directory.example.org"), tlsCaFile: caFile })).not.toHaveProperty(
      "tlsOptions",
    );
  });
});

describe("normalizeLdaptsEntry", () => {
  it("lists every attribute as strings and hex-encodes buffers", () => {
    expect(
      normalizeLdaptsEntry({
        dn: "uid=a,dc=x",
        mail: "a@x",
        memberOf: ["g1", "g2"],
        objectGUID: Buffer.from([0xab, 0x01]),
      }),
    ).toEqual({
      dn: "uid=a,dc=x",
      attributes: { mail: ["a@x"], memberOf: ["g1", "g2"], objectGUID: ["ab01"] },
    });
  });
});
