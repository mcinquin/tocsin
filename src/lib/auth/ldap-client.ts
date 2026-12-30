import { readFileSync } from "node:fs";
import { rootCertificates } from "node:tls";
import { Client, SizeLimitExceededError, type ClientOptions, type Entry } from "ldapts";
import { LdapSizeLimitError, type LdapConfig, type LdapConnection, type LdapConnector, type LdapEntry } from "./ldap";

const BINARY_ATTRIBUTES = ["objectGUID"];

function toStrings(value: Entry[string]): string[] {
  const values = Array.isArray(value) ? value : [value];
  return values.map((v) => (Buffer.isBuffer(v) ? v.toString("hex") : String(v)));
}

/** Convert an ldapts entry to the normalized `LdapEntry` shape. */
export function normalizeLdaptsEntry(entry: Entry): LdapEntry {
  const attributes: Record<string, string[]> = {};
  for (const [key, value] of Object.entries(entry)) {
    if (key === "dn") continue;
    attributes[key] = toStrings(value);
  }
  return { dn: entry.dn, attributes };
}

const caCache = new Map<string, string>();

/** Reads (once) the PEM file of an extra trusted CA. A missing file fails the LDAP operation, not the app. */
function readCaFile(path: string): string {
  let pem = caCache.get(path);
  if (pem === undefined) {
    pem = readFileSync(path, "utf8");
    caCache.set(path, pem);
  }
  return pem;
}

/**
 * ldapts client options for a configuration. `tlsOptions` is only set for `ldaps://` URLs: ldapts
 * opens a TLS socket whenever `tlsOptions` is present, which would break plain `ldap://` servers.
 */
export function ldaptsClientOptions(config: LdapConfig): ClientOptions {
  const isLdaps = /^ldaps:\/\//i.test(config.url.trim());
  return {
    url: config.url,
    timeout: config.timeoutMs,
    connectTimeout: config.connectTimeoutMs,
    ...(isLdaps
      ? {
          tlsOptions: {
            rejectUnauthorized: config.tlsRejectUnauthorized,
            minVersion: "TLSv1.2" as const,
            // Extra CA on top of Node's default store (passing `ca` alone would replace it).
            ...(config.tlsCaFile ? { ca: [...rootCertificates, readCaFile(config.tlsCaFile)] } : {}),
          },
        }
      : {}),
    strictDN: true,
  };
}

/** Production connector backed by `ldapts` (ldap:// or ldaps://, TLS verification configurable, timeouts). */
export const ldaptsConnector: LdapConnector = (config): LdapConnection => {
  const client = new Client(ldaptsClientOptions(config));
  return {
    async bind(dn, password) {
      // Defense in depth: never send a simple bind with an empty password (anonymous bind).
      if (password.length === 0) throw new Error("Empty password refused");
      await client.bind(dn, password);
    },
    async search(baseDn, options) {
      try {
        const { searchEntries } = await client.search(baseDn, {
          filter: options.filter,
          scope: options.scope,
          attributes: options.attributes,
          explicitBufferAttributes: BINARY_ATTRIBUTES,
          sizeLimit: options.sizeLimit ?? 0,
          timeLimit: Math.ceil(config.timeoutMs / 1000),
        });
        return searchEntries.map(normalizeLdaptsEntry);
      } catch (error) {
        if (error instanceof SizeLimitExceededError) throw new LdapSizeLimitError({ cause: error });
        throw error;
      }
    },
    async close() {
      await client.unbind();
    },
  };
};
