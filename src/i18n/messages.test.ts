import { describe, expect, it } from "vitest";
import { LOCALES } from "./locales";
import { MESSAGES } from "./messages";
import { getStaticTranslator, recipientLocale } from "./translator";

/** Flattens nested messages to `a.b.c → text`. */
function flatten(node: unknown, prefix = ""): Map<string, string> {
  const out = new Map<string, string>();
  for (const [key, value] of Object.entries(node as Record<string, unknown>)) {
    const path = prefix ? `${prefix}.${key}` : key;
    if (typeof value === "string") out.set(path, value);
    else for (const [k, v] of flatten(value, path)) out.set(k, v);
  }
  return out;
}

/**
 * ICU arguments of a message (`{name}`, `{count, plural, …}` and the arguments nested in its
 * branches) plus rich-text tags. Minimal parser: enough for the syntax used in the messages.
 */
function argumentsOf(message: string): string[] {
  const args = new Set<string>();
  let i = 0;
  const readUntil = (stops: string) => {
    const start = i;
    while (i < message.length && !stops.includes(message[i]!)) i++;
    return message.slice(start, i).trim();
  };
  // Reads text up to the closing brace of the current level (or the end), collecting arguments.
  const text = (): void => {
    while (i < message.length && message[i] !== "}") {
      if (message[i] === "{") {
        i++;
        argument();
      } else i++;
    }
  };
  const argument = (): void => {
    args.add(readUntil(",}"));
    if (message[i] === "}") return void i++;
    i++;
    const type = readUntil(",}");
    if (message[i] === ",") i++;
    if (["plural", "select", "selectordinal"].includes(type)) {
      // Branches: `selector {text}` until the argument's closing brace.
      while (i < message.length) {
        readUntil("{}");
        if (message[i] === "}") return void i++;
        i++;
        text();
        i++;
      }
    } else {
      readUntil("}");
      i++;
    }
  };
  text();
  for (const match of message.matchAll(/<([A-Za-z]\w*)>/g)) args.add(`<${match[1]}>`);
  return [...args].sort();
}

describe("messages", () => {
  const [reference, ...others] = LOCALES.map((locale) => ({ locale, flat: flatten(MESSAGES[locale]) }));

  it("defines the same keys in every language", () => {
    for (const other of others) {
      expect([...other.flat.keys()].sort(), other.locale).toEqual([...reference!.flat.keys()].sort());
    }
  });

  it("uses the same placeholders in every language", () => {
    for (const other of others) {
      for (const [key, text] of reference!.flat) {
        expect(argumentsOf(other.flat.get(key) ?? ""), `${other.locale}: ${key}`).toEqual(argumentsOf(text));
      }
    }
  });

  it("has no empty message", () => {
    for (const { locale, flat } of [reference!, ...others]) {
      for (const [key, text] of flat) expect(text.trim(), `${locale}: ${key}`).not.toBe("");
    }
  });

  it("translates outside a request and picks the recipient's language", () => {
    expect(getStaticTranslator("en")("labels.severity.critical")).toBe("Critical");
    expect(getStaticTranslator("fr")("labels.severity.critical")).toBe("Critique");
    expect(recipientLocale("fr", "en")).toBe("fr");
    expect(recipientLocale(null, "en")).toBe("en");
    expect(recipientLocale("de", "fr")).toBe("fr");
  });
});
