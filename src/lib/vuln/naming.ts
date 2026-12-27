/** Name normalization shared by ingestion and component matching (both sides MUST use it). */

const CASE_INSENSITIVE_ECOSYSTEMS = new Set(["npm", "nuget", "packagist", "crates.io", "hex", "pub", "swifturl"]);

/**
 * Canonical OSV ecosystem spelling from GHSA / user input
 * (pip → PyPI, composer → Packagist, rust → crates.io, …). Distro ecosystems ("Debian:12") are kept.
 */
export function normalizeEcosystem(raw: string): string {
  const value = raw.trim();
  switch (value.toLowerCase()) {
    case "npm":
      return "npm";
    case "pip":
    case "pypi":
      return "PyPI";
    case "maven":
      return "Maven";
    case "go":
    case "golang":
      return "Go";
    case "composer":
    case "packagist":
      return "Packagist";
    case "nuget":
      return "NuGet";
    case "rubygems":
    case "gem":
      return "RubyGems";
    case "rust":
    case "cargo":
    case "crates.io":
      return "crates.io";
    case "erlang":
    case "hex":
      return "Hex";
    case "pub":
      return "Pub";
    case "swift":
      return "SwiftURL";
    case "actions":
    case "github actions":
      return "GitHub Actions";
    default:
      return value;
  }
}

/** Package name normalized for comparisons within an ecosystem (PEP 503 for PyPI). */
export function normalizePackageName(ecosystem: string, name: string): string {
  const eco = normalizeEcosystem(ecosystem);
  const trimmed = name.trim();
  if (eco === "PyPI") return trimmed.toLowerCase().replace(/[-_.]+/g, "-");
  if (CASE_INSENSITIVE_ECOSYSTEMS.has(eco.toLowerCase())) return trimmed.toLowerCase();
  return trimmed;
}

/** CPE-style token: lowercase, spaces and dashes collapsed to `_`, CPE escapes removed. */
export function normalizeCpeToken(value: string): string {
  return value.trim().toLowerCase().replace(/\\(.)/g, "$1").replace(/[\s]+/g, "_");
}
