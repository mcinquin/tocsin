import vitest from "@vitest/eslint-plugin";
import prettier from "eslint-config-prettier/flat";
import { defineConfig, globalIgnores } from "eslint/config";
import nextVitals from "eslint-config-next/core-web-vitals";
import nextTs from "eslint-config-next/typescript";
import playwright from "eslint-plugin-playwright";

const eslintConfig = defineConfig([
  ...nextVitals,
  ...nextTs,
  {
    settings: {
      react: { version: "19" },
    },
  },
  {
    // Rules that need type information: limited to those catching real bugs.
    files: ["**/*.{ts,tsx,mts}"],
    languageOptions: {
      parserOptions: {
        projectService: { allowDefaultProject: ["vitest.integration.config.mts", "test/integration/*.ts"] },
        tsconfigRootDir: import.meta.dirname,
      },
    },
    rules: {
      "@typescript-eslint/await-thenable": "error",
      "@typescript-eslint/no-floating-promises": "error",
      // Server Actions passed to `action` / `formAction` are async by design (React 19).
      "@typescript-eslint/no-misused-promises": ["error", { checksVoidReturn: { attributes: false } }],
      "@typescript-eslint/no-unnecessary-condition": [
        "error",
        { allowConstantLoopConditions: "only-allowed-literals" },
      ],
      "@typescript-eslint/no-unnecessary-type-assertion": "error",
      "@typescript-eslint/return-await": ["error", "in-try-catch"],
      "@typescript-eslint/switch-exhaustiveness-check": [
        "error",
        { considerDefaultExhaustiveForUnions: true, requireDefaultForNonUnion: false },
      ],
      "@typescript-eslint/consistent-type-imports": ["error", { fixStyle: "inline-type-imports" }],
      "@typescript-eslint/no-import-type-side-effects": "error",
    },
  },
  {
    files: ["**/*.test.ts"],
    ...vitest.configs.recommended,
    rules: {
      ...vitest.configs.recommended.rules,
      // Vitest accepts a failure message as second argument.
      "vitest/valid-expect": ["error", { maxArgs: 2 }],
      // Defensive guards in tests (e.g. `ctx?.close()` when `beforeAll` failed) are intended.
      "@typescript-eslint/no-unnecessary-condition": "off",
    },
  },
  {
    files: ["e2e/**/*.spec.ts", "e2e/**/*.setup.ts"],
    ...playwright.configs["flat/recommended"],
    rules: {
      ...playwright.configs["flat/recommended"].rules,
      // `signIn` (e2e/helpers.ts) asserts the landing on the dashboard.
      "playwright/expect-expect": ["warn", { assertFunctionNames: ["signIn"] }],
    },
  },
  // Last: turns off the stylistic rules Prettier owns.
  prettier,
  globalIgnores([
    ".next/**",
    "out/**",
    "build/**",
    "dist/**",
    "coverage/**",
    "data/**",
    "drizzle/**",
    "next-env.d.ts",
    "commitlint.config.mjs",
    "postcss.config.mjs",
    "release.config.cjs",
    "scripts/*.mjs",
  ]),
]);

export default eslintConfig;
