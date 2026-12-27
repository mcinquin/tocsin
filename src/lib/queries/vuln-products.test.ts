import { describe, expect, it } from "vitest";
import { productFilters, productLabel, rankProducts, type MineRow } from "./vuln-products";

const mineProduct = (vendor: string, product: string): MineRow => ({
  kind: "product",
  vendor,
  product,
  ecosystem: null,
  name: null,
});

describe("rankProducts", () => {
  it("merges the vendor spellings of one product and ranks the most cited first", () => {
    const ranked = rankProducts(
      [
        { vendor: "node-fetch_project", product: "node-fetch", sources: 1 },
        { vendor: "node-fetch", product: "node-fetch", sources: 2 },
        { vendor: "acme", product: "proxy", sources: 1 },
      ],
      [{ ecosystem: "npm", name: "node-fetch", ecosystems: ["npm"], sources: 3 }],
      [],
    );
    expect(ranked.map(productLabel)).toEqual(["npm · node-fetch", "node-fetch project › node-fetch", "acme › proxy"]);
  });

  it("puts the user's components first, whatever their citations", () => {
    const ranked = rankProducts(
      [
        { vendor: "microsoft", product: "windows_10", sources: 2 },
        { vendor: "microsoft", product: "windows_11", sources: 1 },
      ],
      [],
      [mineProduct("microsoft", "windows_11")],
    );
    expect(ranked).toEqual([
      { kind: "product", vendor: "microsoft", product: "windows_11", isMine: true },
      { kind: "product", vendor: "microsoft", product: "windows_10", isMine: false },
    ]);
  });

  it("keeps the vendor spelling of the user's component when merging", () => {
    const ranked = rankProducts(
      [
        { vendor: "node-fetch", product: "node-fetch", sources: 2 },
        { vendor: "node-fetch_project", product: "node-fetch", sources: 1 },
      ],
      [],
      [mineProduct("node-fetch_project", "node-fetch")],
    );
    expect(ranked).toEqual([{ kind: "product", vendor: "node-fetch_project", product: "node-fetch", isMine: true }]);
  });

  it("a distribution release or a package component marks the matching package as mine", () => {
    const packages = [
      { ecosystem: "Debian", name: "openssl", ecosystems: ["Debian:12", "Debian:13"], sources: 1 },
      { ecosystem: "npm", name: "lodash", ecosystems: ["npm"], sources: 2 },
    ];
    expect(
      rankProducts([], packages, [{ kind: "os", vendor: null, product: null, ecosystem: "Debian:13", name: null }])[0],
    ).toMatchObject({ name: "openssl", isMine: true });
    expect(
      rankProducts([], packages, [
        { kind: "package", vendor: null, product: null, ecosystem: "npm", name: "lodash" },
      ])[0],
    ).toMatchObject({ name: "lodash", isMine: true });
    expect(rankProducts([], packages, []).map((p) => p.isMine)).toEqual([false, false]);
  });
});

describe("productFilters", () => {
  it("selects a product by vendor and name, a package by ecosystem and name", () => {
    expect(productFilters({ kind: "product", vendor: "Oracle_Corporation", product: "mysql", isMine: false })).toEqual({
      vendor: "oracle",
      ecosystem: undefined,
      product: "mysql",
    });
    expect(productFilters({ kind: "package", ecosystem: "Debian", name: "openssl", isMine: false })).toEqual({
      vendor: undefined,
      ecosystem: "Debian",
      product: "openssl",
    });
  });
});
