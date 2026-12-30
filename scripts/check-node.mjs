#!/usr/bin/env node
const [major] = process.versions.node.split(".").map(Number);
if (major !== 26) {
  console.error(`tocsin requires Node.js 26 (found ${process.versions.node}).`);
  process.exit(1);
}
