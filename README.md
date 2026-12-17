# DiffVise AI Patch & Supply-Chain Security Gate Action

[![CI](https://github.com/PastLiiight/diffvise-ai-patch-gate-action/actions/workflows/ci.yml/badge.svg)](https://github.com/PastLiiight/diffvise-ai-patch-gate-action/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-181818.svg)](LICENSE)

100% offline, zero-dependency, self-redacting GitHub Action that blocks AI-generated security and supply-chain defects—hardcoded secrets, slopsquatted dependencies, SQL injection, permissive Postgres RLS, TLS/JWT auth bypasses, dangerous shell/eval sinks, and swallowed exceptions—reporting cleanly to **GitHub Job Summary** and **SARIF 2.1.0 (GitHub Code Scanning)** with **zero PR comment spam**.

## Usage

```yaml
name: AI Patch Security Gate
on: [pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  diffvise-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: Audit AI patch security & supply chain
        uses: PastLiiight/diffvise-ai-patch-gate-action@v1.0.0
        with:
          mode: diff
          sarif-file: diffvise.sarif.json
          fail-on-critical: "true"

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: diffvise.sarif.json
```

## Catch Issues Before `git push` (IDE + Zero-Port MCP)

Install **[DiffVise for JetBrains IDEs (#37455)](https://plugins.jetbrains.com/plugin/37455-diffvise--ai-patch-audit-supply-chain-gate--mcp)** for local Commit Dialog blocking and a bundled zero-port `stdio` MCP server for Claude Code, Cursor, and Codex, or configure our full 7-gate suite via [`PastLiiight/local-precommit-mcp-gates`](https://github.com/PastLiiight/local-precommit-mcp-gates).

## License

MIT — Copyright (c) 2026 [Past Light](https://pastlight.dev)
