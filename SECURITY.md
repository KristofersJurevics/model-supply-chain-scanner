# Security policy

## Reporting a vulnerability

Please report security problems privately through GitHub Security Advisories:
[open a private report](https://github.com/Saivignesh-1177/model-supply-chain-scanner/security/advisories/new)
(Security tab, then "Report a vulnerability"). Do not open a public issue for a suspected vulnerability.

A useful report has the commit or release you tested, the steps or input file that reproduce the problem,
and what you observed.

## Scope

This repository is a static scanner for pickle, PyTorch and safetensors model files. It is a portfolio project, not a hosted service.

In scope:

- Any file that makes the scanner execute code, import a module or load the model while scanning.
- A malicious model that is reported as safe, or a way to change a file without the SHA-256 manifest check noticing.

Out of scope:

- Vulnerabilities in PyTorch, pickle or other upstream projects. Please report those upstream.

## What to expect

- An acknowledgement within 5 business days.
- A first assessment within 14 days, with a severity and a plan.
- A fix, or a written decision to accept the risk, published as a GitHub Security Advisory. You are credited
  unless you ask not to be.

Only the `main` branch and the latest release are supported. There is no bug bounty.
