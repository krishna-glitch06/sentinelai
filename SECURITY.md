# Security Policy

## Supported versions

| Version | Supported |
| ------- | --------- |
| 1.x     | Yes       |

## Reporting a vulnerability

Please **do not** open a public issue for security problems. Instead, use the
repository's **Security → Report a vulnerability** private advisory flow, or
email the maintainer directly at [25thakurkj@rbunagpur.in](mailto:25thakurkj@rbunagpur.in)
(Krishna Thakur). Include:

- A description of the issue and its impact
- Steps to reproduce (proof of concept if possible)
- Affected versions and configuration
- Any suggested remediation

You can expect an acknowledgement within 72 hours. Please give the maintainer a
reasonable amount of time to ship a fix before publicly disclosing the issue.

## Scope and hardening notes

- SentinelAI is a defensive analytics platform. It ingests logs and produces
  detection, triage and reporting artefacts — it does not execute offensive
  actions or automatically block traffic.
- By default the API has **no authentication** so it can run locally without
  setup. Before exposing an instance to a network, put it behind an
  authenticating reverse proxy, restrict CORS origins, and never commit `.env`
  files or API keys.
- Built-in threat-feed indicators are synthetic and use reserved documentation
  ranges/domains. They are for demonstration only.
- LLM features are optional and disabled unless `SENTINEL_LLM_API_KEY` is set.
  Without a key, all analysis runs locally with deterministic templates.

## Secrets

Never include API keys, tokens or real incident data in issues, pull requests or
screenshots. Rotate any credential that you suspect has been exposed.
