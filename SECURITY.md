# Security policy

Radar is a personal project, but security reports are very welcome.

## Reporting a vulnerability

Please **don't open a public issue** for a security problem. Instead, use GitHub's private
**[Report a vulnerability](../../security/advisories/new)** button on this repository (Security tab).
I'll reply as soon as I can and credit you in the fix if you'd like.

Helpful to include: what's affected, steps to reproduce, and the impact you expect.

## Scope

In scope: anything in this repository, e.g. authentication bypass, CSRF, XSS, server-side request
forgery, leaking API keys or stored data, or unsafe handling of fetched content.

Out of scope: vulnerabilities in third-party services Radar talks to (news sites, AI providers),
and issues that need someone who already controls your computer or your `.env` file.

## Running Radar safely

- Keep your `.env` (API keys, `APP_PASSWORD`) private. It is in `.gitignore`: never commit it.
- Without a strong `APP_PASSWORD` (12+ characters), Radar only answers the computer it runs on.
- If you reach Radar from other devices, prefer a private network such as Tailscale over exposing it
  to the open internet.
