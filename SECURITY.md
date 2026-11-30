# Security Policy & OPSEC

- All files in this repository are **sanitized templates** using RFC 5737 / placeholder network identifiers. No real tokens, private keys, certificates, or production secrets are ever committed.
- Every push and weekly schedule runs **6 automated DevSecOps checks** (`Gitleaks`, `Bandit`, `ShellCheck`, `Trivy`, `Ansible Syntax Check`, and `compose-guard`).
- Please report any suspected security issue privately via **GitHub Security Advisories**.