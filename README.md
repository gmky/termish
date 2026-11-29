# Termish

> A local-first, open-source SSH & SFTP client built in Rust — inspired by Termius.

[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-blue.svg)](#license)
[![Rust](https://img.shields.io/badge/rust-1.85%2B-orange.svg)](https://www.rust-lang.org)
[![Tauri v2](https://img.shields.io/badge/tauri-v2-24C8DB.svg)](https://tauri.app)
[![Build](https://img.shields.io/badge/build-passing-brightgreen.svg)](#development)

Termish is a production-quality desktop SSH terminal with an **end-to-end encrypted local vault**, multi-provider secret management, bastion proxy jump chains, split panes, SFTP browser, port forwarding, parameterized command snippets, and zero-knowledge folder sync — all wrapped in a Termius-inspired dark UI.

---

## ✨ Features

| Feature | Description |
|---|---|
| 🔐 **Local E2EE Vault** | SQLite encrypted with Argon2id KDF + XChaCha20-Poly1305 per-item envelopes. Zero cloud, zero plaintext on disk. |
| 🔑 **OS Keychain Unlock** | Optionally store the vault unlock key in macOS Keychain / Windows Credential Store |
| 🏦 **HashiCorp Vault** | KV v1/v2, AppRole / Userpass / Token auth, namespace support |
| 🛡️ **Bitwarden / Vaultwarden** | Native crypto (PBKDF2 + Argon2id, AES-CBC-HMAC) or local `bw` CLI bridge |
| ⛓️ **Bastion Jump Chains** | Unlimited ProxyJump hops, group-inherited chains, `ProxyCommand`, connection pooling |
| 🖥️ **Split Panes** | Vertical & horizontal splits, broadcast keystrokes to all panes |
| 📂 **SFTP Browser** | Dual-pane upload/download with recursive directory listing |
| 🔗 **Port Forwarding** | Local, remote and SOCKS5 dynamic tunnels per session |
| 📋 **Parameterized Snippets** | Template commands with `{{variable}}` placeholders; run to focused or all panes |
| ☁️ **Zero-Knowledge Sync** | Encrypted envelope sync via iCloud Drive / Dropbox / Syncthing (LWW two-way) |
| ⌘ **Command Palette** | `⌘K` fuzzy-search over hosts, snippets, and actions |
| 🎨 **Terminal Themes** | Termish Dark, Dracula, Nord, Tokyo Night, Solarized Dark, and more |

---

## 🏗️ Architecture

Termish is a **Cargo workspace** with clean crate boundaries:

```
termish/
├── crates/
│   ├── termish-core          # Domain models, SSH config parser, jump chain resolver
│   ├── termish-vault         # ProviderRegistry, local E2EE vault, OS keychain
│   ├── termish-vault-hashicorp  # HashiCorp Vault KV provider
│   ├── termish-vault-bitwarden  # Bitwarden / Vaultwarden provider + CLI bridge
│   ├── termish-ssh           # russh client, BastionPool, SFTP, tunnels
│   ├── termish-pty           # Local PTY shell (portable-pty)
│   └── termish-sync          # Zero-knowledge folder sync adapters
└── apps/
    └── desktop/              # Tauri v2 + React + TypeScript + xterm.js
        └── src-tauri/        # Tauri backend, IPC command handlers
```

```mermaid
graph LR
    UI["React / xterm.js"] -->|Tauri IPC| Backend["Tauri Backend"]
    Backend --> SSH["termish-ssh\n(russh)"]
    Backend --> Vault["termish-vault\n(SQLite + XChaCha20)"]
    Backend --> PTY["termish-pty\n(portable-pty)"]
    Vault --> HCP["termish-vault-hashicorp"]
    Vault --> BW["termish-vault-bitwarden"]
    Backend --> Sync["termish-sync\n(iCloud/Dropbox/Syncthing)"]
    SSH --> Core["termish-core\n(models + jump resolver)"]
    Vault --> Core
```

---

## 🚀 Getting Started

### Prerequisites

| Tool | Version |
|---|---|
| Rust | ≥ 1.85 (`rustup update stable`) |
| Node.js | ≥ 20 |
| Xcode CLI Tools | macOS only — `xcode-select --install` |

### Run in development

```bash
git clone https://github.com/termish/termish
cd termish

# Install frontend deps
npm --prefix apps/desktop install

# Start dev server (hot-reload UI + Rust backend)
npm --prefix apps/desktop run tauri:dev
```

### Run tests

```bash
# All Rust unit tests
cargo test --workspace

# Lint (zero warnings policy)
cargo clippy --workspace --all-targets -- -D warnings

# Format check
cargo fmt --all -- --check

# Frontend unit tests (Vitest — 17 tests)
npm --prefix apps/desktop test

# Frontend type-check + bundle
npm --prefix apps/desktop run build
```

---

## 📦 Build a Release Binary

```bash
# Standard build → .app + .dmg
npm --prefix apps/desktop run tauri:build

# Universal binary (Apple Silicon + Intel)
rustup target add aarch64-apple-darwin x86_64-apple-darwin
npm --prefix apps/desktop run tauri:build:universal
```

Output: `apps/desktop/src-tauri/target/release/bundle/`

> **Code signing** — unsigned builds work on your own Mac. For distributable DMGs, set `APPLE_SIGNING_IDENTITY`, `APPLE_ID`, `APPLE_PASSWORD`, and `APPLE_TEAM_ID` before building.

---

## 🔌 Adding a Vault Provider

Implement the `VaultProvider` trait in `termish-vault`:

```rust
#[async_trait]
pub trait VaultProvider: Send + Sync {
    fn provider_id(&self) -> &str;
    async fn get_secret(&self, path: &str) -> Result<SecretValue>;
    async fn list_secrets(&self, prefix: &str) -> Result<Vec<String>>;
    async fn health_check(&self) -> Result<ProviderHealth>;
}
```

Then register it with `ProviderRegistry::register()`. See `termish-vault-hashicorp` or `termish-vault-bitwarden` for complete examples.

---

## 🤝 Contributing

Contributions are welcome! Please:

1. Fork the repository and create a feature branch
2. Run `cargo fmt`, `cargo clippy -- -D warnings`, and all tests before submitting
3. Open a pull request with a clear description of the change
4. For significant changes, open an issue first to discuss the approach

Please follow the [Rust API Guidelines](https://rust-lang.github.io/api-guidelines/) and keep public APIs documented.

---

## 🔒 Security

Termish stores all secrets encrypted on disk using authenticated encryption (XChaCha20-Poly1305). No data is ever sent to any external server by Termish itself. External vault integrations (HashiCorp Vault, Bitwarden) communicate only with the servers you explicitly configure.

If you discover a security vulnerability, please disclose it responsibly by opening a **private** GitHub security advisory rather than a public issue.

---

## 📄 License

Termish is dual-licensed under your choice of:

- **MIT License** ([LICENSE-MIT](LICENSE-MIT) or https://opensource.org/licenses/MIT)
- **Apache License, Version 2.0** ([LICENSE-APACHE](LICENSE-APACHE) or https://www.apache.org/licenses/LICENSE-2.0)

You may use, distribute, and modify this software under the terms of either license. Contributions submitted to this project are accepted under the same dual license unless explicitly stated otherwise.

---

<sub>Built with ❤️ using Rust · Tauri · React · xterm.js</sub>
