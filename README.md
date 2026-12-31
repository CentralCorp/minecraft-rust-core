# `minecraft-rust-core`

**`minecraft-rust-core`** is an idiomatic, async, multi-instance **Rust** core library for launching **Minecraft: Java Edition** (`1.7.10` through `1.21+` / `26.x`) across Windows, macOS, and Linux (`x86_64`, `x86`, `aarch64`, `arm`).

It powers **[CentralCorp Launcher](https://github.com/CentralCorp/CentralCorp-Launcher)** (Tauri v2) with native concurrency, cryptographic file verification, multi-instance isolation, Auth-Guard ticket handoff, and zero-shell JVM process execution.

<p>
  <a href="https://crates.io/crates/minecraft-rust-core"><img src="https://img.shields.io/crates/v/minecraft-rust-core.svg" alt="crates.io"></a>
  <a href="https://centralcorp.github.io/en/"><img src="https://img.shields.io/badge/docs-centralcorp.github.io-0ea5e9.svg" alt="Documentation"></a>
  <a href="https://discord.gg/VCmNXHvf77"><img src="https://img.shields.io/badge/Discord-Join%20Server-5865F2.svg?logo=discord&logoColor=white" alt="Discord"></a>
  <a href="LICENSE.md"><img src="https://img.shields.io/badge/license-PolyForm%20Noncommercial%201.0.0-3451b2.svg" alt="License"></a>
</p>

**[crates.io](https://crates.io/crates/minecraft-rust-core)** · **[Documentation](https://centralcorp.github.io/en/)** · **[Launcher](https://github.com/CentralCorp/CentralCorp-Launcher)** · **[Panel v2](https://github.com/CentralCorp/centralpanel-v2)** · **[Auth-Guard](https://github.com/CentralCorp/centralcorp-auth-guard)** · **[Discord Support](https://discord.gg/VCmNXHvf77)**

---

## Features

- **Multi-Provider Authentication (`auth`)**
  - **Microsoft Live (`auth::microsoft::MicrosoftClient`)**: Full OAuth2 authorization code & redirect interception → Xbox Live → XSTS (with clear `XErr` diagnostics) → Minecraft Services, **Xbox Game Pass** support, token refresh, skin upload (`classic` / `slim`), and active cape management.
  - **Azuriom AzAuth (`auth::azauth::AzAuthClient`)**: Supports root or subfolder Azuriom installations, two-factor authentication (`AzAuthLoginResult::Requires2fa`), session verification, logout, and multipart PNG skin upload.
  - **Mojang / Offline (`auth::mojang`)**: Deterministic Java-compatible UUIDv3 offline accounts (`OfflinePlayer:<username>`) and Yggdrasil client.
- **Multi-Instance Isolation (`config`, `bundle`, `launch`)**
  - Shared root caches: `<path>/assets`, `<path>/libraries`, `<path>/versions`, and `<path>/runtime` (deduplicating JREs, assets, and libraries across instances).
  - Isolated instance directories: `<path>/instances/<slug>` (`--gameDir`, JVM `cwd`, custom distribution files, `.jar-disable` optional mods, recursive `ignored` paths, and safe `verify` cleaning protecting `saves`, `screenshots`, `logs`, and `crash-reports`).
  - Isolated loader directories: `<path>/loader/<slug>/<loader>-<mc>-<build>`.
- **Full Mod Loader Support (`loader`)**
  - **Forge** (`1.7.10` – `1.21+`: legacy `versionInfo`, jar-mod overlay, and modern `install_profile.json` + `processors`)
  - **NeoForge** (`1.20.1` legacy `net.neoforged:forge` and `1.20.2+` modern `net.neoforged:neoforge`)
  - **Fabric** (Meta v2), **LegacyFabric** (Meta v2, MC ≤ `1.13.2`), and **Quilt** (Meta v3)
- **Java Runtime Resolution (`java`)**
  - Custom `java.path`, Mojang official JRE manifest (`windows-x64/x86/arm64`, `mac-os/mac-os-arm64`, `linux/linux-i386`), and Azul Zulu Metadata API fallback (`.zip` / `.tar.gz` extraction with macOS `.jre/Contents/Home/bin/java` resolution).
- **Atomic Bounded Downloader (`downloader`)**
  - `tokio::sync::Semaphore` concurrency control, path deduplication, HTTP `2xx` checks, `.part` streaming SHA-1/MD5 verification before atomic rename, plus `Speed` & `Estimated` telemetry.
- **Minecraft Server Ping (`status`)**
  - Async SLP handshake/status/ping with `_minecraft._tcp.{host}` DNS SRV resolution and exact UTF-8 VarInt framing.

## Quick Start

```toml
[dependencies]
minecraft-rust-core = { path = "../minecraft-rust-core" }
```

### Launch an Isolated Instance

```rust
use std::path::PathBuf;
use std::sync::Arc;
use minecraft_rust_core::{
    auth::mojang::offline_login,
    config::{JavaOptions, LaunchOptions, LoaderOptions, LoaderType, MemoryOptions, ScreenOptions},
    events::LaunchEvent,
    launch::Launcher,
};

#[tokio::main]
async fn main() -> minecraft_rust_core::CoreResult<()> {
    let options = LaunchOptions {
        url: Some("https://panel.example.com/utils/instances/survival/files".into()),
        authenticator: offline_login("PlayerOne"),
        timeout_ms: 10_000,
        path: PathBuf::from("/path/to/.centralcorp"),
        version: "1.21.1".into(),
        instance: Some("survival".into()),
        detached: true,
        intel_enabled_mac: false,
        concurrent_downloads: 8,
        bypass_offline: false,
        loader: LoaderOptions {
            path: None,
            loader_type: Some(LoaderType::NeoForge),
            build: "recommended".into(),
            enable: true,
        },
        mcp: None,
        verify: true,
        ignored: vec!["config".into(), "options.txt".into()],
        jvm_args: vec![],
        game_args: vec![],
        auto_connect: None,
        java: JavaOptions::default(),
        screen: ScreenOptions::default(),
        memory: MemoryOptions { min: "2G".into(), max: "4G".into() },
    };

    let launcher = Launcher::new(options);
    let pid = launcher
        .launch(Arc::new(|event| {
            if let LaunchEvent::Data { line } = event {
                println!("{line}");
            }
        }))
        .await?;

    println!("Spawned Minecraft instance with PID {pid}");
    Ok(())
}
```

## Module Hierarchy

| Module | Description |
| --- | --- |
| `error` | `CoreError` (`thiserror::Error` + `serde::Serialize`) and `CoreResult<T>` |
| `config` | `LaunchOptions`, `LoaderOptions`, `LoaderType`, `JavaOptions`, `MemoryOptions`, `ScreenOptions`, `ServerConnect` |
| `events` | `LaunchEvent` & `EventCallback` |
| `auth::microsoft` | `MicrosoftClient` (OAuth2, Xbox Live, XSTS, MC profile, skin, cape) |
| `auth::azauth` | `AzAuthClient` (login with 2FA, verify, logout, skin upload) |
| `auth::mojang` | `offline_login`, `offline_uuid`, and `YggdrasilClient` |
| `status` | `ServerStatusClient` (DNS SRV + SLP VarInt framing) |
| `downloader` | `Downloader`, `DownloadTask`, `ExpectedHash` |
| `bundle` | `BundleManager` & `BundleItem` |
| `java` | `resolve_java_runtime` (Custom → Mojang JRE → Azul Zulu) |
| `minecraft` | `manifest`, `libraries`, `assets`, and `arguments` |
| `loader` | `forge`, `neoforge`, `meta_loader` (`Fabric`, `LegacyFabric`, `Quilt`), and `patcher` |
| `launch` | `Launcher` (`prepare`, `launch`) & `PreparedLaunch` |

## Testing & Installation

For complete setup instructions with CentralCorp Launcher, read the **[CentralCorp Documentation](https://centralcorp.github.io/en/install/prerequis)** or join our **[Discord Server](https://discord.gg/VCmNXHvf77)**.

```bash
cargo test
```

## License

**[PolyForm Noncommercial License 1.0.0](LICENSE.md)** with a separate **[Game Server Additional Permission](ADDITIONAL-PERMISSIONS.md)** granted by CentralCorp:

- ✅ Allowed: operating a free-to-access Minecraft / game server, even with a store, paid ranks, cosmetics, or donations.
- ✅ Allowed: distributing the compiled launcher free of charge to players of that server.
- ❌ Forbidden: selling, reselling, renting, directly monetizing, or offering as a paid SaaS the software or any fork/derivative version.