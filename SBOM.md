# SOFTWARE BILL OF MATERIALS (SBOM) // BLACKROUTE-WEB

## 1. Attestation & Build Provenance Metadata

| Metadata Field | Measured Value |
| :--- | :--- |
| **Application** | `BlackRoute-Web` |
| **SBOM Serial UUID** | `urn:uuid:146778b0-bd35-5416-905e-6efca2d01c3f` |
| **Generated (UTC)** | `2026-12-02T12:31:40Z` |
| **Machine Formats** | `SBOM.cyclonedx.json` (CycloneDX 1.5), `SBOM.spdx.json` (SPDX 2.3) |
| **Python Dependency Lock** | `requirements.lock` (`--require-hashes`) |
| **Rust Dependency Lock** | `engines/web_spider/Cargo.lock` (`--locked`) |
| **Go Module Manifest** | `engines/surface_graph/go.mod` |
| **FIPS 140-3 Validation** | `NOT_VALIDATED` (No CMVP-validated module claimed) |
| **CMMC / FedRAMP Posture** | `NOT_ASSESSED / NOT_AUTHORIZED` (Pending independent assessment) |

## 2. Pinned Component Inventory

| # | Component | Version | Ecosystem | Source Manifest | SHA-256 (Primary) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `001` | `aho-corasick` | `1.1.5` | `cargo` | `engines/web_spider/Cargo.lock` | `c982642fa9e86060...` |
| `002` | `itoa` | `1.0.18` | `cargo` | `engines/web_spider/Cargo.lock` | `8f42a60cbdf9a97f...` |
| `003` | `memchr` | `2.8.3` | `cargo` | `engines/web_spider/Cargo.lock` | `cf8baf1c55e62ffc...` |
| `004` | `proc-macro2` | `1.0.107` | `cargo` | `engines/web_spider/Cargo.lock` | `985e7ec9bb745e6c...` |
| `005` | `quote` | `1.0.47` | `cargo` | `engines/web_spider/Cargo.lock` | `1fbf4db142a473a8...` |
| `006` | `regex` | `1.13.1` | `cargo` | `engines/web_spider/Cargo.lock` | `f020237b6c8eed93...` |
| `007` | `regex-automata` | `0.4.18` | `cargo` | `engines/web_spider/Cargo.lock` | `ad8553b9b2641325...` |
| `008` | `regex-syntax` | `0.8.11` | `cargo` | `engines/web_spider/Cargo.lock` | `d6f6ff9a378485b2...` |
| `009` | `serde` | `1.0.229` | `cargo` | `engines/web_spider/Cargo.lock` | `4148590afebada38...` |
| `010` | `serde_core` | `1.0.229` | `cargo` | `engines/web_spider/Cargo.lock` | `67dca2c9c51e58a4...` |
| `011` | `serde_derive` | `1.0.229` | `cargo` | `engines/web_spider/Cargo.lock` | `e7a5d71263a5a7d4...` |
| `012` | `serde_json` | `1.0.151` | `cargo` | `engines/web_spider/Cargo.lock` | `c841b55ecdae098c...` |
| `013` | `syn` | `3.0.3` | `cargo` | `engines/web_spider/Cargo.lock` | `53e9bae58849f64d...` |
| `014` | `unicode-ident` | `1.0.24` | `cargo` | `engines/web_spider/Cargo.lock` | `e6e4313cd5fcd3da...` |
| `015` | `web_spider` | `0.1.0` | `cargo` | `engines/web_spider/Cargo.lock` | `N/A` |
| `016` | `zmij` | `1.0.23` | `cargo` | `engines/web_spider/Cargo.lock` | `29666d0abbfad1e3...` |
| `017` | `surface_graph` | `go-1.21` | `golang` | `engines/surface_graph/go.mod` | `1bd9a78a2675815e...` |
| `018` | `aiofiles` | `25.1.0` | `pypi` | `requirements.lock` | `a8d728f0a29de45d...` |
| `019` | `annotated-doc` | `0.0.7` | `pypi` | `requirements.lock` | `0a30ef8f5322a417...` |
| `020` | `annotated-types` | `0.8.0` | `pypi` | `requirements.lock` | `13b2beaad985e05e...` |
| `021` | `anyio` | `4.16.0` | `pypi` | `requirements.lock` | `59bb03251907983d...` |
| `022` | `beautifulsoup4` | `4.15.0` | `pypi` | `requirements.lock` | `288e3ca7d54b06f2...` |
| `023` | `certifi` | `2026.11.20` | `pypi` | `requirements.lock` | `7422df25243767b9...` |
| `024` | `cffi` | `2.1.1` | `pypi` | `requirements.lock` | `046bfc24911b3785...` |
| `025` | `click` | `8.5.1` | `pypi` | `requirements.lock` | `8bb5376d20069503...` |
| `026` | `cryptography` | `50.0.2` | `pypi` | `requirements.lock` | `0ddc924c04591c28...` |
| `027` | `esprima` | `4.0.1` | `pypi` | `requirements.lock` | `08db1a876d3c2910...` |
| `028` | `fastapi` | `0.165.0` | `pypi` | `requirements.lock` | `896f48462042bb4f...` |
| `029` | `fonttools` | `4.69.1` | `pypi` | `requirements.lock` | `017ef6361db599dd...` |
| `030` | `fpdf2` | `2.9.0` | `pypi` | `requirements.lock` | `af2e7e06a5a2f9e3...` |
| `031` | `h11` | `0.16.0` | `pypi` | `requirements.lock` | `4e35b956cf45792e...` |
| `032` | `httpcore` | `1.0.9` | `pypi` | `requirements.lock` | `2d400746a40668fc...` |
| `033` | `httpx` | `0.29.0` | `pypi` | `requirements.lock` | `6734dcf742ced6e8...` |
| `034` | `idna` | `3.20` | `pypi` | `requirements.lock` | `a7db850025b95ded...` |
| `035` | `Jinja2` | `3.1.6` | `pypi` | `requirements.lock` | `0137fb05990d35f1...` |
| `036` | `MarkupSafe` | `3.0.4` | `pypi` | `requirements.lock` | `007e1ffd9bf65bb6...` |
| `037` | `opentelemetry-api` | `1.45.2` | `pypi` | `requirements.lock` | `2cbd737377e710ee...` |
| `038` | `pillow` | `13.0.0` | `pypi` | `requirements.lock` | `02464da86f561f41...` |
| `039` | `pycparser` | `3.12` | `pypi` | `requirements.lock` | `a076f3f489b39b43...` |
| `040` | `pydantic` | `2.14.4` | `pypi` | `requirements.lock` | `653a2ad9f6d88585...` |
| `041` | `pydantic_core` | `2.50.5` | `pypi` | `requirements.lock` | `004c784d4642bd11...` |
| `042` | `python-multipart` | `0.0.34` | `pypi` | `requirements.lock` | `b998ae90ca6e1e36...` |
| `043` | `soupsieve` | `4.1.3` | `pypi` | `requirements.lock` | `13f70186c8f40bf8...` |
| `044` | `sse-starlette` | `3.7.1` | `pypi` | `requirements.lock` | `9a8256e3e80a0fdc...` |
| `045` | `starlette` | `1.10.0` | `pypi` | `requirements.lock` | `478c0ab3b4ced6e8...` |
| `046` | `typing-inspection` | `0.4.5` | `pypi` | `requirements.lock` | `7f16c411e7930dc7...` |
| `047` | `typing_extensions` | `4.16.0` | `pypi` | `requirements.lock` | `481caa481374e813...` |
| `048` | `uvicorn` | `0.55.0` | `pypi` | `requirements.lock` | `b65ae5f0f30cdcbc...` |

## 3. Tracked Build & Source Digests

| Artifact | SHA-256 |
| :--- | :--- |
| `bin/surface_graph` | `216505272c4408f1ffd226ca175b8356ba52cd0fe836426a3cf4114d4cab8102` |
| `bin/web_spider` | `790e47e63b0ce69198a7ff1c5a7d290bc5e681ba5fe09423349ce0504fb8cde1` |
| `blackroute_web.py` | `8f6018cc6ab15f099322070d2bcf58484a8990dc1b222f7824b987e75d66a092` |
| `engines/surface_graph/go.mod` | `1bd9a78a2675815e5596dd1a0acfdd47516f6ddfa6f89ddf8cd53a115ef474af` |
| `engines/surface_graph/main.go` | `e0df7324862aa229ea89c421dd0bc31b226849d7f2592fb2c8d879b5d336548d` |
| `engines/web_spider/Cargo.lock` | `8fd10cb1a92cc7abd7a92a04b6be894fd6949caf390ab5b221860984dfc93b1b` |
| `engines/web_spider/Cargo.toml` | `abd98ba4008ca35e05838d8c67908a95a7c9ea3eb809f332c09e1cc53c8aa270` |
| `requirements.lock` | `ac6ba387ffc387dc34d974c5cdccd95a2d2f65d0d733e4b9fcaf6147d5652fb8` |
| `requirements.txt` | `6bc968b990414cb38b01fd8f772389d33d9c8d1d84c5e396048ef8f1f64c718c` |
