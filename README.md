# NexiGrid by Nexiquar

NexiGrid è l'app Nexiquar per fogli di calcolo .xlsx/.csv, formule, grafici. Gira su Linux, Windows, macOS e web (WebAssembly). Android: nessun target Android upstream; da valutare port egui/winit separato.

- Sito Nexiquar: https://nexiquar.netlify.app/
- Codice NexiGrid: https://github.com/Informatibotweb/NexiGrid
- Icona provvisoria Nexiquar in `assets/app-icon/nexigrid-1024.png` (sostituibile con logo definitivo di Mattia).

## Build Linux
```sh
cargo build --release -p gridcraft -p gridcraft-cli
./target/release/nexigrid
./target/release/nexigrid-cli --help
```
(Nomi interni crate Rust upstream per compatibilità; binari, UI, icona e pacchetti sono NexiGrid.)

## Licenza e attribuzione
Fork di GridCraft (storytold/gridcraft), MIT OR Apache-2.0. Copyright/attribuzioni originali mantenuti in `LICENSE-MIT`, `LICENSE-APACHE`, `NOTICE`, `ATTRIBUTION.md`; rebranding Nexiquar. Nessun link ArtCraft/GridCraft nella UI; riferimenti upstream solo attribuzioni legali.
