# MemEngine

[![Status](https://img.shields.io/badge/status-active_development-1f6feb)](#)
[![Platform](https://img.shields.io/badge/platform-Windows_10%2F11-0078D4?logo=windows)](#)
[![Rust](https://img.shields.io/badge/rust-2021-000000?logo=rust)](src-tauri/Cargo.toml)
[![Tauri](https://img.shields.io/badge/tauri-v2-24C8DB?logo=tauri)](src-tauri/Cargo.toml)
[![React](https://img.shields.io/badge/react-18-61DAFB?logo=react&logoColor=000)](frontend/package.json)
[![TypeScript](https://img.shields.io/badge/typescript-5-3178C6?logo=typescript&logoColor=fff)](frontend/package.json)
[![Tests](https://img.shields.io/badge/tests-vitest%20%2B%20cargo-2ea043)](#quality-gates)
[![Release](https://img.shields.io/badge/release-v1.1.1-2563eb)](#)
[![License](https://img.shields.io/badge/license-Apache--2.0-0b5fff)](LICENSE)

MemEngine es una aplicacion de escritorio para escaneo y edicion de memoria en Windows, construida con Rust + Tauri y una UI compacta en React.

Version actual de publicacion: `v1.1.1`.

Su objetivo es ofrecer un flujo rapido y estable para pruebas locales/offline: adjuntar proceso, escanear valores, refinar resultados, editar memoria y mantener tablas de trabajo reutilizables.

## Capturas

| Select Process | Scanner + Watch List |
| --- | --- |
| ![Select Process](assets/screenshots/select-process.png) | ![Scanner](assets/screenshots/scan.png) |

## Arquitectura

### Vista general

```mermaid
graph LR
  UI[React + TypeScript App] --> API[frontend/src/lib/api.ts]
  API -->|Tauri invoke| CMD[src-tauri/src/commands.rs]
  CMD --> ENG[src-tauri/src/engine.rs]
  ENG --> WIN[Windows process/memory APIs]
  ENG --> TABLE[Cheat Engine CT table + legacy JSON compatibility]
  API -. web mode .-> MOCK[frontend/src/lib/mockBackend.ts]
```

### Capas y responsabilidades

- `frontend/src/App.tsx`
  - Orquesta estado de sesion, scanner, pointer scan, watch list y persistencia de tabla activa.
- `frontend/src/lib/api.ts`
  - Adaptador unico para comandos IPC de Tauri.
  - Fallback a `mockBackend` cuando no existe runtime Tauri (modo web para desarrollo/pruebas).
- `src-tauri/src/commands.rs`
  - Superficie de comandos `#[tauri::command]`.
  - Traduce entrada/salida entre UI y motor.
- `src-tauri/src/engine.rs`
  - Nucleo de dominio: attach/detach, first/next/undo scan, write memory, watches, freeze, pointer scan y guardado/carga de tablas.
- `src-tauri/src/models.rs`
  - Contratos tipados compartidos del backend (scan requests, watch entries, write results, pointer results).

## Flujo operativo

1. Seleccion de proceso y `attach`.
2. `first_scan` con tipo/modo/valor.
3. `next_scan` para reducir resultados.
4. Alta de direcciones a `watch list`.
5. Escritura puntual o freeze por entrada.
6. Guardar/cargar tabla de trabajo.
7. Reanudar trabajo sin repetir escaneo completo.

## Funcionalidad principal

- Listado de procesos con metadata (PID, titulo de ventana, ruta ejecutable, icono cuando aplica).
- Escaneo paginado con `First Scan`, `Next Scan`, `Undo` y cancelacion.
- Escritura de memoria con resultado estructurado (`status`, `message`, `error_kind`, `error_code`).
- Watch List editable (alias, tipo, valor) con freeze.
- Pointer scan basico + revalidacion de cadenas.
- Guardado/carga de tabla en formato Cheat Engine (`.ct`) como formato principal.
- Carga de tablas JSON legacy con migracion automatica a `.ct` para mantener un solo formato operativo.
- Respaldo automatico `.bak` al sobrescribir tablas, para recovery rapido ante errores de guardado.
- Warnings de importacion `.ct` visibles en UI para diagnosticar entradas omitidas o normalizadas.
- Refresco en vivo configurable para resultados y watches.

## Modos de escaneo y tipos de valor

### Scan modes

- `exact`
- `bigger_than`
- `smaller_than`
- `between`
- `unknown_initial`
- `increased`
- `decreased`
- `changed`
- `unchanged`

### Value types

- `i8`, `i16`, `i32`, `i64`
- `u8`, `u16`, `u32`, `u64`
- `f32`, `f64`
- `string`
- `byte_array`

## Requisitos

- Windows 10/11
- Privilegios de administrador (UAC) para adjuntar procesos reales
- Rust stable toolchain
- Node.js 20+
- npm 10+
- Visual Studio Build Tools (C++ workload)

## Ejecucion local

### Instalar dependencias frontend

```powershell
npm install --prefix frontend
```

### Ejecutar app en desarrollo

```powershell
cd src-tauri
cargo tauri dev
```

### Build de distribucion

```powershell
cd src-tauri
cargo tauri build
```

## Quality gates

### Frontend

```powershell
npm --prefix frontend run test -- --run
npm --prefix frontend run build
```

### Backend

```powershell
cargo test --manifest-path src-tauri/Cargo.toml
cargo clippy --manifest-path src-tauri/Cargo.toml -- -D warnings
cargo audit --manifest-path src-tauri/Cargo.toml
```

### Pipeline local completo

```powershell
powershell -ExecutionPolicy Bypass -File scripts/run-iteration-checks.ps1
```

## Estructura del repositorio

```text
MemEngine/
  assets/screenshots/
    select-process.png
    scan.png
  frontend/
    src/
      App.tsx
      lib/api.ts
      lib/mockBackend.ts
    package.json
  src-tauri/
    src/
      commands.rs
      engine.rs
      models.rs
      lib.rs
      main.rs
    Cargo.toml
    tauri.conf.json
  scripts/
    run-iteration-checks.ps1
    validate-requirements.ps1
```

## License

Este proyecto se distribuye bajo la licencia Apache-2.0.

Consulta el texto completo en `LICENSE`.
