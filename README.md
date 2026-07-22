<div align="center">
  <h1>🦖 Raptor Recon</h1>
  <p><b>Advanced Attack Surface Management (ASM) Framework</b></p>
  <p>
    <a href="https://github.com/stegosec/RaptorRecon/releases"><img src="https://img.shields.io/github/v/release/stegosec/RaptorRecon?style=for-the-badge&color=00f0ff" alt="Release"></a>
    <img src="https://img.shields.io/badge/Go-1.22+-00ADD8?style=for-the-badge&logo=go" alt="Go Version">
    <img src="https://img.shields.io/github/actions/workflow/status/stegosec/RaptorRecon/release.yml?style=for-the-badge" alt="Build Status">
  </p>
  <p>
    <em>Diseñado para el caos del mundo real. Velocidad nativa de Go, evasión táctica y heurística de Capa 7.</em>
  </p>
</div>

<br>

> 📖 **[Revisa el CHANGELOG (v1.0.1)](CHANGELOG.md)** para conocer las últimas características (EASM), mejoras de rendimiento y correcciones.

---

## ⚠️ Aviso Legal y de Seguridad

> [!CAUTION]
> **Raptor Recon está diseñado estrictamente para propósitos defensivos, auditorías de seguridad autorizadas y Gestión de Superficie de Ataque (ASM) interna.**

Al descargar, instalar o usar este software, aceptas explícitamente los siguientes términos:
1. **Autorización Requerida:** Solo puedes ejecutar Raptor Recon contra redes que poseas explícitamente o tengas permiso verificable para auditar.
2. **Sin Responsabilidad:** Los autores no son responsables de mal uso, daño o actividades ilegales causadas por la herramienta.
3. **Naturaleza Ofensiva:** Su uso no autorizado puede disparar WAFs, IPS e IDS, resultando en procesamiento legal.

---

## ⚡ ¿Por qué Raptor Recon?

Raptor opera bajo el paradigma **Living Off the Land (LotL)**:
- **100% Estático & Zero CGO:** Sin dependencias de `libpcap`, `nmap` ni librerías externas.
- **Drop & Go:** Descarga el ejecutable y lánzalo en cualquier máquina comprometida o servidor de auditoría.
- **Concurrencia Extrema:** Arquitectura *Share-Nothing* basada en goroutines blindadas contra *data-races* y *memory leaks*.

## 🖥️ Interfaz TUI Interactiva (Terminal User Interface)

Olvídate de la fatiga de la línea de comandos. Si ejecutas `./raptor` sin parámetros, entrarás a un entorno inmersivo impulsado por **BubbleTea**:

- **🎨 Configuración Visual:** Define objetivos, controla la congestión y perfila tus tácticas visualmente.
- **🧩 Control Modular:** Enciende módulos interactivos (L7, Fuzzing, OS Fingerprinting, Ghost Mode) con barras espaciadoras.
- **📊 Dashboard en Vivo:** Observa las barras de carga asíncronas anti-parpadeo y el recuento de vulnerabilidades renderizadas en tiempo real.

---

## ⚔️ Arquitectura de Módulos Ofensivos

### 📡 1. Descubrimiento y Red (AIMD Engine)
- **ICMP/ARP Raw Sockets:** Escaneo de subredes ultra rápido a nivel kernel para evitar sondear IPs muertas.
- **AIMD Congestion Control:** Control adaptativo inteligente (acelera si la red es estable, frena matemáticamente ante congestión).
- **Safe Throttle (`--throttle`):** Retrasos manuales fijos en milisegundos para proteger hardware OT/IoT crítico de caídas volumétricas.

### 👻 2. Motor de Evasión (Ghost Mode)
- **Ghost Mode (`--ghost`):** *IP Shuffling* (aleatorización espacial en memoria), *Temporal Jitter* (5-50ms) y rotación dinámica de identidades (User-Agents).
- **Evasión DPI (`--frag`):** Fragmentación nativa de payloads TCP a nivel de socket para romper perfiles de Deep Packet Inspection (NGFW).

### 🔍 3. Motor Heurístico L7 Port-Triggered
- **Templates Inteligentes (`--l7`):** Evalúa heurística pasiva y activa solo si el puerto responde a la firma base. Totalmente resistente a *Zip-Bombs*.
- **Web Fuzzing (`--fuzz`):** Descubrimiento asíncrono de directorios y *fingerprinting* de tecnologías en cabeceras HTTP.
- **OS Fingerprinting (`--os`):** Deducción topológica por firmas TTL y banderas TCP SYN/ACK (sin emitir ruido extra).

### 🚇 4. Automatización de Pivoting y SSRF
- **Proxy Pivot (`--proxy-pivot`):** Identifica Proxies mal configurados (HTTP/SOCKS5) y automáticamente enruta todo tu escaneo a través del proxy vulnerable para mapear redes DMZ internas (`--pivot-subnet`).

---

## 🔄 Actualización Automática a la Última Versión

Raptor Recon incorpora un mecanismo nativo y silencioso para mantenerse al día con los últimos *Security Patches* y *Releases* publicados en GitHub. 

Si actualmente tienes descargada la `v1.0.0` (o cualquier otra versión anterior) y quieres actualizar tu binario a la **v1.0.1**, no necesitas navegar por la web. Simplemente ejecuta:

```bash
./raptor-recon --update
```
*El sistema verificará la API de GitHub, descargará el binario oficial correspondiente a tu arquitectura, validará la integridad y reemplazará automáticamente tu ejecutable viejo por el nuevo.*

---

## 📦 Instalación Manual (Drop & Go)

### Windows
Descarga el `.exe` desde **Releases** y ejecútalo como **Administrador** (privilegio requerido para Raw Sockets).
```powershell
.\raptor-windows-amd64.exe
```

### Linux
Descarga el binario para tu arquitectura y otórgale permisos. Se recomienda encarecidamente utilizar `sudo` para el ping sweep crudo.
```bash
wget https://github.com/stegosec/RaptorRecon/releases/latest/download/raptor-linux-amd64
chmod +x raptor-linux-amd64
sudo ./raptor-linux-amd64
```

### macOS (Darwin)
Disponible para `arm64` (Apple Silicon) y `amd64` (Intel). Recuerda retirar la cuarentena de Gatekeeper:
```bash
chmod +x raptor-darwin-arm64
xattr -d com.apple.quarantine raptor-darwin-arm64
sudo ./raptor-darwin-arm64
```

---

## 📖 Filosofía Operativa (Zero Flags)

Todo el poder de Raptor se resume en dos vías rápidas:

1. **La Interfaz Visual (TUI):** Ejecuta `./raptor-recon` sin banderas para abrir la experiencia gráfica completa.
2. **Shadow IT Hunt (Autónomo):** Ejecuta `./raptor-recon --auto -target 10.0.0.0/24`. El escáner aplicará un *throttle* seguro, activará evasión dinámica y operará 100% sin supervisión, deduciendo topologías complejas y extrayendo un reporte SARIF corporativo.

<br>
<p align="center">
  <sub>Construido para velocidad. Optimizado para sigilo.</sub>
</p>
