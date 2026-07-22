# 🦖 Raptor Recon v1.0.1 - Security Patch & EASM Features

> **Resumen del Release:** Esta versión (v1.0.1) estabiliza el núcleo concurrente del motor de escaneo resolviendo fugas de memoria y data races críticos descubiertos durante nuestra última auditoría interna. Adicionalmente, incluye tres nuevas características operativas (EASM) solicitadas por *Red Teamers*, diseñadas para acelerar el enriquecimiento de vulnerabilidades y proporcionar tolerancia a fallos en escaneos masivos.
>
> **Actualización altamente recomendada para todos los entornos de producción.**

---

## ✨ Nuevas Funcionalidades (EASM)

### 1. Tolerancia a Fallos y Modo Resume (`--resume`)
Los escaneos de redes masivas (ej. un `/16`) pueden tardar horas. Si el proceso es interrumpido accidentalmente, pierde la conexión, o el operador presiona `Ctrl+C`, **ya no se perderá el progreso**.

*   **Comportamiento:** Al recibir una señal de interrupción (`SIGINT`), Raptor interceptará el apagado, detendrá los workers de manera segura y volcará el estado actual de los hosts y la cola en disco.
*   **Archivos de Sesión:** Por defecto guarda el estado en `raptor_session.json` (configurable).

**📖 Ejemplos de uso:**
```bash
# Cambiar el nombre del archivo de sesión (opcional)
./raptor -target 10.0.0.0/16 --session-file mi_auditoria.json

# Reanudar un escaneo interrumpido (se salta el ICMP/ARP sweep inicial)
./raptor --resume --session-file mi_auditoria.json
```

### 2. Aceleración NVD con API Keys (`--nvd-api-key`)
El enriquecimiento pasivo de vulnerabilidades contra la NVD (National Vulnerability Database) estaba estrictamente limitado a 5 peticiones cada 30 segundos (delay de 6s). Si posees una API Key del NIST, ahora puedes multiplicarlo **x10**.

*   **Comportamiento:** Al inyectar la llave, el motor de limitación dinámico ajusta el throughput a 50 peticiones cada 30 segundos (delay de ~600ms).
*   **Privacidad:** La llave viaja exclusivamente en los headers HTTP requeridos por el NIST.

**📖 Ejemplo de uso:**
```bash
./raptor -target example.com -auto --nvd-api-key "tu-api-key-del-nist-aqui"
```

### 3. Deduplicación de Hallazgos en Memoria (O(n))
Los reportes JSON y HTML ahora son un 30% más limpios. El motor heurístico a veces disparaba múltiples alertas idénticas si varias pruebas del protocolo interactuaban con un mismo puerto. El motor ahora colapsa y deduplica estos hallazgos directamente en memoria utilizando un mapa O(n) por hash `Host:Port:RuleID` antes de generar el reporte final. No requiere flags; está **activo por defecto**.

---

## 🔒 Security & OPSEC Fixes

- **[CRIT-002] Race Condition en NVD:** Solucionada una condición de carrera en el rate limiter global que disparaba bloqueos (Bans 429) por parte de la API de NVD. El limitador ahora es estrictamente thread-safe utilizando `sync.Mutex`.
- **[HIGH-005] Entropía Débil en Evasión IDS:** La heurística del modo autónomo que sonda densidades de red usaba `time.Now().UnixNano()` creando patrones detectables por IDS. Reemplazado por `crypto/rand` para firmas temporales verdaderamente aleatorias.
- **[MED-005] Fuga de Credenciales Proxy:** El log de Raptor ya no imprime contraseñas en texto claro en la terminal cuando se enruta el tráfico usando proxies autenticados. Se censura automáticamente a `http://user:***@host`.
- **[HIGH-003] Goroutines Zombie en Enriquecimiento:** Las funciones L7 (TLS, RDP, SMB) ignoraban el `Ctrl+C`. Se propagó `context.Context` a todos los submódulos de red, permitiendo cancelaciones limpias e inmediatas sin fugas de descriptores de archivo.
- **[QA-011] Zeroing de Memoria en Buffers Reutilizados:** Los buffers reciclables `sync.Pool` ahora se limpian explícitamente (`clear()`, una instrucción nativa de CPU `memclr`) para evitar que banners confidenciales antiguos filtren memoria en conexiones nuevas cortas.

---

## ⚡ Performance & Concurrency (Core)

- **[CRIT-001] Data Race en Pivot Routing:** Refactorizada la función `runPivotPhase` para usar un patrón *share-nothing*. Cada goroutine de proxy ahora recibe un snapshot inmutable de los targets directos, eliminando colisiones de lectura/escritura en el mapa de memoria.
- **[HIGH-002] Compilación de RegEx en Hot-Path:** El motor L7 (Fuzzing activo) compilaba expresiones regulares miles de veces por segundo en cada conexión bajo concurrencia extrema. Las expresiones ahora se precompilan una sola vez al cargar las reglas en memoria, reduciendo el CPU overhead en un ~15%.
- **[HIGH-004] Fuga del Ticker de Progreso:** Solucionado un *Goroutine Leak* en el cual la barra de progreso de proxy continuaba activa tras la muerte de su proceso padre.
- **[HIGH-007] Bloqueos en Canales Asíncronos:** El canal inter-hilos de descubrimientos heurísticos se desbordaba si se encontraban más de 1000 vulnerabilidades en un milisegundo, deteniendo el escaneo. Se añadió un select de guarda para envíos no bloqueantes.

---

## 🐛 Bug Fixes Clásicos

- **[CRIT-003] Fallo Silencioso en Parámetro `--ports`:** El uso de letras o puertos inválidos (ej. `-ports abc`) antes era silenciado, produciendo reportes con cobertura "cero" pero con estado Exitoso. Ahora detiene la ejecución inmediatamente con un error explícito.
- **[CRIT-004] Socket ICMP Leaks:** `SetDeadline` se movió por encima del vector de inyección en sockets crudos de ICMP; previene que puertos congelados cuelguen el escáner si el target tira los paquetes silenciosamente (DROP firewall policy).
- **[HIGH-001] Reportería HTML en Blanco:** Arreglado un error no gestionado del `json.Marshal` que producía archivos HTML vacíos si se topaba con caracteres mal formados.

---

### Instrucciones de Instalación
Como siempre, el binario está compilado estáticamente. Solo necesitas descargarlo y otorgar permisos de ejecución.

```bash
# 1. Descarga el ejecutable para tu OS
chmod +x raptor-recon

# 2. (Recomendado) Corre un escaneo autónomo usando tu API de NVD para probar la velocidad
./raptor-recon -auto --nvd-api-key "<KEY>"
```
