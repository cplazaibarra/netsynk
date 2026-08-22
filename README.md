# 🗂️ NetSync — Plataforma Unificada de Inventario CMDB

**NetSync** es un sistema integrador y automatizado para el descubrimiento continuo, auditoría y sincronización de activos de TI (hardware, direccionamiento de red, sistemas operativos, recursos de cómputo y software) en la Base de Datos de Gestión de Configuración corporativa (**iTop CMDB**), alineado con los marcos **ISO/IEC 27001:2022** y **NIST SP 800-53**.

---

## 🚀 Características Principales

* **Fusión Multifuente:**
  * **Wazuh EDR/SIEM:** Extracción de telemetría de agentes (hardware, SO, software instalado, tarjetas de red).
  * **FortiGate DHCP Leases:** Descubrimiento pasivo/activo de concesiones DHCP para detección en tiempo real.
  * **Nmap Scanner:** Barrido de subredes y descubrimiento de dispositivos sin agente (Shadow IT).
  * **Zentyal RADIUS 802.1X:** Mapeo de identidad de usuario por dirección MAC.
* **Sincronización Inteligente iTop CMDB:** Llave maestra `MAC Address` $\rightarrow$ `IPInterface` $\rightarrow$ `Server/PC/VirtualMachine`.
* **Seguridad y Acceso HTTPS:** Servidor web integrado con soporte TLS/HTTPS y redirección automática en tiempo real.
* **Interfaz Visual Intuitiva:** Dashboard con estadísticas de estado (Online, Wazuh, Solo Nmap, Offline), historial por segmento y exportación a Excel.

---

## 🛠️ Despliegue con Docker Compose

```bash
docker compose build
docker compose up -d
```

La plataforma estará disponible en:
* **HTTPS:** `https://<IP_SERVIDOR>:5004/`

---

## ⚙️ Estructura del Proyecto

```
.
├── app.py                # Backend y servidor web (HTTPS + Dual Protocol)
├── templates/
│   ├── index.html        # Panel principal NetSync
│   └── login.html        # Pantalla de autenticación
├── Dockerfile            # Imagen base Python con Nmap y OpenSSL
├── docker-compose.yml    # Orquestación con PostgreSQL
├── netsync.service       # Unidad de servicio systemd
└── README.md
```
