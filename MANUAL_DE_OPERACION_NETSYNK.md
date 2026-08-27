# Manual de Operación y Guía Técnica: Plataforma NetSync (Gestión y Sincronización de Inventario CMDB)

**Versión del Documento:** 2.5  
**Fecha de Actualización:** Agosto 2026  
**Sistema:** NetSync CMDB Auto-Discovery & Synchronization Platform  
**Cumplimiento Normativo:** ISO/IEC 27001:2022 (Control A.8.1) / NIST SP 800-53 (CM-8)  
**Audiencia:** Operadores de Infraestructura TI, Administradores de Redes, Analistas SOC/CSI y Auditores  

---

## 📋 Índice de Contenidos

1. [Visión General y Arquitectura de la Solución](#1-visión-general-y-arquitectura-de-la-solución)
2. [Datos de Infraestructura y Despliegue en Producción](#2-datos-de-infraestructura-y-despliegue-en-producción)
3. [Fuentes de Datos y Motor de Fusión Multifuente](#3-fuentes-de-datos-y-motor-de-fusión-multifuente)
4. [Módulos y Funcionalidades del Panel Web (HTTPS :5004)](#4-módulos-y-funcionalidades-del-panel-web-https-5004)
5. [Motor de Sincronización hacia iTop CMDB](#5-motor-de-sincronización-hacia-itop-cmdb)
6. [Manejo de Redes L3 Enrutadas y MACs Sintéticas Deterministas](#6-manejo-de-redes-l3-enrutadas-y-macs-sintéticas-deterministas)
7. [Guía Operativa Paso a Paso (Procedimientos Frecuentes)](#7-guía-operativa-paso-a-paso-procedimientos-frecuentes)
8. [Mantenimiento, Docker y Diagnóstico por Consola](#8-mantenimiento-docker-y-diagnóstico-por-consola)

---

## 1. Visión General y Arquitectura de la Solución

**NetSync** es una plataforma integral de descubrimiento continuo y sincronización de activos de infraestructura TI. Su objetivo principal es mantener un inventario unificado, fidedigno y en tiempo real dentro de la **CMDB corporativa (iTop)**, combinando múltiples fuentes de telemetría y escaneo activo/pasivo.

```mermaid
flowchart TD
    subgraph Fuentes ["Fuentes de Telemetría y Descubrimiento"]
        WAZUH["Wazuh EDR/SIEM\n(API REST :55000)\n- Hardware, CPU, RAM\n- SO, Software instalado\n- Interfaces de Red / MAC"]
        FORTI["FortiGate DHCP Leases\n(API REST / SSH)\n- Concesiones IP-MAC en vivo"]
        NMAP["Motor Nmap Local\n- Barrido ARP/ICMP/TCP\n- Detección de Shadow IT"]
        RADIUS["Zentyal RADIUS 802.1X\n- Mapeo MAC ➔ Usuario"]
    end

    subgraph Core ["Motor Central NetSync (app.py)"]
        FUSION["Motor de Fusión Multifuente\n(Llave Maestra: MAC Address)"]
        SYNTH["Generador MAC Sintética\n(Para redes L3 sin ARP)"]
        DB[(SQLite / PostgreSQL\n'sync_inventario.db')]
        WEB["Panel Web de Gestión\n(HTTPS :5004)"]
    end

    subgraph Destino ["Repositorio Corporativo CMDB"]
        ITOP["iTop CMDB (REST/JSON API)\n- CI: Server / PC / VirtualMachine\n- CI: IPInterface / NetworkDevice\n- CI: SoftwareInstance / OS"]
    end

    WAZUH --> FUSION
    FORTI --> FUSION
    NMAP --> FUSION
    RADIUS --> FUSION
    FUSION <--> DB
    FUSION --> SYNTH
    WEB <--> DB
    FUSION --"REST API v1.3"--> ITOP
```

---

## 2. Datos de Infraestructura y Despliegue en Producción

| Parámetro | Valor de Producción |
| :--- | :--- |
| **Servidor Host** | Servidor de Seguridad y Gestión TI |
| **URL de Acceso Seguro** | **`https://<IP_SERVIDOR>:5004/`** |
| **Protocolo** | HTTPS (Cifrado TLS con redirección automática desde HTTP) |
| **Contenedor / Servicio** | `netsync` / `netsync.service` |
| **Base de Datos Local** | `sync_inventario.db` y `config.db` |
| **Destino CMDB** | Servidor iTop Corporativo (`https://itop.internal.mquest.cl/webservices/rest.php`) |
| **Repositorio GitHub** | `git@github.com:cplazaibarra/netsynk.git` |

---

## 3. Fuentes de Datos y Motor de Fusión Multifuente

NetSync recolecta y correlaciona datos de cuatro fuentes complementarias:

1. **Wazuh EDR (Endpoint Telemetry):**
   * Extrae número de serie, marca, modelo, procesador, memoria RAM, versión de kernel/SO, software y tarjetas de red físicas.
2. **FortiGate DHCP Snooping:**
   * Registra las asociaciones IP $\leftrightarrow$ MAC activas en los switches y firewalls de acceso.
3. **Escaneo de Red Nmap (Active Discovery):**
   * Realiza barridos programados sobre los segmentos `192.168.1.0/24`, `192.168.2.0/24`, `10.0.0.0/16`, etc., identificando equipos sin agente Wazuh instalado (**Shadow IT**).
4. **Zentyal RADIUS (User-to-Device Binding):**
   * Asocia la dirección MAC del dispositivo con la cuenta corporativa autenticada por 802.1X.

---

## 4. Módulos y Funcionalidades del Panel Web (HTTPS :5004)

1. **Dashboard de Estado de Activos:**
   * **Online (Wazuh Activo):** Dispositivos con agente reportando en tiempo real.
   * **Solo Nmap (Sin Agente):** Equipos descubiertos por escaneo de red que requieren instalación de EDR.
   * **Inactivos / Offline:** Equipos desconectados temporalmente.
2. **Módulo de Segmentos y Escaneo:**
   * Definición de rangos CIDR por sede o VLAN.
   * Botón de escaneo inmediato a demanda.
3. **Módulo de Sincronización iTop CMDB:**
   * Mapeo de campos a Clases iTop (`Server`, `PC`, `VirtualMachine`, `IPInterface`).
   * Forzado manual y programación automática de sincronización.
4. **Módulo de Reportes y Exportación:**
   * Exportación completa a formato Excel (`.xlsx`) y CSV con filtros por criticidad, sede y sistema operativo.

---

## 5. Motor de Sincronización hacia iTop CMDB

La integración con iTop se realiza vía **REST API v1.3**:
* **Llave Primaria de Identidad:** Dirección MAC de la tarjeta de red principal.
* **Creación / Actualización:**
  1. Si el CI no existe en iTop, se crea con su organización, estado en producción (`production`), marca, modelo y SO.
  2. Si el CI ya existe, actualiza su dirección IP activa, memoria RAM, CPU y fecha de último contacto.
  3. Vincula las interfaces de red (`IPInterface`) y software instalado.

---

## 6. Manejo de Redes L3 Enrutadas y MACs Sintéticas Deterministas

En escenarios de redes enrutadas (Layer 3) donde el barrido Nmap no puede resolver la MAC por ARP local:
* NetSync genera una **MAC Sintética Determinista** basada en el hash MD5 de la IP fija y el hostname del equipo:
  $$\text{MAC}_{\text{synth}} = \text{02:XX:XX:XX:XX:XX}$$
* Esto previene colisiones y duplicación de CIs en iTop, permitiendo sincronizar dispositivos remotos de forma consistente.

---

## 7. Guía Operativa Paso a Paso (Procedimientos Frecuentes)

### 7.1. Ejecutar Escaneo y Sincronización Manual
1. Ingrese a `https://<IP_SERVIDOR>:5004/`.
2. En la barra superior, haga clic en **🚀 Escanear y Sincronizar Ahora**.
3. Observe el indicador de progreso en vivo.
4. Al finalizar, revise el resumen de CIs insertados y actualizados.

### 7.2. Exportar Inventario a Excel
1. Diríjase a la pestaña **Inventario General**.
2. Aplique los filtros deseados (por Subred, Estado o Tipo de Dispositivo).
3. Haga clic en **📥 Exportar Excel**.

---

## 8. Mantenimiento, Docker y Diagnóstico por Consola

```bash
# Ver estado del contenedor NetSync
docker ps | grep netsync

# Ver logs en vivo
docker logs -f netsync

# Reiniciar el servicio
docker compose restart netsync

# Reconstruir la imagen
docker compose build --no-cache
docker compose up -d
```

---

*Manual elaborado y certificado para la infraestructura corporativa MQuest Technologies.*
