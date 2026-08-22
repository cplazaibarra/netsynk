#!/usr/bin/env python3
import os
import sys
import json
import sqlite3
import argparse
import urllib.request
import urllib.parse
import ssl

# Desactivar advertencias de certificados auto-firmados
ssl_context = ssl._create_unverified_context()

DB_PATH = "/home/cplaza/.gemini/antigravity/scratch/itop-netsync/config.db"

# Listado de software de interés para evitar llenar la base de datos de iTop
SOFTWARE_WHITELIST = [
    'nginx', 'apache2', 'httpd', 'mysql', 'mariadb', 'postgresql', 
    'zabbix', 'docker', 'openssh', 'wazuh-agent', 'php', 'python', 
    'redis', 'memcached', 'bind9', 'postfix', 'exim4', 'samba', 'git'
]

def load_itop_config():
    """Carga la configuración de conexión de iTop desde la base de datos sqlite de Netsync."""
    if not os.path.exists(DB_PATH):
        print(f"[-] No se encontró la base de datos de configuración en {DB_PATH}")
        sys.exit(1)
        
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute("SELECT key, value FROM settings")
        settings = dict(cursor.fetchall())
        conn.close()
        
        return {
            "url": settings.get("itop_url", "http://localhost:8080/webservices/rest.php"),
            "user": settings.get("itop_user", "admin"),
            "pass": settings.get("itop_password", "admin")
        }
    except Exception as e:
        print(f"[-] Error al leer la base de datos sqlite: {e}")
        sys.exit(1)

def call_itop_api(config, operation, itop_class, fields=None, key_query=None):
    """Realiza una petición HTTP POST a la API REST de iTop."""
    payload = {
        "operation": operation,
        "class": itop_class
    }
    if fields:
        payload["fields"] = fields
    if key_query:
        payload["key"] = key_query
    if operation in ("core/create", "core/update"):
        payload["comment"] = "Wazuh Inventory Import"
        
    data = {
        "version": "1.3",
        "auth_user": config["user"],
        "auth_pwd": config["pass"],
        "json_data": json.dumps(payload)
    }
    
    req_data = urllib.parse.urlencode(data).encode("utf-8")
    req = urllib.request.Request(config["url"], data=req_data, method="POST")
    req.add_header("Content-Type", "application/x-www-form-urlencoded")
    
    try:
        with urllib.request.urlopen(req, timeout=10, context=ssl_context) as response:
            res_body = response.read().decode("utf-8")
            res_json = json.loads(res_body)
            if res_json.get("code") != 0:
                print(f"[-] iTop API Error (code {res_json.get('code')}): {res_json.get('message')}")
                return None
            return res_json
    except Exception as e:
        print(f"[-] Error de conexión con la API de iTop ({config['url']}): {e}")
        return None

def repair_truncated_json(filepath):
    """Carga un archivo JSON de Wazuh y si está truncado (ej. falta la llave de cierre), lo repara."""
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            content = f.read().strip()
            
        if not content.endswith('}'):
            # Detectar si falta la llave de cierre. Si termina con el nombre del agente:
            # E.g.: "nombre_agente": "LibertyAL"
            if '"nombre_agente"' in content:
                content += "\n}"
            else:
                # Truncamiento más severo
                print(f"[!] JSON muy truncado en {os.path.basename(filepath)}. Intentando cerrar arrays y llaves...")
                # Contar llaves y corchetes abiertos
                open_brackets = content.count('[') - content.count(']')
                open_braces = content.count('{') - content.count('}')
                content += "]" * open_brackets
                content += "}" * open_braces
                
        return json.loads(content)
    except json.JSONDecodeError as e:
        print(f"[-] Error al decodificar JSON en {os.path.basename(filepath)}: {e}")
        return None
    except Exception as e:
        print(f"[-] Error al abrir archivo {filepath}: {e}")
        return None

def extract_id(key):
    """Extrae el ID numérico de una llave devuelta por la API de iTop (ej. 'OSFamily::17' -> 17)."""
    if not key:
        return None
    if "::" in str(key):
        return int(str(key).split("::")[1])
    try:
        return int(key)
    except ValueError:
        return key

def get_default_org_id(config):
    """Obtiene la primera organización disponible en iTop para asociar los equipos."""
    res = call_itop_api(config, "core/get", "Organization", key_query="SELECT Organization")
    if res and "objects" in res and res["objects"]:
        return extract_id(list(res["objects"].keys())[0])
    return 1  # Por defecto ID 1

def resolve_os_family_and_version(config, software_list):
    """
    Analiza la lista de software del agente para auto-detectar el OS y la versión.
    Devuelve los IDs de OSFamily y OSVersion correspondientes en iTop como enteros.
    """
    os_family_name = "Red Hat"  # Default fallback
    os_version_name = "8"
    
    # 1. Buscar específicamente paquetes de release primero
    release_pkg = None
    for pkg in software_list:
        name = pkg.get("name", "").lower()
        if name.endswith("-release") or name == "release" or "centos-release" in name or "redhat-release" in name or "almalinux-release" in name:
            release_pkg = pkg
            break
            
    # Si no encontramos un paquete que termine en -release, buscar uno que contenga release en su nombre
    if not release_pkg:
        for pkg in software_list:
            name = pkg.get("name", "").lower()
            if "release" in name and not name.startswith("zabbix") and not name.startswith("epel"):
                release_pkg = pkg
                break
                
    if release_pkg:
        pkg_name = release_pkg.get("name", "").lower()
        pkg_version = release_pkg.get("version", "").lower()
        pkg_vendor = release_pkg.get("vendor", "").lower()
        
        if "almalinux" in pkg_name or "almalinux" in pkg_vendor:
            os_family_name = "Red Hat"
            # Extraer versión limpia. Ej: '8.10-1.el8' -> '8.10'
            os_version_name = pkg_version.split("-")[0] if "-" in pkg_version else pkg_version
        elif "centos" in pkg_name or "centos" in pkg_vendor:
            os_family_name = "Red Hat"
            os_version_name = pkg_version.split("-")[0] if "-" in pkg_version else pkg_version
        elif "redhat" in pkg_name or "red hat" in pkg_vendor or "rhel" in pkg_name:
            os_family_name = "Red Hat"
            os_version_name = pkg_version.split("-")[0] if "-" in pkg_version else pkg_version
        elif "oracle" in pkg_name or "oracle" in pkg_vendor:
            os_family_name = "Oracle Linux"
            os_version_name = pkg_version.split("-")[0] if "-" in pkg_version else pkg_version
        elif "ubuntu" in pkg_name or "ubuntu" in pkg_vendor:
            os_family_name = "Ubuntu"
            os_version_name = pkg_version
        elif "debian" in pkg_name or "debian" in pkg_vendor:
            os_family_name = "Debian"
            os_version_name = pkg_version
            
    # 2. Reconciliar OSFamily en iTop
    family_query = f"SELECT OSFamily WHERE name = '{os_family_name}'"
    res_fam = call_itop_api(config, "core/get", "OSFamily", key_query=family_query)
    
    if res_fam and res_fam.get("objects"):
        os_family_id = extract_id(list(res_fam["objects"].keys())[0])
    else:
        print(f"[*] Creando OSFamily '{os_family_name}' en iTop...")
        res_create_fam = call_itop_api(config, "core/create", "OSFamily", fields={"name": os_family_name})
        if res_create_fam and res_create_fam.get("objects"):
            os_family_id = extract_id(list(res_create_fam["objects"].keys())[0])
        else:
            os_family_id = 17  # Fallback a ID estándar de Red Hat en typology
            
    # 3. Reconciliar OSVersion en iTop
    version_query = f"SELECT OSVersion WHERE name = '{os_version_name}' AND osfamily_id = '{os_family_id}'"
    res_ver = call_itop_api(config, "core/get", "OSVersion", key_query=version_query)
    
    if res_ver and res_ver.get("objects"):
        os_version_id = extract_id(list(res_ver["objects"].keys())[0])
    else:
        print(f"[*] Creando OSVersion '{os_version_name}' para {os_family_name} en iTop...")
        res_create_ver = call_itop_api(config, "core/create", "OSVersion", fields={
            "name": os_version_name,
            "osfamily_id": os_family_id
        })
        if res_create_ver and res_create_ver.get("objects"):
            os_version_id = extract_id(list(res_create_ver["objects"].keys())[0])
        else:
            os_version_id = None
            
    return os_family_id, os_version_id

def sync_software_packages(config, host_id, host_class, software_list, org_id, dry_run):
    """Sincroniza los paquetes de software interesantes de Wazuh en iTop."""
    synced_count = 0
    # Asegurar que el host_id es un entero para usarlo en fields
    try:
        host_id_int = int(host_id)
    except ValueError:
        host_id_int = host_id
        
    for pkg in software_list:
        pkg_name = pkg.get("name", "")
        pkg_version = pkg.get("version", "")
        pkg_vendor = pkg.get("vendor", "").strip() or "Unknown"
        
        # Filtrar por lista de software permitido para evitar spam
        is_interesting = False
        for whitelist_item in SOFTWARE_WHITELIST:
            if whitelist_item in pkg_name.lower():
                is_interesting = True
                break
                
        if not is_interesting:
            continue
            
        print(f"   [+] Detectado software de interés: {pkg_name} ({pkg_version})")
        
        if dry_run:
            synced_count += 1
            continue
            
        # 1. Comprobar si la definición del software existe en iTop
        soft_query = f"SELECT Software WHERE name = '{pkg_name}' AND version = '{pkg_version}'"
        res_soft = call_itop_api(config, "core/get", "Software", key_query=soft_query)
        
        if res_soft and res_soft.get("objects"):
            software_id = extract_id(list(res_soft["objects"].keys())[0])
        else:
            # Crear definición de Software
            res_create_soft = call_itop_api(config, "core/create", "Software", fields={
                "name": pkg_name,
                "version": pkg_version,
                "vendor": pkg_vendor
            })
            if res_create_soft and res_create_soft.get("objects"):
                software_id = extract_id(list(res_create_soft["objects"].keys())[0])
            else:
                print(f"   [-] Falló al crear software {pkg_name} en iTop")
                continue
                
        # 2. Comprobar si existe la instancia de software vinculada al servidor
        inst_query = f"SELECT OtherSoftware WHERE system_id = '{host_id_int}' AND software_id = '{software_id}'"
        res_inst = call_itop_api(config, "core/get", "OtherSoftware", key_query=inst_query)
        
        if res_inst and res_inst.get("objects"):
            # Ya existe el vínculo
            pass
        else:
            # Crear la instancia
            call_itop_api(config, "core/create", "OtherSoftware", fields={
                "system_id": host_id_int,
                "software_id": software_id,
                "org_id": org_id,
                "name": f"{pkg_name} en {host_id_int}"
            })
            synced_count += 1
            
    return synced_count

def process_inventory_file(config, filepath, device_class, sync_software, dry_run):
    """Procesa un archivo individual de inventario JSON de Wazuh y lo sube a iTop."""
    filename = os.path.basename(filepath)
    print(f"\n[*] Procesando archivo: {filename}")
    
    data = repair_truncated_json(filepath)
    if not data:
        print(f"[-] No se pudo parsear el archivo {filename}")
        return
        
    nombre_agente = data.get("nombre_agente")
    id_agente = data.get("id_agente")
    
    if not nombre_agente:
        print(f"[-] El JSON no contiene 'nombre_agente', omitiendo {filename}")
        return
        
    print(f"[+] Agente Wazuh encontrado: {nombre_agente} (ID: {id_agente})")
    
    # 1. Parsear CPU y Memoria RAM
    hardware_list = data.get("hardware", [])
    cpu_desc = ""
    ram_mb = ""
    scan_time = ""
    
    if hardware_list:
        hw = hardware_list[0]
        cpu_info = hw.get("cpu", {})
        ram_info = hw.get("ram", {})
        scan_info = hw.get("scan", {})
        
        cpu_cores = cpu_info.get("cores", 1)
        cpu_mhz = cpu_info.get("mhz", 0)
        cpu_name = cpu_info.get("name", "Desconocido")
        cpu_desc = f"{cpu_name} ({cpu_cores} núcleos, {cpu_mhz} MHz)"
        
        ram_total_kb = ram_info.get("total", 0)
        if ram_total_kb:
            ram_mb = str(ram_total_kb // 1024)
            
        scan_time = scan_info.get("time", "")

    software_list = data.get("software_completo", [])
    
    # 2. Resolver OS Family y Version en iTop
    os_family_id = None
    os_version_id = None
    if software_list:
        try:
            os_family_id, os_version_id = resolve_os_family_and_version(config, software_list)
        except Exception as e:
            print(f"[!] Error al resolver OS: {e}")

    # 3. Obtener organización por defecto
    org_id = get_default_org_id(config)
    
    # 4. Construir campos de iTop
    desc = f"Importado de Wazuh Agent {id_agente}. Último escaneo Wazuh: {scan_time}."
    
    fields = {
        "name": nombre_agente,
        "org_id": org_id,
        "description": desc
    }
    
    if cpu_desc:
        fields["cpu"] = cpu_desc
    if ram_mb:
        fields["ram"] = ram_mb
    if os_family_id:
        fields["osfamily_id"] = os_family_id
    if os_version_id:
        fields["osversion_id"] = os_version_id
        
    print(f"    CPU: {cpu_desc or 'N/D'}")
    print(f"    RAM: {ram_mb + ' MB' if ram_mb else 'N/D'}")
    if os_family_id:
        print(f"    OS Family ID: {os_family_id}")
    if os_version_id:
        print(f"    OS Version ID: {os_version_id}")
    
    # 5. Comprobar si existe el dispositivo en iTop
    device_query = f"SELECT {device_class} WHERE name = '{nombre_agente}'"
    res_dev = call_itop_api(config, "core/get", device_class, key_query=device_query)
    
    host_id = None
    if dry_run:
        print(f"    [DRY-RUN] Dispositivo '{nombre_agente}' (Clase: {device_class}) se crearía/actualizaría en iTop.")
        host_id = "DRY_RUN_ID"
    else:
        if res_dev and res_dev.get("objects"):
            # Actualizar dispositivo existente
            host_id = extract_id(list(res_dev["objects"].keys())[0])
            print(f"    [+] Dispositivo existe en iTop (ID {host_id}), actualizando...")
            call_itop_api(config, "core/update", device_class, fields=fields, key_query=host_id)
        else:
            # Crear nuevo dispositivo
            print(f"    [+] Dispositivo no existe en iTop, creando nuevo {device_class}...")
            res_create = call_itop_api(config, "core/create", device_class, fields=fields)
            if res_create and res_create.get("objects"):
                host_id = extract_id(list(res_create["objects"].keys())[0])
                print(f"    [+] Creado exitosamente en iTop con ID {host_id}")
            else:
                print(f"    [-] Falló la creación del dispositivo en iTop")
                return

    # 6. Sincronizar Software si está habilitado y tenemos el host
    if sync_software and host_id:
        print(f"    [*] Sincronizando paquetes de software interesantes...")
        software_count = sync_software_packages(config, host_id, device_class, software_list, org_id, dry_run)
        print(f"    [+] Sincronizados {software_count} paquetes de software en iTop.")

def main():
    parser = argparse.ArgumentParser(description="Sincronizador de Inventario Wazuh a iTop REST API")
    parser.add_argument("--input-dir", default="/home/cplaza/Downloads", 
                        help="Directorio que contiene archivos JSON de inventario de Wazuh")
    parser.add_argument("--file", help="Archivo JSON individual de inventario a sincronizar")
    parser.add_argument("--device-class", default="Server", choices=["Server", "VirtualMachine", "PC"],
                        help="Clase de iTop en la que se registrarán los dispositivos (default: Server)")
    parser.add_argument("--sync-software", action="store_true", 
                        help="Habilita la sincronización del software interesante en iTop")
    parser.add_argument("--dry-run", action="store_true",
                        help="Modo simulación, no escribe datos en la API de iTop")
    
    args = parser.parse_args()
    
    print("=== Sincronizador de Wazuh a iTop REST API ===")
    
    # 1. Cargar la configuración de conexión de iTop
    config = load_itop_config()
    print(f"[+] Conectando a iTop en: {config['url']} como usuario '{config['user']}'")
    if args.dry_run:
        print("[!] EJECUTANDO EN MODO SIMULACIÓN (DRY-RUN)")
        
    # 2. Identificar archivos a procesar
    files_to_process = []
    if args.file:
        if os.path.exists(args.file):
            files_to_process.append(args.file)
        else:
            print(f"[-] El archivo especificado no existe: {args.file}")
            sys.exit(1)
    else:
        if os.path.exists(args.input_dir):
            for filename in os.listdir(args.input_dir):
                if filename.startswith("inventarios_wazuhagente") and filename.endswith(".txt") or filename.endswith(".json"):
                    files_to_process.append(os.path.join(args.input_dir, filename))
        else:
            print(f"[-] El directorio especificado no existe: {args.input_dir}")
            sys.exit(1)
            
    if not files_to_process:
        print("[-] No se encontraron archivos de inventario JSON para procesar.")
        sys.exit(0)
        
    print(f"[+] Encontrados {len(files_to_process)} archivos para procesar.")
    
    # 3. Procesar los archivos
    for filepath in files_to_process:
        try:
            process_inventory_file(config, filepath, args.device_class, args.sync_software, args.dry_run)
        except Exception as e:
            print(f"[-] Error al procesar archivo {os.path.basename(filepath)}: {e}")
            
    print("\n[+] Sincronización finalizada.")

if __name__ == "__main__":
    main()
