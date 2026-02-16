#!/usr/bin/env python3
print("=== ANALIZADOR DE LOGS ===")
print("Por: Enoc Rueda")
print()

# 1. Nombre del archivo
archivo = "logs/firewall.log"
print (f"Archivo a analizar: {archivo}")
print ()

# 2. Contador de variables
contador_drop = 0
contador_allow = 0
ip_block = []
ip_allow = []

# 3. Funcion para extraer IP de una linea
def extraer_ip(linea):
    try:
        partes = linea.split()
        ip_con_puerto = partes[4]
        ip = ip_con_puerto.split(":")[0]
        return ip
    except:
        return "DESCONOCIDA"


# 3. Intenta abrir y leer los logs
try:
    f = open(archivo, "r")
    print ("El archivo ha sido abierto correctamente")
    print ("\n--- ANALIZANDO ---")

    for numero, linea in enumerate(f,1):
        linea_extraida = linea.strip()
        print (f"Linea {numero}: {linea_extraida}...")

        ip_origen = extraer_ip(linea_extraida)

# 4. Condicional para los contadores

        if "DROP" in linea_extraida:
            contador_drop += 1
            ip_block.append(ip_origen)
            print (f"La IP - {ip_origen} esta BLOQUEADA")
        elif "ALLOW" in linea_extraida:
            contador_allow += 1
            ip_allow.append(ip_origen)
            print (f"La IP - {ip_origen} esta PERMITIDA")
        else:
            print ("IP DESCONOCIDA")

    f.close()
    print ("El archivo ha sido cerrado exitosamente")

# 5. Correccion de errores
except FileNotFoundError:
    print (f"El archivo {archivo} NO existe")
    print ("Cree el archivo firewall.log primero")
    exit()

except Exception as e:
    print (f"ERROR: {e}")
    exit()

# 6. Muestra del Analisis
print (f"\n MUESTRA DEL ANALISIS")
print (f"Total de eventos registrados: {contador_drop + contador_allow}")
print (f"Total de eventos DENEGADOS: {contador_drop}")
print (f"Total de eventos PERMITIDOS: {contador_allow}")

# 7. Analisis de IPs BLOQUEADAS
print ("\n Analisis de IPs Bloqueadas")

if len(ip_block) > 0:
    print (f"Se detectaron {len(set(ip_block))} IPs")

    from collections import Counter
    conteo_ips = Counter(ip_block)
    
# 8. Intentos de acceeso de IPs BLOQUEADAS 
    print ("Distribucion de IPs Bloqueadas")
    for ip, count in conteo_ips.items():
        if count > 2:
            print (f"{ip}: {count} intentos, POSIBLE ATAQUE")
        elif count > 1:
            print (f"{ip}: {count} intentos, SOSPECHOSO PERO EN RANGO")
        else:
            print (f"{ip}: {count} intento")

    print ("\n🎯 RECOMENDACIONES DE SEGURIDAD:")
    print ("   1. Bloquear IPs con múltiples intentos en el firewall")
    print ("   2. Investigar origen geográfico de las IPs")
    print ("   3. Revisar logs de sistemas destino por actividad maliciosa")
    print ("   4. Monitorear estas IPs por 48 horas")
else:
    print ("\n No se detecto ninguna IP BLOQUEADA")
    print ("Todo el trafico fluye con normalidad hasta ahora")


# 9. Análisis de tendencias
print (" ANÁLISIS DE TENDENCIAS")
print ("="*60)

if contador_drop > contador_allow:
    print (f"\n ALERTA CRÍTICA: {contador_drop} bloqueos vs {contador_allow} permisos")
    print ("   • Posible ataque en progreso")
    print ("   • Escalar a analista Nivel 2 inmediatamente")
    print ("   • Revisar todos los sistemas internos")
elif contador_drop > 0:
    print (f"\n  ALERTA MODERADA: {contador_drop} bloqueos detectados")
    print ("   • Actividad sospechosa presente")
    print ("   • Monitorear por posibles escaladas")
    print ("   • Actualizar reglas del firewall")
else:
    print (f"\n SITUACIÓN NORMAL: {contador_allow} permisos, 0 bloqueos")
    print ("   • Tráfico limpio detectado")
    print ("   • Continuar monitoreo rutinario")

print ("\n" + "="*60)
print ("🏁 ANÁLISIS COMPLETADO - SOC TIER 1")
print ("="*60)

 
