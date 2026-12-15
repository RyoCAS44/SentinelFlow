# Guía de instalación y uso

Esta guía describe el flujo de la versión preliminar de SentinelFlow para Linux. Los valores de red, fechas y rutas son **ejemplos**: sustitúyelos por los de tu instalación. Necesitas permiso para monitorizar el tráfico elegido.

## 1. Preparar el entorno

Instala Docker y Docker Compose, Zeek, Suricata y Filebeat siguiendo los procedimientos de tu distribución y de cada proveedor. El despliegue de referencia se probó en Kali; una instalación limpia en Debian o Ubuntu está pendiente de validación.

Configura Zeek y Suricata para observar la interfaz elegida y Filebeat para leer sus registros. La [guía de sensores](sensors.md) muestra las rutas de referencia. Una interfaz activa no garantiza que reciba tráfico de otros dispositivos: en una red conmutada puede ser necesario un puerto espejo o un TAP.

El proyecto incluye `docker/compose.yaml` para Elasticsearch y Kibana 9.5.4. Antes de iniciarlo debes proporcionar los certificados y el almacén de Kibana indicados en sus volúmenes, además de configurar las credenciales de los servicios. **El repositorio no genera todavía esa PKI ni configura las cuentas automáticamente.** Revisa las [notas de PKI](../pki/README.md) y la [documentación de Elastic para Kibana con Docker](https://www.elastic.co/docs/deploy-manage/deploy/self-managed/install-kibana-with-docker). Mantén las claves privadas y las contraseñas fuera del repositorio.

Con los archivos locales preparados, el Compose de referencia se inicia desde la raíz del repositorio con:

```bash
docker compose -f docker/compose.yaml up -d
```

No copies certificados de otra instalación. El certificado de Elasticsearch debe ser válido para el nombre utilizado por cada cliente, y el de Kibana para el nombre utilizado por el navegador. Configura Filebeat con la CA y una cuenta adecuada, y verifica que sus módulos e ingest pipelines estén activos. Estas tareas aún no están automatizadas.

## 2. Instalar la aplicación

```bash
git clone https://github.com/RyoCAS44/SentinelFlow.git
cd SentinelFlow
mkdir -p "$HOME/.local/opt"
bash install.sh --prefix "$HOME/.local/opt/sentinelflow"
SF="$HOME/.local/opt/sentinelflow/bin/sentinelflow"
```

El instalador crea un entorno Python aislado en un directorio nuevo. No sustituye una instalación previa ni instala sensores, Docker, certificados o servicios. Si falla, revisa el directorio parcial que indique antes de decidir cómo retirarlo.

## 3. Crear la configuración

Lista las interfaces y elige una que hayas verificado. Sustituye `eth0`, la red y la ruta de la CA:

```bash
"$SF" interfaces
"$SF" --config "$HOME/sentinelflow.json" init-config \
  --network 192.168.1.0/24 \
  --capture-interface eth0 \
  --elasticsearch-ca /ruta/a/root-ca.cert.pem

"$SF" --config "$HOME/sentinelflow.json" check-install
"$SF" --config "$HOME/sentinelflow.json" status
```

`init-config` no sobrescribe un archivo existente. La interfaz registrada no modifica la configuración de Zeek ni Suricata. `check-install` revisa requisitos locales, pero no verifica que lleguen eventos; `status` consulta servicios y contenedores, siempre que el usuario tenga permiso.

## 4. Preparar Elasticsearch y comprobar los eventos

Instala la plantilla de alertas una vez, con una cuenta que tenga el privilegio de gestión de plantillas. El script pide la contraseña y verifica la CA; no sustituye una plantilla existente:

```bash
python3 "$HOME/.local/opt/sentinelflow/app/scripts/setup/install_template.py" \
  --username elastic --ca /ruta/a/root-ca.cert.pem
```

Para verificar la ingesta reciente:

```bash
python3 "$HOME/.local/opt/sentinelflow/app/scripts/setup/check_telemetry.py" \
  --username TU_USUARIO --ca /ruta/a/root-ca.cert.pem --minutes 15
```

Este segundo comando cuenta eventos recientes de Zeek y Suricata en `filebeat-*`; no prueba por sí solo que se capture todo el tráfico. La herramienta se ha probado con respuestas simuladas, pero su ejecución contra Elasticsearch en Kali está pendiente de comprobarse. Puedes contrastar en Discover el Data View de Filebeat y el intervalo temporal deseado.

## 5. Crear un baseline y entrenar

Recoge tráfico normal representativo de tu entorno y anota los periodos sin captura. Usa una cuenta con los permisos necesarios para consultar los eventos y escribir las alertas. Este ejemplo usa Bash y pide la contraseña sin mostrarla:

```bash
export SENTINELFLOW_ES_USERNAME=TU_USUARIO
read -r -s -p 'Contraseña de Elasticsearch: ' SENTINELFLOW_ES_PASSWORD
echo
export SENTINELFLOW_ES_PASSWORD

WORK="$HOME/sentinelflow-trabajo"
mkdir -p "$WORK"
HOST_IP=192.168.1.20
START=2026-10-19T14:45:00Z
END=2026-10-20T12:00:00Z

"$SF" --config "$HOME/sentinelflow.json" baseline \
  --start "$START" --end "$END" --host "$HOST_IP" \
  --output-dir "$WORK/baseline"
```

Sustituye las fechas por un intervalo **anterior y distinto** al que quieras evaluar. El comando imprime la ruta de `Training baseline`. Usa esa ruta para preparar las características y entrenar un modelo en un directorio nuevo:

```bash
BASELINE_CSV="$WORK/baseline/processed/baseline-2026-10-19T14_45_00Z--2026-10-20T12_00_00Z.csv"
PREPARED="$WORK/baseline-preparado.csv"
MODEL="$WORK/modelo"

"$SF" --config "$HOME/sentinelflow.json" prepare \
  --input "$BASELINE_CSV" --output "$PREPARED" --host "$HOST_IP"

"$SF" --config "$HOME/sentinelflow.json" train \
  --input "$PREPARED" --output-dir "$MODEL" --host "$HOST_IP"
```

La ruta `BASELINE_CSV` coincide solo con las fechas del ejemplo: copia la ruta que imprimió tu ejecución. Conserva el CSV preparado, pues se utiliza para explicar las detecciones. El código de entrenamiento puede escribir archivos en el directorio elegido; usa uno nuevo para no sobrescribir un modelo anterior.

## 6. Ejecutar una detección

Elige un intervalo posterior, fuera del entrenamiento. El siguiente ejemplo genera archivos de trabajo e indexa las anomalías en Elasticsearch:

```bash
"$SF" --config "$HOME/sentinelflow.json" detect \
  --start 2026-10-24T13:30:00Z --end 2026-10-24T14:25:00Z \
  --host "$HOST_IP" --model-dir "$MODEL" --baseline "$PREPARED" \
  --output-dir "$WORK/deteccion"

unset SENTINELFLOW_ES_USERNAME SENTINELFLOW_ES_PASSWORD
```

Las fechas y el equipo deben corresponder a datos que realmente existan en tu Elasticsearch. Repetir una detección con la misma ventana y versión de modelo evita crear duplicados en el índice mensual; consulta los límites de esta estrategia en [detecciones mensuales](monthly-detections.md). Mantén las credenciales fuera del historial y de archivos compartidos.

## 7. Abrir el dashboard

Abre Kibana usando la dirección HTTPS y el certificado configurados para tu instalación. Importa [el dashboard](../dashboards/sentinelflow-dashboard.ndjson) desde **Stack Management → Saved Objects → Import** y revisa sus posibles conflictos. La exportación se hizo en Kibana 9.5.4 y todavía no se ha probado en una instalación limpia.

Selecciona el intervalo temporal de las detecciones y utiliza los controles para filtrar. Si no aparecen datos, verifica primero el rango de fechas, la vista `sentinelflow-alerts-20*` y que la inferencia haya creado documentos. Los datos históricos del laboratorio no se incluyen en el repositorio.

## Límites conocidos

El modelo de desarrollo con ocho ventanas sirve para comprobar el flujo; no permite afirmar una precisión de detección. Antes de usar el sistema con datos de una red nueva hay que construir un baseline representativo, evaluar actividad controlada y medir falsos positivos. La configuración automática de sensores, PKI y servicios, la política de retención y la validación en instalaciones limpias siguen pendientes.
