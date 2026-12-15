# SentinelFlow

**Monitorización de red y detección de comportamientos anómalos para Linux.**

Proyecto de **Julio Romero** · [Licencia MIT](LICENSE) · Versión preliminar 0.9

SentinelFlow reúne registros de red de **Zeek** y **Suricata**, los envía a **Elasticsearch** mediante **Filebeat** y analiza la actividad de cada equipo con un modelo de aprendizaje automático. Las detecciones y sus principales indicadores se muestran en un dashboard de **Kibana**.

```text
 Tráfico de red
       │
  Zeek + Suricata
       │
    Filebeat ────────────────► Elasticsearch ─────► Kibana
                                    │                  ▲
                        ventanas y características     │
                                    │                  │
                           modelo por equipo ──► detecciones
```

## ¿Para qué sirve?

- Reunir y consultar telemetría de conexiones, DNS y eventos de Suricata.
- Calcular características de actividad por equipo y ventana temporal.
- Entrenar un modelo de referencia y señalar ventanas cuyo comportamiento difiere de él.
- Examinar la puntuación y los indicadores que más contribuyeron a cada detección.
- Filtrar los resultados por equipo, severidad, característica y dirección en Kibana.

Una anomalía **no es necesariamente un ataque**. La calidad del resultado depende de la visibilidad de la red, los datos de entrenamiento y la evaluación del modelo.

## Estado de esta versión

La v0.9 es una **versión de portfolio para Linux**. Se ha probado el flujo de detección y el instalador de la aplicación en Kali Linux con datos históricos. Elasticsearch y Kibana de referencia utilizan la versión 9.5.4. Debian y Ubuntu son objetivos previstos, pero todavía no se ha validado una instalación limpia en ellos.

El modelo de desarrollo se entrenó con **ocho ventanas** y no está validado para producción. Los datos de tráfico, modelos entrenados, contraseñas y certificados locales no se distribuyen con el proyecto. Cada instalación necesita sus propios datos, credenciales y evaluación.

## Requisitos

| Componente | Necesidad |
| --- | --- |
| Sistema | Linux, Bash y Python 3 con soporte para `venv` y pip |
| Dependencias Python | Acceso a una fuente de paquetes para crear el entorno aislado |
| Elastic Stack | Docker y Docker Compose para el despliegue de referencia; Elasticsearch y Kibana 9.5.4 |
| Sensores | Zeek, Suricata y Filebeat instalados y configurados en el host Linux |
| Red | Una interfaz que reciba el tráfico autorizado que se desea analizar |
| Seguridad | Certificados, almacenes de credenciales y cuentas de Elasticsearch propios |

El instalador incluido **instala la aplicación y sus dependencias Python**. La preparación de Docker, Elastic, sensores, certificados y cuentas es manual. El archivo Compose no arrancará en una máquina nueva hasta que se preparen sus certificados y almacén de Kibana. Consulta la [guía de sensores](docs/sensors.md), las [notas de PKI](pki/README.md) y la [lista de despliegue](docs/deployment-checklist.md).

## Instalación de la aplicación

Clona el repositorio y ejecuta el instalador desde su raíz:

```bash
git clone https://github.com/RyoCAS44/SentinelFlow.git
cd SentinelFlow
mkdir -p "$HOME/.local/opt"
bash install.sh --prefix "$HOME/.local/opt/sentinelflow"
```

El directorio de instalación debe ser nuevo. El comando resultante queda en:

```text
~/.local/opt/sentinelflow/bin/sentinelflow
```

`ml/requirements.txt` contiene las dependencias directas sin fijar versiones. Para reproducir la combinación probada en **Kali x86_64 con Python 3.14**, puedes utilizar en su lugar este comando en una instalación nueva:

```bash
bash install.sh --prefix "$HOME/.local/opt/sentinelflow" \
  --requirements "$PWD/ml/requirements-kali-python314.txt"
```

Ejecuta solo uno de los dos comandos de instalación. El perfil fijado no incluye hashes y su compatibilidad con otras distribuciones o versiones de Python no está verificada.

## Configuración y primer uso

Una vez configurados Elasticsearch, Kibana y los sensores, identifica la interfaz y crea la configuración local. Sustituye la red, la interfaz y la ruta de la CA por las tuyas:

```bash
SF="$HOME/.local/opt/sentinelflow/bin/sentinelflow"
"$SF" interfaces

"$SF" --config "$HOME/sentinelflow.json" init-config \
  --network 192.168.1.0/24 \
  --capture-interface eth0 \
  --elasticsearch-ca /ruta/a/root-ca.cert.pem

"$SF" --config "$HOME/sentinelflow.json" check-install
"$SF" --config "$HOME/sentinelflow.json" status
```

La configuración registra la interfaz, pero no configura los sensores. Antes de entrenar, instala la plantilla de alertas y verifica que llegan eventos. La **[guía paso a paso](docs/guia-uso.md)** explica estos pasos y ofrece una ejecución completa con `baseline`, `prepare`, `train` y `detect`.

## Dashboard

Importa [sentinelflow-dashboard.ndjson](dashboards/sentinelflow-dashboard.ndjson) desde **Kibana → Stack Management → Saved Objects → Import**. El dashboard utiliza la vista de datos `sentinelflow-alerts-20*` y el campo temporal `@timestamp`. Ajusta el rango de fechas a tus detecciones.

La exportación se realizó con Kibana 9.5.4; todavía falta probar la importación en una instalación limpia. Consulta las [instrucciones del dashboard](dashboards/README.md).

## Pruebas

Desde la raíz del repositorio:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r ml/requirements.txt
python -m unittest discover -s tests -v
```

Las pruebas cubren, entre otros aspectos, características, preparación, explicaciones, scoring e indexación. Consulta el [estado y las tareas de despliegue](docs/deployment-checklist.md) antes de utilizarlo en otra red.

## Seguridad y alcance

Monitoriza únicamente redes y equipos para los que tengas autorización. Usa cuentas con los permisos necesarios, conserva las credenciales fuera del repositorio y verifica TLS con la CA de tu instalación.

La instalación de sensores, certificados y servicios, la retención de datos y la evaluación de detección aún requieren trabajo manual. Esta versión no ofrece monitorización automática lista para producción.

## Licencia

[MIT](LICENSE) © 2026 Julio Romero.
