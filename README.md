# Hestia

Actualizador de contenedores Docker independientes y proyectos Compose, con comprobación de salud y
recuperación del contenedor anterior. Compatible con Docker Hub y GHCR mediante
las credenciales de Docker del usuario que ejecuta el servicio.


## Interfaz web

Hestia incluye un panel en **http://127.0.0.1:8092**, con temas cálidos claro y
oscuro y documentación integrada en `/docs.html`. Comparte proceso, estado y
bloqueo con el monitor. No es necesario instalar otro servicio web.

Desde el panel se pueden registrar, modificar y quitar proyectos, leer los
servicios de un Compose existente, comprobar imágenes, confirmar una actualización,
pausar la automatización global o por proyecto, ajustar tiempos, consultar los
últimos 100 eventos y reintentar o recuperar operaciones. Quitar un registro no
borra sus contenedores. Los cambios de configuración crean respaldos fechados.

Los proyectos nuevos se registran pausados. Se permite comenzar con una
configuración vacía: `{"automatic": false, "containers": [], "compose_projects": []}`.
La interfaz no crea aplicaciones ni modifica el contenido de Compose: administra
qué despliegues existentes sigue Hestia. Las migraciones de bases siguen siendo
un paso separado; la documentación explica cómo cambiar la compatibilidad.

### Actualizar la instalación existente

Una vez publicados estos cambios, ejecutá en Ubuntu:

```bash
cd /home/server2/Hestia
git pull --ff-only
.venv/bin/python -m pip install -r requirements.txt
sudo systemctl restart hestia
sudo systemctl status hestia --no-pager
curl --fail http://127.0.0.1:8092/healthz
```

Se conserva `hestia.json` y `.hestia/`. No reemplaces esos archivos por ejemplos.
Para acceder dentro de la VPN, comprobá primero `tailscale serve status` y usá un
puerto HTTPS libre; por ejemplo, **solo si 8444 está libre**:

```bash
sudo tailscale serve --bg --https=8444 http://127.0.0.1:8092
tailscale serve status
```

Abrí la URL que informa Tailscale. No resetees Serve: puede estar publicando el
presupuestador. El acceso se controla con las políticas del tailnet; la web no
tiene contraseña propia. No se debe publicar mediante Funnel ni en Internet.
Quien tiene acceso puede gestionar Docker con los permisos del monitor.

`HESTIA_WEB_PORT=0` desactiva la web. Por defecto solo escucha en loopback.
`--web-host 0.0.0.0` se reserva para contenedores con publicación local del puerto.

### Imagen Docker y prueba local

El Dockerfile contiene la misma aplicación y el CLI de Docker Compose. Construcción:

```bash
docker build -t hestia-ui:local .
```

El contenedor necesita `/data/hestia.json`, escritura en `/data/state` y acceso al
socket Docker. Publicá el puerto con `-p 127.0.0.1:8092:8092`. Para gestionar
Compose, montá sus directorios con las mismas rutas absolutas que usa el host;
sus archivos deben ser accesibles y su `.env` escribible. Para registros privados
montá la configuración Docker del usuario y configurá `DOCKER_CONFIG`; los
credential helpers externos también deben estar disponibles. No incluyas secretos
en la imagen. En Ubuntu se mantiene la instalación systemd descrita arriba.

No ejecutes dos monitores sobre los mismos proyectos con directorios de estado
distintos: el bloqueo protege un directorio de estado, no todo el daemon Docker.
La vista local de inspección utiliza configuración separada, automatización pausada
y un contenedor desechable llamado `hestia-ui-sample`.

### Pruebas

```bash
python -m unittest discover -v
# Integración optativa: crea y elimina únicamente sus fixtures Docker.
HESTIA_DOCKER_TESTS=1 python -m unittest test_docker_integration test_compose_integration -v
```

La API HTTP protege escrituras con token por proceso, comprobación de origen,
validación de Host y revisión de configuración. Las acciones largas quedan en
cola y el navegador consulta su resultado. No se envían variables de entorno,
credenciales del registro ni logs de las aplicaciones al navegador.

## Qué cambia respecto del monitor anterior

- Solo actualiza los contenedores enumerados en `hestia.json`; no recorre todos
  los servicios del servidor. Es necesario crear esa configuración al migrar.
- Sigue la referencia `image` configurada o, si se omite, `Config.Image` del
  contenedor. No elige una etiqueta arbitraria de la imagen descargada.
- Descarga antes de detener el servicio y crea el reemplazo con el ID exacto
  descargado. Conserva puertos e IP de escucha, política de reinicio, límites,
  opciones de seguridad, variables personalizadas y volúmenes existentes.
- Los valores heredados de la imagen (comando, entrypoint, healthcheck, variables,
  usuario, etc.) siguen los valores de la nueva imagen. Docker no permite distinguir
  una opción explícita que coincide exactamente con el valor heredado: en ese caso
  Hestia la considera heredada.
- Exige que el contenedor actual esté saludable y que el reemplazo tenga un
  `HEALTHCHECK`. Conserva el original hasta que el nuevo esté saludable.
- Si la creación, el arranque o la salud fallan, recupera el contenedor original.
  El ID de la imagen fallida queda registrado para no interrumpir el sitio cada
  minuto intentando instalarla otra vez. Una imagen diferente se prueba normalmente.
- Guarda un registro de la operación en `.hestia/`; si el proceso se interrumpe,
  recupera la operación pendiente antes de iniciar otra. No borres ese directorio.
- No elimina imágenes anteriores ni volúmenes. Registra actividad en stdout/journal.

## Configuración para Zeta Ka

Copiar `hestia.example.json` como `hestia.json`:

```json
{
  "interval": 60,
  "health_timeout": 120,
  "stop_timeout": 20,
  "containers": [
    {
      "name": "zeta-ka-prueba",
      "image": "ghcr.io/simon1494/zeta-ka:latest"
    }
  ]
}
```

Los tiempos se expresan en segundos. `name` es el nombre del contenedor en Docker,
no el dominio público. Aunque el sitio ahora sea `www.zeta-ka.studio`, el contenedor
que se creó en el servidor se llama `zeta-ka-prueba` y publica
`127.0.0.1:8081:8080`. Hestia conserva ese puerto; Nginx y Cloudflare no necesitan cambios.

La referencia explícita a `:latest` permite seguirla aunque el contenedor actual
se haya creado con `:0.1.0`. Si ambas referencias apuntan a la misma imagen,
no se reinicia nada. Al aparecer una imagen nueva, el contenedor se recrea.
No hace falta reemplazarlo manualmente para cambiar de etiqueta.

El workflow de Zeta Ka publica imágenes al crear tags `v*`, por ejemplo `v0.1.1`;
actualiza la etiqueta de esa versión y `latest`. Un commit sin tag no publica imagen.
Publicar `latest` con este monitor activo implica desplegar esa imagen.

## Instalación en el servidor

Los comandos suponen usuario `server2`, repositorio en `/home/server2/Hestia`,
Docker funcionando sin `sudo` y acceso de lectura a la imagen en GHCR.
Primero deben estar publicados los cambios de este repositorio; un `git clone`
no trae modificaciones que todavía estén solamente en el workspace local.

```bash
sudo apt-get update
sudo apt-get install -y git python3-venv

# Si todavía no existe la copia en el servidor:
git clone https://github.com/simon1494/Hestia.git /home/server2/Hestia
cd /home/server2/Hestia

# Si ya existía, entrar a esa carpeta y actualizarla con git pull --ff-only.
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
cp -n hestia.example.json hestia.json
```

### Credenciales de GHCR y Docker Snap

El SDK usa la configuración de Docker del usuario del servicio, no las credenciales
de `root`. En instalaciones Snap, el login puede estar en
`~/snap/docker/current/.docker` en lugar de `~/.docker`.
Seleccioná el directorio existente sin copiar ni mostrar el token:

```bash
cd /home/server2/Hestia
if [ -z "${DOCKER_CONFIG:-}" ]; then
  if [ -f "$HOME/snap/docker/current/.docker/config.json" ]; then
    export DOCKER_CONFIG="$HOME/snap/docker/current/.docker"
  else
    export DOCKER_CONFIG="$HOME/.docker"
  fi
fi
printf 'DOCKER_CONFIG=%s\n' "$DOCKER_CONFIG" > .env
chmod 600 .env

.venv/bin/python monitor.py --once --dry-run
```

`--dry-run` descarga y valida la imagen disponible, pero no detiene ni reemplaza
contenedores. Si la imagen es privada y aparece `unauthorized`, verificá que ese
directorio corresponda al login de `server2` en GHCR. Si hace falta renovar el login,
usá `docker login ghcr.io -u simon1494` en la terminal del servidor con el token
`read:packages` como contraseña. No guardes tokens en este repositorio.

Para aplicar una única comprobación/actualización y luego activar el servicio:

```bash
.venv/bin/python monitor.py --once
curl -fsS http://127.0.0.1:8081/healthz

sudo install -m 644 service.template /etc/systemd/system/hestia.service
sudo systemctl daemon-reload
sudo systemctl enable --now hestia.service
sudo systemctl status hestia.service --no-pager
```

Si ya existía una versión del servicio, detenela antes de ejecutar el nuevo monitor
y sustituir su unidad. Adaptá las rutas de `service.template` si usás otra carpeta.
El servicio no depende de una unidad `docker.service`, por lo que también funciona
con Docker instalado mediante Snap. Si Docker aún no está disponible al arrancar,
systemd reintenta ejecutar Hestia.

## Operación y recuperación

```bash
# Ver actividad y errores:
journalctl -u hestia.service -f

# Pausar actualizaciones (la web sigue funcionando):
sudo systemctl stop hestia.service

# Reintentar expresamente una imagen que falló, sin otro monitor activo:
cd /home/server2/Hestia
set -a
. ./.env
set +a
.venv/bin/python monitor.py --once --retry-failed
sudo systemctl start hestia.service
```

Un bloqueo de archivo impide dos monitores con el mismo `--state-dir`. Todas las
instancias que administren los mismos contenedores deben compartir ese directorio.
No ejecutes otro actualizador sobre los mismos contenedores.

La sustitución implica una interrupción breve mientras se detiene y arranca el
servicio. No es un despliegue sin cortes. Si se interrumpe una operación, Hestia
prioriza recuperar el contenedor anterior al volver a iniciarse. Si Docker no está
disponible o la recuperación falla, conserva el registro y deja el error en el journal
para reintentar al reiniciar; no continúa reemplazando otros contenedores.

La recuperación restaura el contenedor, no revierte cambios que la aplicación haya
hecho en datos de volúmenes. Está pensado inicialmente para aplicaciones como esta
web estática. La modalidad de contenedores independientes rechaza Compose/Swarm, redes personalizadas o compartidas,
`--rm`, enlaces y dependencias `volumes-from` se rechazan antes de detener nada;
deben desplegarse mediante su orquestador. Se admiten redes `bridge`, `host` y `none`.

## Pruebas

```bash
python -m unittest test_monitor -v
```

Las pruebas de integración requieren Docker y la imagen local de Zeta Ka
`zeta-ka:local`. Crean recursos temporales con un prefijo único, verifican una
actualización correcta, una imagen insalubre, un fallo de arranque y una interrupción
del proceso; después limpian exclusivamente esos recursos. No consultan GHCR ni
actualizan la web existente.

```bash
HESTIA_DOCKER_TESTS=1 python -m unittest test_docker_integration -v
```

En PowerShell:

```powershell
$env:HESTIA_DOCKER_TESTS = '1'
python -m unittest test_docker_integration -v
```

Referencias: [autenticación del SDK](https://docs.docker.com/reference/api/engine/sdk/examples/),
[Docker SDK](https://docker-py.readthedocs.io/en/stable/api.html),
[políticas de reinicio](https://docs.docker.com/engine/containers/start-containers-automatically/).


## Presupuestador con Docker Compose

Registrar el despliegue existente agrega `compose_projects` a `hestia.json`, conserva
los contenedores independientes (incluido Zeta Ka), el intervalo configurado y crea
un respaldo del archivo. No modifica puertos, credenciales ni datos de MySQL.
Requiere Docker Compose v2 y que backend y frontend ya estén saludables.

Para actualizar una instalación existente de Hestia en Ubuntu:

```bash
(
  set -e
  cd ~/Hestia
  sudo systemctl stop hestia
  trap 'sudo systemctl start hestia' EXIT
  git pull --ff-only
  .venv/bin/python configure_presupuestador.py --project-dir "$HOME/presupuestador"
  if [ -f .env ]; then
    set -a
    . ./.env
    set +a
  fi
  .venv/bin/python monitor.py --once --dry-run
  .venv/bin/python monitor.py --once
)
sudo journalctl -u hestia -n 40 --no-pager
```

La configuración agregada sigue `ghcr.io/simon1494/presupuestador-backend:latest`
y `ghcr.io/simon1494/presupuestador-frontend:latest`, con proyecto
`presupuestador-production`, archivo `compose.production.yaml` y `.env.production`.
El despliegue mantiene etiquetas numéricas mediante `PRESUPUESTADOR_VERSION`.
No hace falta volver a importar SQLite ni reemplazar la configuración de Serve.
El servicio usa las credenciales Docker existentes; deben permitir leer ambas imágenes.

Hestia descarga ambos canales y exige la misma versión y commit en sus etiquetas
OCI. También verifica las etiquetas numéricas correspondientes. Si observa una
publicación incompleta, espera sin detener contenedores. Las versiones antiguas
no sustituyen una versión más reciente. Una modificación de frontend puede
publicarse con una versión nueva de toda la aplicación, conservando el código
del backend y etiquetando ambas imágenes con la misma entrega.

Antes de actualizar, comprueba el esquema compatible mediante la etiqueta
`io.hestia.compatibility`. La instalación inicial del presupuestador usa
`presupuestador-schema-0006`. Una nueva revisión Alembic bloquea la actualización
automática hasta respaldar la base, revisar/aplicar la migración y ajustar esta
compatibilidad manualmente. Una etiqueta compatible presupone cambios de datos
compatibles hacia atrás: Hestia no puede detectar modificaciones destructivas
hechas por el código de la aplicación.

La operación usa Compose con IDs de imagen exactos, espera la salud de todos los
servicios administrados y guarda la versión nueva en `.env.production` al finalizar.
Si falla, intenta recrear ambos con sus imágenes anteriores. Si Hestia se interrumpe,
el registro en `.hestia` permite recuperar la operación al reiniciar. Una entrega
fallida queda bloqueada hasta una nueva imagen o `--retry-failed`. Si también falla
la recuperación, conserva el registro y requiere resolver el error antes de continuar.
La recuperación de imágenes **no restaura la base de datos**.

Se admite un contenedor por servicio, con healthcheck explícito en Compose y sin
volúmenes anónimos ni perfiles. Los servicios de herramientas/migración no se ejecutan.
Las dependencias ajenas a los servicios administrados tampoco se recrean. El archivo
Compose y su `.env` son la configuración de referencia: cambios manuales hechos
solo en un contenedor no se conservan. No editar estos archivos ni ejecutar otro
despliegue mientras Hestia actualiza; si detecta cambios, detiene la recuperación
para revisión. Configuraciones adicionales mediante includes/extends o archivos
de entorno secundarios deben revisarse manualmente; no forman parte de esa detección.

Pruebas unitarias y pruebas Docker de Compose (recursos temporales aislados):

```bash
python -m unittest test_monitor test_compose test_configuration -v
HESTIA_DOCKER_TESTS=1 python -m unittest test_compose_integration -v
```

La integración usa como base la imagen local `presupuestador-frontend:latest`;
`HESTIA_COMPOSE_TEST_IMAGE` permite elegir otra imagen compatible con shell.
Comprueba actualización, rollback y recuperación tras interrupción, incluyendo
persistencia de volúmenes, puertos, variables y política de reinicio.


## Cola de operaciones y notas de versión

La interfaz admite hasta 32 operaciones pendientes mientras el monitor está ocupado.
Se ejecutan secuencialmente antes del siguiente ciclo automático. Cada solicitud tiene
ID, estado y resultado propios; las pendientes pueden cancelarse. Una configuración
editada desde una revisión antigua falla sin sobrescribir cambios ajenos. Una
actualización pendiente se vuelve a validar antes de ejecutarla. No se interrumpe
una operación activa ni se ejecutan dos actualizadores a la vez.

La cola y los últimos 128 resultados son locales al proceso: se descartan al reiniciar.
Las configuraciones aplicadas, sus respaldos y el journal de recuperación siguen en disco.
La UI muestra las operaciones fallidas incluso después de cerrar el formulario.

API: `GET /api/jobs/{id}`, `POST /api/jobs/{id}/cancel` (JSON `{}` y token de sesión),
`GET /api/releases?project={id}&version={version}`. La respuesta a enviar acciones
sigue siendo HTTP 202: aceptación no equivale a ejecución exitosa.

**Ver cambios** consulta la Release GitHub `vMAJOR.MINOR.PATCH` según las etiquetas
OCI `org.opencontainers.image.source` y `org.opencontainers.image.version` de las imágenes.
Las notas son texto seguro, con caché de cinco minutos; los fallos se cachean un minuto.
La consulta no toma el bloqueo del monitor y nunca condiciona las actualizaciones Docker.

### Acceso a Releases de repositorios privados (opcional)

Creá un token fine-grained con acceso solo a los repositorios administrados y permiso
**Contents: Read**. No necesita permisos de escritura ni de administración.
El token usado para descargar imágenes con `read:packages` no necesariamente sirve.

En el servidor, guardalo sin imprimirlo ni incluirlo en `hestia.json`:

```bash
mkdir -p "$HOME/.config"
touch "$HOME/.config/hestia-github-token"
chmod 600 "$HOME/.config/hestia-github-token"
nano "$HOME/.config/hestia-github-token"
sudo systemctl edit hestia
```

En el override (ajustá la ruta al usuario del servicio):

```ini
[Service]
Environment="HESTIA_GITHUB_TOKEN_FILE=/home/server2/.config/hestia-github-token"
```

Luego `sudo systemctl daemon-reload && sudo systemctl restart hestia`.
El usuario del servicio debe poder leer el archivo. En Docker, montalo como archivo
de solo lectura y configurá `HESTIA_GITHUB_TOKEN_FILE` con su ruta dentro del contenedor.
También se admite `HESTIA_GITHUB_TOKEN`; nunca se devuelve el secreto en la API.
Sin token, el resto de Hestia funciona normalmente; los repositorios públicos se consultan
sin autenticación. El detalle de uso está también en Documentación dentro del panel.
