# Code Police Department

Hacking ético para proyectos hechos con agentes de IA. Code Police le enseña a tu agente (Claude Code, Codex u otro) a revisar la seguridad de tu proyecto:
- encuentra vulnerabilidades y malas prácticas;
- las confirma con ataques controlados;
- te entrega un reporte con un plan de correcciones;
- corrige solo lo que tú apruebes y luego vuelve a probar.

**Todo pasa en tu propio computador.** Code Police nunca ataca sistemas reales ni de terceros.

> **Estado:** primera versión, en desarrollo. Está probada sobre todo en macOS y con apps Python (Flask). Es una ayuda para encontrar problemas a tiempo: no reemplaza una auditoría ni una prueba de penetración profesional.

## Para qué sirve

Las apps hechas con agentes de IA se construyen rápido, pero casi nunca pasan por una revisión de seguridad. Code Police le da al agente un procedimiento ordenado y seguro para hacer esa revisión. Le dice:
- qué revisar: el OWASP Top 10 2025, los controles del Anexo A de ISO 27001 y buenas prácticas de código limpio;
- con qué herramientas;
- cómo confirmar cada hallazgo sin poner en riesgo tus datos;
- cómo reportarlo con una gravedad consistente.

Revisa, entre otras cosas:

- **Código:** inyección SQL y de comandos, XSS, control de acceso roto (IDOR, rutas de administración), sesiones y CSRF, subida de archivos, SSRF, criptografía débil.
- **Secretos:** contraseñas y llaves en el código y en el historial de git.
- **Dependencias:** librerías con vulnerabilidades conocidas.
- **Configuración:** modo debug, cabeceras, Docker, CI, archivos sensibles versionados.

## Hacking ético: qué hace y qué nunca hace

Úsalo solo en proyectos tuyos o en proyectos que tengas permiso de revisar (por ejemplo, uno de tu trabajo con autorización). Las reglas no dependen de que el agente se porte bien: están en el código.

- **Solo este computador.** Las pruebas van únicamente a la app que Code Police arrancó, en `127.0.0.1` y en su propio puerto. Cualquier dominio, IP externa o redirección hacia fuera se rechaza.
- **Copia aislada.** La app se prueba desde una copia del proyecto guardada fuera de él. La copia no lleva tu `.env`, tus llaves, tus bases de datos ni los archivos subidos por usuarios. Tu proyecto real no se toca.
- **Bloqueo de red.** La app y sus comandos de preparación no pueden conectarse fuera de tu computador. Dentro de él, solo llegan a su propio puerto: no a tu base de datos real, a un proxy o túnel local, ni a Docker. Otro servicio local, como una base de datos de prueba, solo con tu permiso (`--allow-port`). Los escáneres no tienen ninguna red. En macOS el bloqueo es del sistema y cubre todo; en Linux y Windows cubre el código Python de la app.
- **Secretos ocultos.** El agente lee tu proyecto con comandos que ocultan contraseñas, tokens y llaves, así que esos valores no terminan en la conversación ni en el reporte.
- **Nada sin tu permiso.** No cambia tu código hasta que veas el reporte y apruebes cada corrección. También te pregunta antes de usar internet, de probar por módulos o de hacer cualquier otra cosa delicada.

**Qué sale de tu computador:** nada de tu proyecto. Usan internet `code-police update` (descarga las reglas de Semgrep y las bases públicas de vulnerabilidades de OSV) y, en proyectos Supabase, la primera vez que arrancas la base local con `code-police supabase start` (Docker descarga las imágenes de Supabase, unos 3,4 GB). Los dos corren solo si tú lo apruebas. Después de eso, los escaneos funcionan sin red.

## Requisitos

- **Python 3.10 o superior** y [pipx](https://pipx.pypa.io/) o [uv](https://docs.astral.sh/uv/) para instalarlo.
- **Un agente de IA** compatible (ver [Agentes de IA](#agentes-de-ia)).
- **Escáneres** (recomendados; Code Police usa los que encuentre):

  | Herramienta | Para qué | macOS |
  |---|---|---|
  | [Semgrep](https://github.com/semgrep/semgrep) | patrones peligrosos en el código | `brew install semgrep` |
  | [Gitleaks](https://github.com/gitleaks/gitleaks) | secretos en el código y en el historial de git | `brew install gitleaks` |
  | [OSV-Scanner](https://github.com/google/osv-scanner) | dependencias vulnerables | `brew install osv-scanner` |
  | [Trivy](https://github.com/aquasecurity/trivy) | configuración insegura (Docker, infraestructura) | `brew install trivy` |
  | [graphify](https://github.com/Graphify-Labs/graphify) (opcional) | mapa del código, útil en proyectos grandes | `uv tool install graphifyy` |
  | [Supabase CLI](https://github.com/supabase/cli) y Docker (opcionales) | modo completo: base Supabase local para probar las políticas RLS, y bases de prueba PostgreSQL o MySQL (estas solo necesitan Docker) | `brew install supabase/tap/supabase` y Docker Desktop |

  `code-police doctor` te dice cuáles faltan y cómo instalarlos en tu sistema.

| Sistema | Qué funciona |
|---|---|
| macOS | todo, con el bloqueo de red completo |
| Linux | todo; el bloqueo de red cubre solo el código Python de la app |
| Windows | todo; el bloqueo de red cubre solo el código Python de la app. Los escáneres deben ser programas `.exe` (los instaladores oficiales, `winget` o `scoop` los dejan así). Las pruebas automáticas corren en Windows, pero los escáneres reales todavía no se han probado ahí |

## Instalación

```bash
git clone https://github.com/julianrivera35/Code-Police-Department.git
cd Code-Police-Department
pipx install .          # o: uv tool install .
code-police install     # agrega la skill a los agentes que tengas instalados
code-police doctor      # revisa qué escáneres faltan
code-police update      # una sola vez: datos de los escáneres (usa internet)
```

Para actualizar Code Police más adelante: `git pull`, luego `pipx install --force .` y `code-police install`.

**Si Windows dice *Acceso denegado* al correr `code-police`:** en computadores administrados por empresas y universidades es común que Microsoft Defender tenga activa una regla que bloquea los programas nuevos o poco conocidos (en inglés, *Block executable files from running unless they meet a prevalence, age, or trusted list criterion*). Los `.exe` que crean pipx o uv se generan en tu equipo, así que para esa regla son nuevos: puede bloquear `code-police.exe` o `semgrep.exe` aunque los permisos del archivo estén bien. Qué hacer:
- Code Police sigue funcionando con su propio Python, que sí suele correr: `~\pipx\venvs\code-police\Scripts\python.exe -I -m code_police install`, y lo mismo con cualquier otro comando. La skill lo hace sola y te avisa, porque `code-police install` le deja escrita esa ruta.
- `code-police doctor` te dice qué programas están bloqueados.
- A veces el bloqueo se levanta solo después de unos días. Si no, pídele a quien administra el equipo que permita esos programas. No intentes saltarte la protección.

## Agentes de IA

| Agente | Instalar | Cómo se usa | Dónde queda la skill |
|---|---|---|---|
| Claude Code | `code-police install --platform claude` | `/code-police` | `~/.claude/skills/code-police` |
| Codex | `code-police install --platform codex` | `$code-police` | `~/.codex/skills/code-police` |
| Otros agentes con el formato `.agents/skills` | `code-police install --platform agents` | `/code-police` | `~/.agents/skills/code-police` |

Opciones:

```bash
code-police install                   # los agentes que detecte en tu computador
code-police install --all             # todos los soportados
code-police install --platform codex  # uno en particular (se puede repetir)
code-police install --project         # solo dentro del proyecto actual (p. ej. .claude/skills/)
code-police uninstall                 # quitarla (acepta las mismas opciones)
```

Si usas `CLAUDE_CONFIG_DIR` o `CODEX_HOME`, la skill se instala en esas carpetas.

## Uso

Abre tu agente dentro del proyecto que quieres revisar y escribe:

| Comando | Modo | Qué hace |
|---|---|---|
| `/code-police` | rápido | Revisa el código sin ejecutar la app y entrega el reporte con el plan de correcciones. |
| `/code-police completo` | completo | Además confirma los hallazgos con ataques controlados: pruebas con el cliente de pruebas del framework (nivel 1) o la app corriendo en la copia aislada, solo en `127.0.0.1` (nivel 2). |
| `/code-police tests` | tests | Escribe pruebas de funcionalidad y de seguridad para tu proyecto. |

En Codex, cambia `/` por `$`. Puedes añadir contexto en palabras: `/code-police revisa sobre todo los pagos`.

El agente se detiene a preguntarte:
- antes de descargar los datos de los escáneres;
- qué módulos revisar primero, si el proyecto es grande;
- si apruebas el plan de ataques (en el modo completo);
- antes de aplicar cada corrección.

Todo lo que genera queda en `code-police-out/`, una carpeta que nunca se sube a git: el reporte (`REPORTE.md`), los hallazgos (`findings.json`) y la evidencia de los ataques.

Cada hallazgo lleva uno de estos estados:
- *confirmado por exploit*;
- *confirmado en el código*;
- *confirmado en el historial de git*;
- *posible*;
- *riesgo aceptado*;
- *corregido, pendiente de rotar el secreto*.

La gravedad sale de una tabla fija, así que el mismo problema tiene la misma gravedad en cada revisión.

## Costo y proyectos grandes

Medido en una app de prueba de unas 7.700 líneas de código:

| Modo | Tokens | Tiempo |
|---|---|---|
| rápido | ~165 K | ~6 min |
| completo | ~450–490 K | ~30 min |

El modo rápido cabe en una suscripción normal. En proyectos de más de unas 10.000 líneas, conviene revisar por módulos en varias sesiones. Para eso está `code-police plan`, que:
- divide el proyecto en módulos, en cualquier lenguaje: por rutas del backend si las tiene y, si no (por ejemplo, una app React con Supabase), por carpetas: páginas, componentes, funciones edge. Las migraciones SQL son un solo módulo, el esquema como quedó: cuenta solo la última versión de cada tabla, política y función, no toda la historia;
- los ordena por riesgo, con la autenticación primero;
- estima los tokens de cada uno;
- los agrupa en sesiones que caben en el presupuesto.

El agente te propone ese plan antes de empezar.

## Comandos de apoyo

Normalmente los usa el agente, pero también puedes usarlos tú:

```bash
code-police brief          # todo el material inicial en una llamada (escaneo, rutas, búsquedas)
code-police scan           # corre los escáneres sin red y junta los hallazgos (--compare-last)
code-police plan           # módulos, orden y costo estimado de la revisión
code-police surface        # rutas de la app, sus protecciones, qué tocan y qué tablas de Supabase usa el código
code-police stack          # lenguajes, frameworks, pruebas y cómo verificar el proyecto
code-police supabase       # proyectos Supabase, sin conexión: RLS, políticas, funciones, buckets, llave service_role
code-police supabase start|test|stop   # base Supabase local desde la copia: prueba RLS como anon y como usuario
code-police grep TEXTO     # busca en el proyecto con los secretos ocultos
code-police show ARCHIVO:10-40   # muestra archivos (o versiones de git con --rev) con los secretos ocultos
code-police mask .env      # muestra un .env con los valores ocultos
code-police sandbox        # crea la copia aislada (--keep para conservar datos de prueba)
code-police serve -- python app.py   # arranca la app en la copia, solo en 127.0.0.1
code-police http POST /ruta --as alice --csrf-from /form --data a=1   # petición vigilada, con evidencia
code-police db snapshot|diff|restore|query app.db   # bases SQLite de prueba en la copia
code-police database start postgres   # base de prueba aislada (o mysql), para las apps del modo completo
code-police apps           # apps que Code Police tiene corriendo
code-police stop           # detiene las apps y la base de prueba, y borra las cookies de prueba
code-police paths          # dónde quedan la copia aislada y los datos de la prueba
```

## Límites conocidos

- **Docker y navegador:** el nivel 3 (correr el proyecto con su propio Docker o docker compose, con servicios como Redis o colas) y las pruebas en el navegador todavía no existen. Los hallazgos que los necesitan quedan como *posibles*.
- **Bloqueo de red:** el bloqueo completo solo existe en macOS. En Linux y Windows cubre el código Python de la app: con apps en otros lenguajes, desactiva antes las integraciones que salen a internet (el agente te lo recuerda).
- **Bases de datos:** en el modo completo, Code Police usa bases SQLite de prueba o levanta una PostgreSQL o MySQL de prueba en Docker (`code-police database`). Esa base no tiene salida a internet, solo se alcanza desde este equipo y sus datos se borran al detenerla. Para PostgreSQL y MySQL todavía no hay copias instantáneas para restaurar los datos después de un ataque.
- **Supabase local:** arranca solo la base de datos (sin la API de Supabase), así que las políticas se prueban directamente en Postgres, como `anon` y como un usuario de prueba. Apenas arranca, la base pasa a una red de Docker sin salida: las migraciones del proyecto se aplican ya ahí, así que no pueden llamar a internet, y desde ese momento nadie (ni tu equipo ni tu red local) puede conectarse a ella. En los primeros segundos, mientras arranca, los demás equipos de la red a la que estás conectado sí podrían verla. En ese momento está vacía (todavía no tiene nada de tu proyecto) y usa la contraseña de prueba que Supabase pone a todas las bases locales. Por eso es mejor no usarlo en redes públicas, como el wifi de un café o de un aeropuerto. Detenla con `code-police supabase stop` al terminar.
- **Frameworks:** las rutas se leen en backends de Python (Flask, Django, FastAPI…) y Node (Express, Fastify…), en las rutas de API y las Server Actions de Next.js (con su `middleware.ts` como protección), en SvelteKit y Nuxt, y en las funciones edge de Supabase. En una app sin backend propio (React con Supabase), la superficie son las tablas, funciones y buckets que el código usa directamente. Las rutas de servicios en Go, Java, Ruby o PHP todavía no se leen: el agente las revisa leyendo el código. El modo completo prueba mejor los backends de Python.
- **Monorepos y microservicios:** cada app, paquete o servicio se reconoce por su propio `package.json` o `pyproject.toml`, hasta cuatro carpetas abajo. El modo completo levanta varias a la vez (`code-police serve --app`), y cada una solo alcanza a las otras y a la base de prueba.

## Desarrollo

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/python -m pytest       # pruebas
.venv/bin/ruff check src tests   # estilo
```

Code Police no tiene dependencias en tiempo de ejecución: solo usa la biblioteca estándar de Python.

## Herramientas de terceros y créditos

Code Police se apoya en el trabajo de otros proyectos. **No los incluye ni los redistribuye**: usa los que tengas instalados, y cada uno conserva su licencia. `code-police doctor` muestra el autor, la licencia y el enlace de cada uno.

| Herramienta | Autor | Licencia | Para qué la usa Code Police |
|---|---|---|---|
| [Semgrep](https://github.com/semgrep/semgrep) | Semgrep, Inc. | LGPL-2.1 | patrones peligrosos en el código |
| [Gitleaks](https://github.com/gitleaks/gitleaks) | Zachary Rice | MIT | secretos en el código y en el historial de git |
| [OSV-Scanner](https://github.com/google/osv-scanner) | Google | Apache-2.0 | dependencias con vulnerabilidades conocidas |
| [Trivy](https://github.com/aquasecurity/trivy) | Aqua Security | Apache-2.0 | configuración insegura (Docker, infraestructura) |
| [graphify](https://github.com/Graphify-Labs/graphify) | Graphify Labs | Apache-2.0 | mapa del código en proyectos grandes (opcional) |
| [ripgrep](https://github.com/BurntSushi/ripgrep) | Andrew Gallant | MIT o Unlicense | lo usa graphify para comprobar llamadas (opcional) |
| [Supabase CLI](https://github.com/supabase/cli) | Supabase, Inc. y colaboradores | MIT | base Supabase local para probar las políticas RLS (opcional, modo completo) |
| [Docker](https://www.docker.com) | Docker, Inc. | — | corre esa base local y las bases de prueba (opcional) |
| [PostgreSQL](https://www.postgresql.org) | PostgreSQL Global Development Group | PostgreSQL License | base de prueba del modo completo (imagen oficial, se descarga con tu permiso) |
| [MySQL](https://www.mysql.com) | Oracle | GPL-2.0 | base de prueba del modo completo (imagen oficial, se descarga con tu permiso) |
| [HAProxy](https://www.haproxy.org) | Willy Tarreau y colaboradores | GPL-2.0 | relevo que deja alcanzar la base de prueba solo desde este equipo (imagen oficial) |

**Datos que descarga `code-police update`** (a tu computador, con tu permiso):

- **Reglas de Semgrep** (`p/default`, del [Semgrep Registry](https://semgrep.dev/registry)). Tienen su propia licencia, la [Semgrep Rules License v1.0](https://semgrep.dev/legal/rules-license): permite usarlas para fines internos, pero no redistribuirlas ni ofrecerlas a otros como servicio. Code Police no las incluye ni las comparte: cada persona las descarga y las usa en su propio computador.
- **Base de vulnerabilidades de [OSV.dev](https://osv.dev)** (Google). Reúne avisos de varias fuentes, cada una con su licencia.

Trivy usa sus comprobaciones integradas ([trivy-checks](https://github.com/aquasecurity/trivy-checks), de Aqua Security, licencia MIT).

**Referencias de las revisiones:**
- el [OWASP Top 10](https://owasp.org/Top10/) (OWASP Foundation, CC BY-SA 4.0);
- [CWE](https://cwe.mitre.org) (MITRE);
- el Anexo A de ISO/IEC 27001:2022. De esta norma, Code Police solo cita los números de control, no su texto.

## Licencia

[MIT](LICENSE). Puedes usar, modificar y distribuir Code Police libremente, siempre que conserves el aviso de copyright con el nombre del autor y la licencia.
