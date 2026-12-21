# Propuesta enviada a `modelcontextprotocol/ext-skills`

> **Publicada** como issue: https://github.com/modelcontextprotocol/ext-skills/issues/189.
> El repo no tiene Discussions habilitadas, así que se publicó como issue con la
> etiqueta `enhancement`. El cuerpo publicado está en `sep-discussion-body.md`.
> Necesita un sponsor del Skills Over MCP WG para avanzar a SEP.

## Título

SEP proposal: Installable Bundle Format for Skills, Servers and Subagents

## Cuerpo

### Resumen

SEP-2640 define el formato de una skill y declara explícitamente fuera de alcance
el «plugin/bundle packaging: installable bundles (skills + servers + subagents +
configuration as a single artifact)». El Registry WG cubre el schema del registro,
pero ningún grupo posee hoy el **artefacto instalable**: cómo se empaqueta, se firma,
se instala y se actualiza sin rug-pull.

Propongo un SEP para ese artefacto, empezando por lo mínimo que ya está implementado
y funcionando en una referencia en Python sin dependencias:

- `bundle.json` con `format: io.modelcontextprotocol.bundle/0.1`, nombre, versión,
  skills, servers, subagents y artefactos declarados.
- Huella canónica del manifest **sin** el campo `signatures`, para que firmar no
  cambie lo firmado.
- Firmas: `sha256-pin` (integridad), `hmac-sha256` y `ed25519` (autenticidad).
- `install.lock.json` con la política efectiva de capacidades y el digest del
  manifest instalado.
- Comparación de versiones para detectar newly-added tools/hosts/env/outbound
  y archivos modificados antes de aceptar una actualización.

Borrador completo: `docs/sep-installable-bundle.md` en el repositorio enlazado abajo.

### Por qué aquí

La extensión de Skills ya define `skill://` y `resources/directory/read`. El bundle
es la unidad de distribución natural: una skill que necesita un servidor MCP y un
subagente no puede instalarse hoy de forma verificable. Los registros existentes
(mcp.so, Glama, PulseMCP) listan servidores, pero no resuelven la cadena
publicación → firma → instalación → actualización segura.

### Límites y coordinación

- El runtime de interceptores queda en el Interceptors WG (SEP-1763).
- El schema del registro queda en el Registry WG; este SEP solo propone el artefacto.
- No redefine el formato de SKILL.md ni ninguna parte del core de MCP.

### Lo que pido

1. Un sponsor del Skills Over MCP WG para mover el borrador a SEP.
2. Feedback sobre el nombre del campo de capacidades y sobre si el lockfile debe
   vivir en el estándar o quedar como convención de implementación.
3. Una sesión de 20 minutos para revisar los casos de rug-pull cubiertos.

### Referencia implementada

Repositorio: `mcp-bundle/` (Python >= 3.10, stdlib puro; `cryptography` opcional).
Comandos: `init`, `verify`, `inspect`, `sign`, `pack`, `rugpull`, `install`,
`skill-verify`, `skill-entry`, `serve-skills`. 36 tests pasan, incluido un servidor
MCP stdio stateless que implementa `server/discover`, `skills/list`, `skills/get`,
`resources/list`, `resources/read` y `resources/directory/read` con
`directoryRead: true`.
