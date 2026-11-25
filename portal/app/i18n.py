"""Traducciones del portal. Las claves son los textos en español tal como aparecen en las plantillas y el servidor."""
LANGS = ("en", "es")
DEFAULT = "en"

EN = {
    'Cerrar': 'Close',
    'Abrir': 'Open',
    'nunca se conectó': 'never connected',
    'contacto hace menos de 1 min': 'last seen under 1 min ago',
    'último contacto hace': 'last seen',
    'Soporte': 'Support',
    'Quitar Soporte': 'Remove Support',
    'Hacer Soporte': 'Make Support',
    'Soporte (GUI web + copiar contraseña)': 'Support (web GUI + copy password)',
    'Servidor VPN': 'VPN server',
    'Caído': 'Down',
    'Apagado': 'Off',
    'Puerto': 'Port',
    'Red de la VPN': 'VPN network',
    'Equipos conectados': 'Connected devices',
    'de': 'of',
    'configurados': 'configured',
    'nunca': 'never',
    'Cambiar nombre': 'Rename',
    'Nombre del equipo': 'Device name',
    'Guardar': 'Save',
    'Es el nombre que se ve en el portal. No cambia nada en el router. Si lo dejás vacío, se muestra el nombre del router.': "This is the name shown in the portal. It doesn't change anything on the router. Leave it empty to show the router's own name.",
    'El equipo está offline: no se puede medir.': "The device is offline: it can't be tested.",
    'Esperá un minuto entre un test y el siguiente.': 'Please wait a minute between tests.',
    'Test de velocidad': 'Speed test',
    'Lo corre el propio travel router contra Internet: mide la conexión del lugar (WiFi del hotel, fibra, celular), sin pasar por tu compu ni por la VPN.': 'The travel router itself runs it against the Internet: it measures the local connection (hotel WiFi, fiber, cellular), without going through your computer or the VPN.',
    'El último test no pudo completarse:': "The last test couldn't finish:",
    'el router no tiene curl.': "the router doesn't have curl.",
    'el router no tiene salida a Internet.': 'the router has no Internet access.',
    'el router no respondió a tiempo.': "the router didn't respond in time.",
    'no se pudo medir la velocidad.': "the speed couldn't be measured.",
    'Bajada': 'Download',
    'Subida': 'Upload',
    'Latencia': 'Latency',
    'Medido': 'Measured',
    'Proveedor': 'Provider',
    'Conexión': 'Connection',
    'Variación / pérdida': 'Jitter / loss',
    'Datos usados': 'Data used',
    'Todavía no se hizo ningún test en este equipo.': 'No test has been run on this device yet.',
    'Midiendo… (unos 20 segundos, no cierres la página)': "Testing… (about 20 seconds, don't close the page)",
    'El router está conectado por datos móviles: el test puede consumir entre 50 y 300 MB. ¿Seguir?': 'The router is on mobile data: the test can use between 50 and 300 MB. Continue?',
    'Medir velocidad ahora': 'Run speed test now',
    'Podés repetirlo en un minuto.': 'You can repeat it in a minute.',
    'Tests anteriores': 'Previous tests',
    'sin resultado': 'no result',
    'Inactiva (apagada en el panel)': 'Inactive (turned off in the panel)',
    'Listo: en su próxima conexión el equipo queda atado al token de alta actual de su cliente (reintenta solo cada pocos segundos).': "Done: on its next connection the device will be bound to its client's current enrollment token (it retries every few seconds).",
    'El servidor está rechazando a este equipo:': 'The server is rejecting this device:',
    'token distinto al de su alta': 'token differs from the one it was enrolled with',
    'token de alta inválido o rotado': 'invalid or rotated enrollment token',
    'equipo revocado': 'device revoked',
    'Si lo reinstalaste con un comando de alta nuevo, tocá «Re-vincular» en Administración.': 'If you reinstalled it with a new enrollment command, click “Re-bind” under Administration.',
    '¿Re-vincular este equipo? En su próxima conexión quedará atado al token de alta ACTUAL de su cliente. Usalo solo si lo reinstalaste vos con un comando nuevo.': "Re-bind this device? On its next connection it will be bound to its client's CURRENT enrollment token. Only use it if you reinstalled it yourself with a new command.",
    'Re-vincular (reinstalado con un comando nuevo)': 'Re-bind (reinstalled with a new command)',
    'Agente': 'Agent',
    'Sobrevive a los upgrades': 'Survives upgrades',
    'Se perdería al actualizar': 'Would be lost on upgrade',
    'El equipo está offline.': 'The device is offline.',
    'El equipo está revocado.': 'The device is revoked.',
    'No hay imagen oficial en el catálogo para este modelo.': 'There is no official image in the catalog for this model.',
    'El firmware ya está al día.': 'The firmware is already up to date.',
    'Primero tocá «Reparar agente»: si no, el equipo desaparece del portal al actualizar.': 'First click “Repair agent”: otherwise the device disappears from the portal after the upgrade.',
    '¿Reparar el agente en este router? Lo deja protegido para que sobreviva a las actualizaciones de firmware.': 'Repair the agent on this router? It makes it survive firmware upgrades.',
    'Reparar agente': 'Repair agent',
    '¿Actualizar el firmware a': 'Upgrade the firmware to',
    'Usa la imagen oficial de GL.iNet, conserva la configuración y el router se reinicia (unos 3 a 5 minutos sin internet).': 'It uses the official GL.iNet image, keeps the settings, and the router restarts (about 3 to 5 minutes offline).',
    'Actualizar firmware a': 'Upgrade firmware to',
    'Para actualizar desde acá, primero reparar el agente.': 'To upgrade from here, repair the agent first.',
    'Red y VPN': 'Network and VPN',
    'Todavía sin datos: tocá «Actualizar inventario».': 'No data yet: click “Refresh inventory”.',
    'Conexión a internet': 'Internet connection',
    'Protocolo': 'Protocol',
    'Gateway': 'Gateway',
    'DNS': 'DNS',
    'Clientes (DHCP)': 'Clients (DHCP)',
    'WiFi': 'WiFi',
    'Conectada': 'Connected',
    'Desconectada': 'Disconnected',
    'Perfil': 'Profile',
    'IP virtual': 'Virtual IP',
    'Servidor': 'Server',
    'Último contacto': 'Last handshake',
    'antes del inventario': 'before the inventory',
    'Tráfico': 'Traffic',
    'Sin VPN cliente configurada.': 'No VPN client configured.',
    'Datos del último inventario': 'Data from the last inventory',
    'Ethernet 1': 'Ethernet 1',
    'Ethernet 2': 'Ethernet 2',
    'Repetidor (WiFi)': 'Repeater (WiFi)',
    'Tethering (USB)': 'Tethering (USB)',
    'Celular': 'Cellular',
    'Volver al equipo': 'Back to the device',
    'Acción en lote': 'Batch action',
    'Actualizar firmware': 'Upgrade firmware',
    'Trabajos creados': 'Jobs created',
    'equipos': 'devices',
    'No se creó ningún trabajo.': 'No job was created.',
    'offline': 'offline',
    'revocado': 'revoked',
    'sin imagen oficial en el catálogo': 'no official image in the catalog',
    'ya está al día': 'already up to date',
    'primero hay que reparar el agente': 'the agent must be repaired first',
    'Equipos no incluidos': 'Devices not included',
    '¿Reparar el agente en los equipos elegidos? Los deja protegidos para que sobrevivan a las actualizaciones de firmware.': 'Repair the agent on the selected devices? It makes them survive firmware upgrades.',
    '¿Actualizar el firmware de los equipos elegidos a la última versión oficial? Se reinician (3 a 5 minutos sin internet). Los que no tengan el agente protegido o ya estén al día se saltean.': 'Upgrade the selected devices to the latest official firmware? They restart (3 to 5 minutes offline). Devices without a protected agent or already up to date are skipped.',
    "Contraseña": "Password", "Mostrar": "Show", "Copiar": "Copy", "Editar": "Edit", "sin cargar": "not set",
    "Mostrar (se oculta sola en 30 s)": "Show (hides itself after 30 s)", "Copiada": "Copied", "No se pudo": "Failed",
    "Contraseña del router": "Router password", "Nueva contraseña": "New password", "Cancelar": "Cancel",
    "La del panel web y de root. Se guarda cifrada; solo la ven los administradores y cada vez que alguien la muestra o la copia queda en la auditoría.":
        "The web panel / root password. Stored encrypted; only administrators can see it, and every time someone shows or copies it, it is recorded in the audit log.",
    "Última modificación:": "Last changed:", "¿Borrar la contraseña guardada de este router?": "Delete the saved password for this router?",
    "Borrar la contraseña guardada": "Delete saved password", "Copiar contraseña": "Copy password",
    "Contraseña guardada (cifrada).": "Password saved (encrypted).", "Contraseña borrada.": "Password deleted.",
    "Contraseña inválida: no puede estar vacía ni superar 128 caracteres.": "Invalid password: it can't be empty or longer than 128 characters.",
    "Falta configurar la clave de cifrado (TRC_SECRET_KEY) en el servidor.": "The encryption key (TRC_SECRET_KEY) is not configured on the server.",
    "Abrir consola": "Open console", "Abrir GUI web": "Open web GUI", "Consola": "Console",
    "Conectando…": "Connecting…", "Conectado": "Connected", "Desconectado": "Disconnected", "Reconectar": "Reconnect",
    "Usuario: root · la contraseña es la del panel web del router": "User: root · the password is the router's web panel password",
    "El equipo está offline": "The device is offline", "Demasiadas consolas abiertas en el equipo": "Too many consoles open on the device",
    "El equipo no respondió": "The device did not respond",
    "Sin permiso o sesión vencida: volvé a entrar al portal": "No permission or session expired: sign in to the portal again",
    # navegación / general
    "Panel": "Dashboard", "Cloud": "Cloud", "Equipos": "Devices", "Comandos": "Commands", "Clientes": "Clients",
    "Usuarios": "Users", "Auditoría": "Audit log", "Mi cuenta": "My account", "Administrador": "Administrator",
    "Cliente · solo lectura": "Client · read-only", "Cliente (solo lectura)": "Client (read-only)",
    "Cerrar sesión": "Sign out", "Guardar": "Save", "Copiar": "Copy", "Copiar comando": "Copy command",
    "Copiado": "Copied", "← Equipos": "← Devices", "← Clientes": "← Clients", "← Comandos": "← Commands",
    "← Usuarios": "← Users", "Idioma": "Language",
    # login / MFA
    "Ingresar": "Sign in", "Administración remota de tus routers": "Remote management for your routers",
    "Usuario": "Username", "Contraseña": "Password", "Continuar": "Continue", "Verificación": "Verification",
    "Verificación en dos pasos": "Two-step verification",
    "Ingresá el código de 6 dígitos de tu app autenticadora.": "Enter the 6-digit code from your authenticator app.",
    "Verificar": "Verify", "Configurar MFA": "Set up MFA",
    "Activá la verificación en dos pasos": "Turn on two-step verification",
    "Es obligatoria para tu cuenta.": "It is required for your account.",
    "Escaneá el código con Google Authenticator, 1Password, Authy o similar.":
        "Scan the code with Google Authenticator, 1Password, Authy or a similar app.",
    "o ingresá la clave a mano:": "or enter the key manually:", "Código que muestra la app": "Code shown in the app",
    "Activar": "Activate",
    "Demasiados intentos. Esperá 15 minutos.": "Too many attempts. Please wait 15 minutes.",
    "Usuario o contraseña incorrectos.": "Incorrect username or password.",
    "Código incorrecto.": "Incorrect code.", "Código incorrecto, probá de nuevo.": "Incorrect code, please try again.",
    # cuenta
    "Cambiar contraseña": "Change password", "Actual": "Current password",
    "Nueva (mín. 12, mayúsculas, minúsculas y números)": "New (at least 12 characters, upper and lower case and numbers)",
    "Repetir nueva": "Repeat new password", "Activa": "On", "Desactivada": "Off",
    "Si perdés el teléfono, un administrador puede resetearla.": "If you lose your phone, an administrator can reset it.",
    "Activar MFA": "Turn on MFA",
    "La contraseña actual no es correcta.": "The current password is incorrect.",
    "Las contraseñas nuevas no coinciden.": "The new passwords don't match.",
    "La contraseña debe tener al menos 12 caracteres.": "The password must be at least 12 characters long.",
    "Usá mayúsculas, minúsculas y números.": "Use upper case, lower case and numbers.",
    "Contraseña actualizada. Se cerraron tus otras sesiones.": "Password updated. Your other sessions were signed out.",
    # equipos
    "Toda la flota": "Entire fleet", "Tus equipos · ": "Your devices · ", " clientes": " clients", "Tus equipos": "Your devices",
    "en vivo": "live", "Todos los clientes": "All clients", "Buscar por nombre, MAC, IP, modelo…": "Search by name, MAC, IP, model…",
    "Online": "Online", "Offline": "Offline", "Versiones de firmware": "Firmware versions",
    "Enviar comando a varios equipos": "Send a command to several devices",
    "¿Ejecutar este comando como root en todos los equipos del alcance elegido?":
        "Run this command as root on every device in the selected scope?",
    "Ej.: cat /etc/glversion; uptime": "e.g. cat /etc/glversion; uptime", "Seleccionados (": "Selected (",
    "Todos los de este cliente": "All devices of this client", "Toda la flota online": "Entire online fleet",
    "En segundo plano (más de 30 s)": "In the background (over 30 s)", "Ejecutar en lote": "Run on all",
    "Seleccionar todos los visibles": "Select all visible", "Estado": "Status", "Equipo": "Device", "Cliente": "Client",
    "Modelo": "Model", "Firmware": "Firmware", "MAC": "MAC", "IP pública": "Public IP", "Uptime": "Uptime",
    "— sin asignar —": "— unassigned —", "Todavía no hay equipos conectados.": "No devices connected yet.",
    # ficha de equipo
    "Revocado": "Revoked", "sin cliente asignado": "no client assigned", "Actualizar inventario": "Refresh inventory",
    "Hostname": "Hostname", "ID GoodCloud": "GoodCloud ID", "ID remoto": "Remote ID", "Conexión": "Connection",
    "IP WAN": "WAN IP", "Conectado desde": "Connected since", "Última vez visto": "Last seen", "Inventario": "Inventory",
    "Ejecutar comando": "Run command", "(como root)": "(as root)", "¿Ejecutar este comando en el equipo?": "Run this command on the device?",
    "uptime; cat /etc/glversion": "uptime; cat /etc/glversion",
    "Correr en segundo plano (para comandos de más de 30 s, como un script largo o una actualización)":
        "Run in the background (for commands longer than 30 s, such as a long script or an upgrade)",
    "Ejecutar": "Run", "Queda registrado en la auditoría.": "It is recorded in the audit log.",
    "Código de salida:": "Exit code:", "Administración": "Administration", "Nombre visible": "Display name",
    "Ej.: Oficina Lagos": "e.g. Lagos Office", "Revocar: no puede volver a conectarse": "Revoke: it can't connect again",
    "Actividad": "Activity",
    # clientes / alta
    "Cada cliente es un grupo: sus equipos se conectan con su token de alta.":
        "Each client is a group: its devices connect with the client's enrollment token.",
    "Identificador": "Identifier", "Creado": "Created",
    "¿Generar un comando de alta nuevo? Los equipos ya instalados de este cliente siguen funcionando; el comando anterior deja de servir para equipos nuevos.":
        "Generate a new enrollment command? Devices already installed for this client keep working; the previous command stops working for new devices.",
    "Generar comando de alta": "Generate enrollment command", "Todavía no hay clientes.": "No clients yet.",
    "Nuevo cliente": "New client", "Nombre": "Name", "Ej.: Acme": "e.g. Acme", "Identificador (grupo)": "Identifier (group)",
    "acme": "acme", "Crear cliente": "Create client", "Alta de equipos": "Device enrollment", "alta de equipos": "device enrollment",
    "Comando de alta nuevo generado.": "New enrollment command generated.", "Cliente creado.": "Client created.",
    "Guardá el token ahora:": "Save the token now:", "no se vuelve a mostrar": "it won't be shown again",
    "(solo se guarda su hash).": "(only its hash is stored).", "Token de alta": "Enrollment token",
    "Instalar en cada router de este cliente": "Install on each router of this client",
    "Pegalo en la terminal del router (SSH o Remote SSH de GoodCloud) como root. Baja el agente oficial, verifica su firma y lo deja como servicio.":
        "Paste it into the router's terminal (SSH or GoodCloud Remote SSH) as root. It downloads the official agent, verifies its checksum and sets it up as a service.",
    "El identificador va en minúsculas, números y guiones (2 a 16 caracteres).": "The identifier must use lower case letters, numbers and hyphens (2 to 16 characters).",
    "Ya existe un cliente con ese identificador.": "A client with that identifier already exists.",
    "Falta el nombre.": "The name is missing.",
    # comandos en lote
    "Trabajo": "Job", "en curso": "running", "Comando": "Command", "OK": "OK", "Con error": "Failed",
    "Offline / pendientes": "Offline / pending", "Código": "Code", "Salida": "Output", "Cargando…": "Loading…",
    "Comandos en lote": "Batch commands",
    "Historial de comandos enviados a varios equipos. Se crean desde la lista de equipos.":
        "History of commands sent to several devices. Create them from the device list.",
    "Nuevo comando": "New command", "Alcance": "Scope", "Resultado": "Result", "ok": "ok", "error": "failed",
    "offline": "offline", "Terminado": "Finished", "En curso": "Running",
    "Todavía no se enviaron comandos en lote.": "No batch commands have been sent yet.",
    # usuarios
    "Los usuarios de solo lectura ven los equipos de los clientes que les asignes (uno, o varios si es un revendedor). Los administradores tienen MFA obligatorio.":
        "Read-only users see the devices of the clients you assign them (one, or several for a reseller). Administrators must use MFA.",
    "Rol": "Role", "MFA": "MFA", "Último ingreso": "Last sign-in", "Admin": "Admin", "Solo lectura": "Read-only",
    "todos": "all", "clientes": "clients", "Editar clientes": "Edit clients", "Activo": "Active", "Pendiente": "Pending",
    "No": "No", "Deshabilitado": "Disabled", "Nueva contraseña": "New password", "Resetear MFA": "Reset MFA",
    "Habilitar": "Enable", "Deshabilitar": "Disable", "vos": "you", "Nuevo usuario": "New user", "cliente.acme": "client.acme",
    "Clientes que puede ver (para revendedores, marcá todos los suyos). No aplica a administradores.":
        "Clients this user can see (for resellers, tick all of theirs). Doesn't apply to administrators.",
    "Exigir MFA (siempre para administradores)": "Require MFA (always on for administrators)", "Crear usuario": "Create user",
    "Usuario creado": "User created", "Contraseña temporal. Pasala por un canal seguro:": "Temporary password. Share it through a secure channel:",
    '. Puede cambiarla en "Mi cuenta".': '. They can change it under "My account".',
    "Clientes de": "Clients of", "Buscar cliente…": "Search client…", "elegidos": "selected",
    "Este usuario ve, en modo lectura, los equipos de todos los clientes marcados. Al guardar se cierran sus sesiones abiertas.":
        "This user sees, read-only, the devices of every ticked client. Saving signs out their open sessions.",
    "Usuario inválido (3-64 caracteres: letras, números . _ @ -).": "Invalid username (3-64 characters: letters, numbers . _ @ -).",
    "Ese usuario ya existe.": "That username already exists.", "Elegí al menos un cliente.": "Select at least one client.",
    "Rol inválido.": "Invalid role.",
    # auditoría
    "Ingresos, comandos y cambios. Últimos 300 eventos.": "Sign-ins, commands and changes. Last 300 events.",
    "Fecha": "Date", "Acción": "Action", "Objetivo": "Target", "Detalle": "Detail", "IP": "IP",
}

EN.update({
    "Firmware": "Firmware", "Al día": "Up to date", "Para actualizar": "Update available", "Vulnerable": "Vulnerable",
    "No oficial / beta": "Unofficial / beta", "Sin datos": "No data", "vulnerables": "vulnerable",
    "para actualizar": "to update", "al día": "up to date", "no oficiales": "unofficial", "última": "latest",
    "Filtrando por firmware:": "Filtering by firmware:", "Quitar filtro": "Clear filter", "Instalado": "Installed",
    "Última estable": "Latest stable", "Mínimo seguro": "Security minimum",
    "(incidente GoodCloud, 20/11/2026)": "(GoodCloud incident, 2026-11-20)", "Notas": "Release notes",
})


def translate(text, lang):
    if lang == "es" or text is None:
        return text
    return EN.get(text, text)


def pick(accept_language: str) -> str:
    """Idioma por defecto según el navegador: español si lo prefiere, si no inglés."""
    for part in (accept_language or "").split(","):
        code = part.split(";")[0].strip().lower()
        if code.startswith("es"):
            return "es"
        if code.startswith("en"):
            return "en"
    return DEFAULT


# fechas relativas y duraciones
def ago(d, lang):
    if lang == "es":
        if d < 60: return "hace segundos"
        if d < 3600: return f"hace {d // 60} min"
        if d < 86400: return f"hace {d // 3600} h"
        return f"hace {d // 86400} d"
    if d < 60: return "seconds ago"
    if d < 3600: return f"{d // 60} min ago"
    if d < 86400: return f"{d // 3600} h ago"
    return f"{d // 86400} d ago"


# acciones de la auditoría (códigos internos -> texto)
ACTIONS = {
    "equipo_revinculado": ("Equipo re-vinculado", "Device re-bound"),
    "equipo_renombrado": ("Equipo renombrado", "Device renamed"),
    "usuario_soporte": ("Perfil Soporte cambiado", "Support profile changed"),
    "speedtest": ("Test de velocidad", "Speed test"),
    "agente_reparado": ("Agente reparado", "Agent repaired"),
    "firmware_actualizacion": ("Actualización de firmware", "Firmware upgrade"),
    "password_router_guardada": ("Contraseña del router guardada", "Router password saved"),
    "password_router_borrada": ("Contraseña del router borrada", "Router password deleted"),
    "password_router_vista": ("Contraseña del router mostrada", "Router password shown"),
    "password_router_copiada": ("Contraseña del router copiada", "Router password copied"),
    "consola_abierta": ("Consola abierta", "Console opened"), "consola_cerrada": ("Consola cerrada", "Console closed"),
    "gui_abierta": ("GUI web abierta", "Web GUI opened"),
    "login_ok": ("Ingreso correcto", "Signed in"), "login_password_ok": ("Contraseña correcta", "Password accepted"),
    "login_fallido": ("Ingreso fallido", "Failed sign-in"), "login_bloqueado": ("Ingreso bloqueado", "Sign-in blocked"),
    "logout": ("Cierre de sesión", "Signed out"), "mfa_activado": ("MFA activado", "MFA turned on"),
    "mfa_fallido": ("Código MFA incorrecto", "Wrong MFA code"), "mfa_bloqueado": ("MFA bloqueado", "MFA blocked"),
    "password_cambiada": ("Contraseña cambiada", "Password changed"), "comando": ("Comando", "Command"),
    "comando_2doplano": ("Comando (2.º plano)", "Command (background)"), "comando_resultado": ("Resultado de comando", "Command result"),
    "comando_lote": ("Comando en lote", "Batch command"), "equipo_editado": ("Equipo editado", "Device edited"),
    "equipo_alta": ("Equipo dado de alta", "Device enrolled"), "equipo_rechazado": ("Equipo rechazado", "Device rejected"),
    "api_rechazada": ("API rechazada", "API call rejected"), "cliente_creado": ("Cliente creado", "Client created"),
    "cliente_creado_lab": ("Cliente creado", "Client created"), "token_rotado": ("Comando de alta regenerado", "Enrollment command regenerated"),
    "usuario_creado": ("Usuario creado", "User created"), "usuario_clientes": ("Clientes del usuario", "User clients changed"),
    "usuario_reset_pw": ("Contraseña reseteada", "Password reset"), "usuario_reset_mfa": ("MFA reseteado", "MFA reset"),
    "usuario_toggle": ("Usuario habilitado/deshabilitado", "User enabled/disabled"), "usuario_reset_cli": ("Usuario reseteado (servidor)", "User reset (server)"),
}


def action(code, lang):
    pair = ACTIONS.get(code)
    return (pair[0] if lang == "es" else pair[1]) if pair else code
