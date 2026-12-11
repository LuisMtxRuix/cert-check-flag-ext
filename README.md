# Monitor Caducidad TLS para Chromium

La extensión consulta las fechas de vencimiento de certificados TLS y muestra el estado de los dominios configurados en su panel. El recordatorio aparece una vez al día según la fecha local del equipo, mientras Chromium está en ejecución. Si no puede abrir la ventana del recordatorio, intenta mostrar una notificación del sistema.

Los dominios preconfigurados se incluyeron como ejemplo rápido. Sustitúyelos por los dominios que quieras monitorear.

## Instalación

1. Usa Chrome o un navegador basado en Chromium que sea compatible con `WebRequest SecurityInfo`. El manifiesto requiere Chrome 144 o posterior.
2. Abre `chrome://extensions`, activa **Modo desarrollador** y pulsa **Cargar descomprimida**. Selecciona la carpeta `cert-check-flag-ext`.
3. Abre `chrome://flags/#web-request-security-info`, habilita **WebRequest SecurityInfo** y reinicia el navegador.
4. Abre el panel de la extensión y pulsa **Actualizar**.

## Cambiar los dominios del recordatorio

1. Abre [dominios.json](dominios.json) en la carpeta de la extensión. Puedes usar Visual Studio Code, Bloc de notas o TextEdit en modo texto sin formato.
2. Reemplaza, agrega o elimina entradas. Conserva al menos un dominio, escribe cada uno entre comillas dobles y deja una coma solo entre entradas. Guarda el archivo con el nombre `dominios.json`.

   ```json
   [
     "api.ejemplo.com",
     "portal.ejemplo.com"
   ]
   ```

3. Recarga la extensión en `chrome://extensions`. Abre su panel y pulsa **Configurar dominios** para volver a la pantalla de inicio.
4. Pulsa **Autorizar dominios** si hay sitios pendientes. Chromium te pedirá permiso para consultarlos. Vuelve al panel y pulsa **Actualizar** para comprobar la lista.

## Consultar un dominio una sola vez

Escribe el nombre en **Consultar un dominio** y pulsa **Consultar**. Autoriza el acceso si Chromium lo solicita. Esta consulta es independiente del listado diario.

## Interpretar el semáforo

| Color | Estado |
| --- | --- |
| Verde | Los certificados se validaron y les quedan al menos 30 días. |
| Naranja | Alguno vence en menos de 30 días y le quedan más de 14. |
| Rojo | Alguno vence en 14 días o menos, caducó o Chromium informó un fallo de seguridad TLS. |
| Gris | Alguna consulta quedó incompleta sin que se detectara un estado de mayor urgencia. |

Si el navegador bloquea la conexión HTTPS antes de entregar el certificado, la extensión muestra un error de consulta. Si varios sitios fallan, revisa el permiso de los dominios, la bandera, la red y la VPN.
