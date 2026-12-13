# Comité de Seguimiento ITL

Plataforma piloto de la PMO para el Comité de Seguimiento: fichas de proyecto, tablero, agenda, acuerdos e historial.

- **Página:** https://fredcamusyeomans.github.io/comite-seguimiento/
- **Datos y acceso:** Supabase (plan gratuito). Cada persona entra con su correo y una contraseña que crea la PMO.

## Qué hay en este repositorio

| Archivo | Para qué sirve |
|---|---|
| `index.html` | La plataforma completa (una sola página). |
| `config.js` | La dirección del proyecto de Supabase y su *Publishable key*. |
| `supabase/instalacion.sql` | Crea la base de datos, las reglas de acceso y los datos de ejemplo. |
| `.github/workflows/mantener-activo.yml` | Consulta la base cada 3 días para que el plan gratuito no la pause. |

## Puesta en marcha (una sola vez)

1. En [supabase.com](https://supabase.com) cree un proyecto (región **South America (São Paulo)**). Guarde la contraseña de la base en un lugar seguro.
2. Abra **SQL Editor → New query**, pegue todo `supabase/instalacion.sql` y presione **Run**.
3. En **Authentication → Sign In / Providers** desactive **Allow new users to sign up**: así solo entra quien la PMO crea.
4. En **Authentication → Users → Add user → Create new user** cree a cada persona con su correo y una contraseña temporal, marcando **Auto Confirm User**.
5. Copie la **Project URL** y la **Publishable key** (botón **Connect** del proyecto) en `config.js`.
6. En GitHub: **Settings → Pages → Deploy from a branch → main / (root) → Save**.

## Personas y permisos

- **Agregar a alguien:** paso 4. Entréguele la contraseña temporal por un canal interno; luego la cambia en **Mi cuenta** (clic en su nombre, arriba a la derecha).
- **Solo lectura:** en **Table Editor → perfiles**, cambie `rol` a `lector`. La fila aparece después de su primer ingreso (o vuelva a correr `instalacion.sql`).
- **Olvidó la contraseña:** en **Authentication → Users**, borre a la persona y créela de nuevo con otra contraseña temporal. Las fichas y acuerdos no se pierden.

## Seguridad

- La página es pública, pero **sin sesión no muestra datos**: la base exige usuario y contraseña (reglas RLS).
- La *Publishable key* está hecha para ir en una página web. La *Secret key* **nunca** se pone en este repositorio.
- Las personas con rol `lector` ven todo, pero la base rechaza cualquier cambio que intenten.

## Si algo falla

- **«Falta instalar la base de datos»:** corra `supabase/instalacion.sql` (paso 2).
- **La página no carga datos tras semanas sin uso:** entre a Supabase y presione **Restore project**. La tarea `mantener-activo` lo evita; se puede probar en **Actions → Mantener activa la base de datos → Run workflow**.
- **Datos de ejemplo:** los ocho proyectos ficticios se borran desde la pestaña **Comité** con un botón.
