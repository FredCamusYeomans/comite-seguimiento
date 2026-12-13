-- =====================================================================
-- Comité de Seguimiento ITL · instalación de la base de datos (Supabase)
-- Cómo usarlo: en Supabase abra SQL Editor > New query, pegue TODO este
-- archivo y presione Run. Se puede correr más de una vez sin romper nada.
-- =====================================================================

-- 1. Perfiles: nombre visible y rol de cada persona (editor o lector)
create table if not exists public.perfiles (
  id      uuid primary key references auth.users (id) on delete cascade,
  email   text,
  nombre  text not null default '' check (length(nombre) <= 120),
  rol     text not null default 'editor' check (rol in ('editor', 'lector')),
  creado  timestamptz not null default now()
);

-- 2. Documentos de la plataforma: config, proyectos, acuerdos, historial y mensajes
create table if not exists public.docs (
  col             text not null check (col in ('config', 'proyectos', 'acuerdos', 'historial', 'mensajes')),
  id              text not null check (length(id) between 1 and 120),
  data            jsonb not null default '{}'::jsonb
                  check (jsonb_typeof(data) = 'object' and octet_length(data::text) <= 600000),
  actualizado     timestamptz not null default now(),
  actualizado_por uuid,
  primary key (col, id)
);

-- 3. Funciones de apoyo
create or replace function public.nombre_desde_correo(correo text)
returns text language sql immutable set search_path = '' as $$
  select initcap(trim(regexp_replace(split_part(coalesce(correo, ''), '@', 1), '[._-]+', ' ', 'g')));
$$;

create or replace function public.es_editor()
returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.perfiles p where p.id = (select auth.uid()) and p.rol = 'editor');
$$;

-- Mezcla profunda de JSON: los objetos se combinan; listas y valores se reemplazan
create or replace function public.jsonb_deep_merge(a jsonb, b jsonb)
returns jsonb language plpgsql immutable set search_path = '' as $$
declare
  k text;
  v jsonb;
  r jsonb;
begin
  if a is null or b is null or jsonb_typeof(a) <> 'object' or jsonb_typeof(b) <> 'object' then
    return b;
  end if;
  r := a;
  for k, v in select e.key, e.value from jsonb_each(b) as e loop
    if r ? k then
      r := r || jsonb_build_object(k, public.jsonb_deep_merge(r -> k, v));
    else
      r := r || jsonb_build_object(k, v);
    end if;
  end loop;
  return r;
end $$;

-- Actualiza solo los campos enviados de un documento, en un paso atómico
create or replace function public.doc_update(p_col text, p_id text, p_patch jsonb)
returns jsonb language plpgsql security invoker set search_path = '' as $$
declare
  r jsonb;
begin
  if not public.es_editor() then
    raise exception 'Sin permiso de edición' using errcode = '42501';
  end if;
  update public.docs
     set data = public.jsonb_deep_merge(data, p_patch)
   where col = p_col and id = p_id
  returning jsonb_build_object('data', data, 'actualizado', actualizado) into r;
  if r is null then
    raise exception 'El registro no existe' using errcode = 'P0002';
  end if;
  return r;
end $$;

-- Crea (la primera vez) y devuelve el perfil de quien inicia sesión
create or replace function public.mi_perfil()
returns public.perfiles language plpgsql security definer set search_path = '' as $$
declare
  r public.perfiles;
  correo text := (select auth.jwt() ->> 'email');
begin
  if (select auth.uid()) is null then
    raise exception 'Sin sesión' using errcode = '42501';
  end if;
  insert into public.perfiles as p (id, email, nombre)
  values ((select auth.uid()), correo, public.nombre_desde_correo(correo))
  on conflict (id) do update set email = coalesce(excluded.email, p.email)
  returning * into r;
  return r;
end $$;

-- Consulta mínima que usa GitHub para que el proyecto gratuito no se pause
create or replace function public.ping()
returns timestamptz language sql stable set search_path = '' as $$
  select now();
$$;

-- Sello de fecha y autor en cada cambio
create or replace function public.docs_sello()
returns trigger language plpgsql set search_path = '' as $$
begin
  new.actualizado := now();
  new.actualizado_por := (select auth.uid());
  return new;
end $$;

drop trigger if exists docs_sello on public.docs;
create trigger docs_sello before insert or update on public.docs
  for each row execute function public.docs_sello();

-- 4. Seguridad: solo personas con sesión leen; solo editores escriben
alter table public.docs enable row level security;
alter table public.perfiles enable row level security;

drop policy if exists "docs: leer" on public.docs;
create policy "docs: leer" on public.docs
  for select to authenticated using (true);

drop policy if exists "docs: crear" on public.docs;
create policy "docs: crear" on public.docs
  for insert to authenticated with check ((select public.es_editor()));

drop policy if exists "docs: modificar" on public.docs;
create policy "docs: modificar" on public.docs
  for update to authenticated using ((select public.es_editor())) with check ((select public.es_editor()));

drop policy if exists "docs: borrar" on public.docs;
create policy "docs: borrar" on public.docs
  for delete to authenticated using ((select public.es_editor()));

drop policy if exists "perfiles: leer" on public.perfiles;
create policy "perfiles: leer" on public.perfiles
  for select to authenticated using (true);

drop policy if exists "perfiles: cambiar mi nombre" on public.perfiles;
create policy "perfiles: cambiar mi nombre" on public.perfiles
  for update to authenticated using (id = (select auth.uid())) with check (id = (select auth.uid()));

-- 5. Permisos explícitos (desde 2026 Supabase no los da por defecto)
revoke all on table public.docs, public.perfiles from anon, authenticated;
grant select, insert, update, delete on table public.docs to authenticated;
grant select on table public.perfiles to authenticated;
grant update (nombre) on table public.perfiles to authenticated;

revoke all on function public.nombre_desde_correo(text) from public, anon, authenticated;
revoke all on function public.es_editor() from public, anon, authenticated;
revoke all on function public.jsonb_deep_merge(jsonb, jsonb) from public, anon, authenticated;
revoke all on function public.doc_update(text, text, jsonb) from public, anon, authenticated;
revoke all on function public.mi_perfil() from public, anon, authenticated;
revoke all on function public.ping() from public, anon, authenticated;
revoke all on function public.docs_sello() from public, anon, authenticated;

grant execute on function public.es_editor() to authenticated;
grant execute on function public.jsonb_deep_merge(jsonb, jsonb) to authenticated;
grant execute on function public.doc_update(text, text, jsonb) to authenticated;
grant execute on function public.mi_perfil() to authenticated;
grant execute on function public.ping() to anon, authenticated;

-- 6. Cambios en vivo: cada pantalla se actualiza cuando otro usuario guarda
do $$
begin
  if exists (select 1 from pg_publication where pubname = 'supabase_realtime')
     and not exists (select 1 from pg_publication_tables
                     where pubname = 'supabase_realtime' and schemaname = 'public' and tablename = 'docs') then
    execute 'alter publication supabase_realtime add table public.docs';
  end if;
end $$;

-- 7. Perfiles de las personas ya creadas en Authentication > Users
insert into public.perfiles (id, email, nombre)
select u.id, u.email, public.nombre_desde_correo(u.email) from auth.users u
on conflict (id) do nothing;

-- 8. Datos de ejemplo: ocho proyectos ficticios para probar la plataforma.
--    Solo se cargan si la base está vacía. Se borran desde la pestaña Comité.
insert into public.docs (col, id, data)
select v.col, v.id, v.data::jsonb from (values
  ('config', 'main', $ej${"comite":"2027-04-14","corte":"2027-03-31","criterios":{"acuerdos":{"amarillo":0.8,"verde":1},"alcance":{"amarillo":0.9,"verde":1},"bloqueDecisiones":30,"costo":{"amarillo":0.05,"verde":0},"duracion":60,"impactoAlto":{"dias":10,"pct":0.05},"minPorProyecto":5,"plazo":{"amarillo":10,"verde":0},"tolerancia":0.1},"ejemplo":true,"mecanismos":["Innovación Abierta","Test Beds","Alianzas Estratégicas","Escalamiento Industrial"],"niveles":["Simplificada","Estándar","Compleja","Estratégica"],"pilares":[{"codigo":"DES","color":"#F18700","nombre":"Descarbonización"},{"codigo":"MIN","color":"#8D6E63","nombre":"Minería sostenible"},{"codigo":"H2V","color":"#1F6F8B","nombre":"Hidrógeno verde"},{"codigo":"LIT","color":"#7B5EA7","nombre":"Litio"}],"riesgos":[{"critico":true,"ejemplo":"Hitos, metas o plazos del Acuerdo, y el financiamiento de la siguiente etapa.","nombre":"El convenio o Corfo"},{"critico":true,"ejemplo":"Personas, permisos y cumplimiento legal o ambiental.","nombre":"La seguridad o la normativa"},{"critico":false,"ejemplo":"Metas del año del pilar o del portafolio.","nombre":"La meta del pilar"},{"critico":false,"ejemplo":"Confianza, aportes o decisiones de inversión del socio.","nombre":"La relación con el socio"},{"critico":false,"ejemplo":"Resultados que no cumplen el requisito o que hay que repetir.","nombre":"La calidad técnica"},{"critico":false,"ejemplo":"Imagen ante Corfo, los socios o la comunidad.","nombre":"La reputación del ITL"},{"critico":false,"ejemplo":"Personas o equipos ocupados más tiempo del previsto.","nombre":"Los recursos del equipo"}]}$ej$),
  ('proyectos', 'EJ-DES-01', $ej${"activo":true,"codigo":"EJ-DES-01","ejemplo":true,"ficha":{"alerta":false,"alertaMotivo":"","aspectos":[{"fecha":"2027-04-26","porque":"Es importado; si se atrasa, mueve el inicio del piloto.","que":"Llegada del analizador de gases","responsable":"JP Alfa"}],"corte":"2027-03-31","cuellos":[],"decisiones":[],"dims":{"acuerdos":{"a":2,"b":2},"alcance":{"a":4,"b":4},"bloqueos":{"a":0,"b":0},"costo":{"a":120000000,"b":118000000},"plazo":{"a":"2027-05-10","b":"2027-05-10"},"riesgos":{"a":0,"b":0}},"fechaRevision":"2027-04-09","frase":"Avanza según el plan; el piloto en hornos inicia en mayo.","hito":{"fecha":"2027-05-10","nombre":"Inicio del piloto en hornos","verifica":"Acta de inicio del piloto firmada."},"ilr":{"actual":null,"meta":null},"preparo":"JP Alfa","reviso":"Líder Descarbonización","trl":{"actual":null,"meta":null}},"jp":"JP Alfa","jpSocio":"Socio Alfa","lider":"Líder Descarbonización","mecanismo":"Alianzas Estratégicas","nivel":"Estándar","nombre":"Alfa – Captura de CO₂ en hornos","orden":1,"pilar":"DES"}$ej$),
  ('proyectos', 'EJ-DES-02', $ej${"activo":true,"codigo":"EJ-DES-02","ejemplo":true,"ficha":{"alerta":false,"alertaMotivo":"","aspectos":[],"corte":"2027-03-31","cuellos":[{"accion":"El proveedor confirmó el despacho para el 2 de abril; se adelantan las pruebas de software.","efecto":"Mueve una semana las pruebas de campo.","fecha":"2027-04-06","necesitaComite":"No","que":"Entrega de cargadores del proveedor","responsable":"JP Beta"}],"decisiones":[],"dims":{"acuerdos":{"a":5,"b":4},"alcance":{"a":5,"b":5},"bloqueos":{"a":1,"b":0},"costo":{"a":200000000,"b":206000000},"plazo":{"a":"2027-03-31","b":"2027-04-06"},"riesgos":{"a":1,"b":0}},"fechaRevision":"2027-04-09","frase":"Leve atraso por la entrega de cargadores; se recupera en abril sin apoyo del Comité.","hito":{"fecha":"2027-04-20","nombre":"Pruebas de campo con dos camiones","verifica":"Informe de pruebas con autonomía medida."},"ilr":{"actual":null,"meta":null},"preparo":"JP Beta","reviso":"Líder Descarbonización","trl":{"actual":null,"meta":null}},"jp":"JP Beta","jpSocio":"Socio Beta","lider":"Líder Descarbonización","mecanismo":"Escalamiento Industrial","nivel":"Compleja","nombre":"Beta – Electrificación de flota","orden":2,"pilar":"DES"}$ej$),
  ('proyectos', 'EJ-H2V-01', $ej${"activo":true,"codigo":"EJ-H2V-01","ejemplo":true,"ficha":{"alerta":true,"alertaMotivo":"El proveedor informó por escrito que no cumplirá la fecha de entrega del convenio.","aspectos":[],"corte":"2027-03-31","cuellos":[{"accion":"Se cotizó un proveedor alternativo con entrega en seis semanas.","efecto":"Atraso de diez semanas en la puesta en marcha.","fecha":"2027-04-20","necesitaComite":"Sí","que":"Proveedor del electrolizador sin capacidad de entrega","responsable":"JP Épsilon"}],"decisiones":[{"alternativas":"A) Cambiar de proveedor (+12 %, cuatro semanas de atraso). B) Esperar al actual (diez semanas).","corresponde":"No","fechaLimite":"2027-04-20","impacto":{"comoSeNota":"La demostración comprometida en el Acuerdo no llega a tiempo y se arriesga el financiamiento de la siguiente etapa.","costo":15000000,"dias":42,"hitos":2,"riesgo":"El convenio o Corfo"},"que":"Llevar al Comité Estratégico el cambio de proveedor","recomendacion":"A: protege la meta del Acuerdo; requiere financiamiento adicional."}],"dims":{"acuerdos":{"a":3,"b":3},"alcance":{"a":3,"b":2},"bloqueos":{"a":1,"b":1},"costo":{"a":300000000,"b":336000000},"plazo":{"a":"2027-05-14","b":"2027-06-11"},"riesgos":{"a":2,"b":1}},"fechaRevision":"2027-04-09","frase":"El proveedor del electrolizador no cumplirá la entrega; cambiarlo cuesta 12 % más.","hito":{"fecha":"2027-04-30","nombre":"Orden de compra al nuevo proveedor","verifica":"Decisión del Comité Estratégico y orden de compra emitida."},"ilr":{"actual":null,"meta":null},"preparo":"JP Épsilon","reviso":"Líder Hidrógeno","trl":{"actual":null,"meta":null}},"jp":"JP Épsilon","jpSocio":"Socio Épsilon","lider":"Líder Hidrógeno","mecanismo":"Escalamiento Industrial","nivel":"Estratégica","nombre":"Épsilon – Electrolizador demostrativo","orden":1,"pilar":"H2V"}$ej$),
  ('proyectos', 'EJ-H2V-02', $ej${"activo":true,"codigo":"EJ-H2V-02","ejemplo":true,"ficha":{"alerta":false,"alertaMotivo":"","aspectos":[],"corte":"2027-03-31","cuellos":[],"decisiones":[],"dims":{"acuerdos":{"a":1,"b":1},"alcance":{"a":6,"b":6},"bloqueos":{"a":0,"b":0},"costo":{"a":80000000,"b":79000000},"plazo":{"a":"2027-05-05","b":"2027-05-05"},"riesgos":{"a":0,"b":0}},"fechaRevision":"2027-04-09","frase":"Sin desviaciones; el informe final se entrega en mayo.","hito":{"fecha":"2027-05-05","nombre":"Informe final del estudio","verifica":"Informe aceptado por el receptor."},"ilr":{"actual":null,"meta":null},"preparo":"JP Zeta","reviso":"Líder Hidrógeno","trl":{"actual":null,"meta":null}},"jp":"JP Zeta","jpSocio":"Socio Zeta","lider":"Líder Hidrógeno","mecanismo":"Test Beds","nivel":"Simplificada","nombre":"Zeta – Estudio de almacenamiento","orden":2,"pilar":"H2V"}$ej$),
  ('proyectos', 'EJ-LIT-01', $ej${"activo":true,"codigo":"EJ-LIT-01","ejemplo":true,"ficha":{"alerta":false,"alertaMotivo":"","aspectos":[],"corte":"2027-03-31","cuellos":[{"accion":"Se diseñó el ensayo y se cotizaron los insumos.","efecto":"Sin un ensayo adicional se arriesga el hito de julio.","fecha":"2027-04-23","necesitaComite":"Sí","que":"Resultado parcial del ensayo de pureza","responsable":"JP Eta"}],"decisiones":[{"alternativas":"A) Usar la reserva (2 % del presupuesto). B) Postergar el ensayo al próximo trimestre.","corresponde":"Sí","fechaLimite":"2027-04-16","impacto":{"comoSeNota":"El ensayo se corre un mes y el hito de julio queda sin holgura.","costo":1800000,"dias":10,"hitos":1,"riesgo":"La meta del pilar"},"que":"Aprobar el uso de la reserva de contingencia para un ensayo adicional","recomendacion":"A: evita mover el hito de julio."}],"dims":{"acuerdos":{"a":3,"b":3},"alcance":{"a":10,"b":9},"bloqueos":{"a":1,"b":0},"costo":{"a":180000000,"b":183600000},"plazo":{"a":"2027-04-23","b":"2027-04-30"},"riesgos":{"a":0,"b":0}},"fechaRevision":"2027-04-09","frase":"Un ensayo adicional evita mover el hito de julio; se pide usar la reserva de contingencia.","hito":{"fecha":"2027-05-07","nombre":"Ensayo adicional de pureza","verifica":"Informe del ensayo con la pureza obtenida."},"ilr":{"actual":null,"meta":null},"preparo":"JP Eta","reviso":"Líder Litio","trl":{"actual":null,"meta":null}},"jp":"JP Eta","jpSocio":"Socio Eta","lider":"Líder Litio","mecanismo":"Alianzas Estratégicas","nivel":"Compleja","nombre":"Eta – Litio desde salmueras","orden":1,"pilar":"LIT"}$ej$),
  ('proyectos', 'EJ-LIT-02', $ej${"activo":true,"codigo":"EJ-LIT-02","ejemplo":true,"ficha":{"alerta":false,"alertaMotivo":"","aspectos":[{"fecha":"2027-04-19","porque":"Puede apoyar a Gamma tres semanas sin afectar la ruta crítica de Theta.","que":"Especialista compartido disponible en abril","responsable":"JP Theta"}],"corte":"2027-03-31","cuellos":[],"decisiones":[],"dims":{"acuerdos":{"a":2,"b":2},"alcance":{"a":5,"b":5},"bloqueos":{"a":0,"b":0},"costo":{"a":90000000,"b":88000000},"plazo":{"a":"2027-06-15","b":"2027-06-15"},"riesgos":{"a":0,"b":0}},"fechaRevision":"2027-04-09","frase":"Avanza según el plan y puede prestar al especialista compartido en abril.","hito":{"fecha":"2027-06-15","nombre":"Lote piloto de material catódico","verifica":"Certificado de análisis del lote."},"ilr":{"actual":null,"meta":null},"preparo":"JP Theta","reviso":"Líder Litio","trl":{"actual":null,"meta":null}},"jp":"JP Theta","jpSocio":"Socio Theta","lider":"Líder Litio","mecanismo":"Escalamiento Industrial","nivel":"Estándar","nombre":"Theta – Material catódico","orden":2,"pilar":"LIT"}$ej$),
  ('proyectos', 'EJ-MIN-01', $ej${"activo":true,"codigo":"EJ-MIN-01","ejemplo":true,"ficha":{"alerta":false,"alertaMotivo":"","aspectos":[{"fecha":"2027-04-26","porque":"Vence antes de la nueva fecha de aceptación.","que":"Garantía del proveedor del módulo","responsable":"JP Gamma"}],"corte":"2027-03-31","cuellos":[{"accion":"Se coordinó con el pilar; falta la asignación formal.","efecto":"El hito de aceptación se mueve más de dos semanas.","fecha":"2027-04-16","necesitaComite":"Sí","que":"Especialista compartido no disponible para repetir la prueba","responsable":"JP Gamma"}],"decisiones":[{"alternativas":"A) Repetir la prueba. B) Aceptar con 960 mediciones (no cumple el requisito).","corresponde":"Sí","fechaLimite":"2027-04-16","impacto":{"comoSeNota":"Se pierde la ventana del banco de pruebas: la aceptación pasa al próximo trimestre y el socio no puede usar el módulo.","costo":6000000,"dias":30,"hitos":1,"riesgo":"El convenio o Corfo"},"que":"Aprobar repetir la prueba y mover el hito de aceptación dos semanas","recomendacion":"A, cubriendo el mayor costo (8 %) con la reserva del proyecto."},{"alternativas":"A) Asignarlo desde Theta. B) Contratar un externo (cuatro semanas de demora).","corresponde":"Sí","fechaLimite":"2027-04-16","impacto":{"comoSeNota":"Un externo sin experiencia en el banco eleva el riesgo de que la prueba vuelva a fallar.","costo":4000000,"dias":7,"hitos":0,"riesgo":"La calidad técnica"},"que":"Asignar al especialista compartido por tres semanas","recomendacion":"A: Theta puede liberarlo sin afectar su ruta crítica."}],"dims":{"acuerdos":{"a":2,"b":2},"alcance":{"a":10,"b":9},"bloqueos":{"a":1,"b":1},"costo":{"a":100000000,"b":108000000},"plazo":{"a":"2027-04-16","b":"2027-04-30"},"riesgos":{"a":1,"b":0}},"fechaRevision":"2027-04-09","frase":"La prueba en sitio dio 960 de 980 mediciones válidas: hay que repetirla y mover el hito dos semanas.","hito":{"fecha":"2027-04-27","nombre":"Prueba en sitio repetida","verifica":"Al menos 980 mediciones válidas registradas."},"ilr":{"actual":null,"meta":null},"preparo":"JP Gamma","reviso":"Líder Minería","trl":{"actual":null,"meta":null}},"jp":"JP Gamma","jpSocio":"Socio Gamma","lider":"Líder Minería","mecanismo":"Test Beds","nivel":"Compleja","nombre":"Gamma – Módulo de datos del banco de pruebas","orden":1,"pilar":"MIN"}$ej$),
  ('proyectos', 'EJ-MIN-02', $ej${"activo":true,"codigo":"EJ-MIN-02","ejemplo":true,"ficha":{"alerta":false,"alertaMotivo":"","aspectos":[],"corte":"2027-03-31","cuellos":[],"decisiones":[],"dims":{"acuerdos":{"a":1,"b":1},"alcance":{"a":3,"b":3},"bloqueos":{"a":0,"b":0},"costo":{"a":150000000,"b":null},"plazo":{"a":"2027-04-30","b":null},"riesgos":{"a":null,"b":null}},"fechaRevision":"2027-04-09","frase":"Programación en ajuste con el socio; falta el pronóstico de plazo y costo.","hito":{"fecha":"2027-04-23","nombre":"Programación completa con el socio","verifica":"Programación cargada con responsables y dependencias."},"ilr":{"actual":null,"meta":null},"preparo":"JP Delta","reviso":"Líder Minería","trl":{"actual":null,"meta":null}},"jp":"JP Delta","jpSocio":"Socio Delta","lider":"Líder Minería","mecanismo":"Alianzas Estratégicas","nivel":"Estándar","nombre":"Delta – Relaves secos piloto","orden":2,"pilar":"MIN"}$ej$),
  ('acuerdos', 'ej-001', $ej${"comite":"2027-02-12","ejemplo":true,"estado":"Cumplido","evidencia":"Plan del proveedor","plazo":"2027-02-26","proyecto":"EJ-H2V-01","responsable":"JP Épsilon","texto":"Pedir al proveedor un plan de entrega con fechas comprometidas"}$ej$),
  ('acuerdos', 'ej-002', $ej${"comite":"2027-02-12","ejemplo":true,"estado":"Cumplido","evidencia":"Minuta firmada","plazo":"2027-03-05","proyecto":"EJ-MIN-02","responsable":"JP Delta","texto":"Acordar con el socio el alcance del piloto"}$ej$),
  ('acuerdos', 'ej-003', $ej${"comite":"2027-03-12","ejemplo":true,"estado":"Cumplido","evidencia":"Plan cargado en la plataforma","plazo":"2027-03-31","proyecto":"EJ-MIN-01","responsable":"JP Gamma","texto":"Presentar el plan de recuperación de la prueba en sitio"}$ej$),
  ('acuerdos', 'ej-004', $ej${"comite":"2027-03-12","ejemplo":true,"estado":"Cumplido","evidencia":"Carta del proveedor","plazo":"2027-03-24","proyecto":"EJ-H2V-01","responsable":"JP Épsilon","texto":"Pedir al proveedor un compromiso formal de fecha de entrega"}$ej$),
  ('acuerdos', 'ej-005', $ej${"comite":"2027-03-12","ejemplo":true,"estado":"Cumplido","evidencia":"Cotización recibida","plazo":"2027-04-05","proyecto":"EJ-H2V-01","responsable":"JP Épsilon","texto":"Cotizar un proveedor alternativo para el electrolizador"}$ej$),
  ('acuerdos', 'ej-006', $ej${"comite":"2027-03-12","ejemplo":true,"estado":"En curso","evidencia":"Correo del proveedor","plazo":"2027-03-31","proyecto":"EJ-DES-02","responsable":"JP Beta","texto":"Confirmar por escrito la fecha de despacho de los cargadores"}$ej$),
  ('acuerdos', 'ej-007', $ej${"comite":"2027-03-12","ejemplo":true,"estado":"En curso","evidencia":"Programación cargada en la plataforma","plazo":"2027-04-23","proyecto":"EJ-MIN-02","responsable":"JP Delta","texto":"Completar la programación con el socio"}$ej$),
  ('mensajes', 'DES', $ej${"comite":"2027-04-14","ejemplo":true,"texto":"Beta se recupera en abril sin necesitar al Comité, y Alfa inicia su piloto en mayo."}$ej$),
  ('mensajes', 'H2V', $ej${"comite":"2027-04-14","ejemplo":true,"texto":"Épsilon necesita que se escale el cambio de proveedor al Comité Estratégico. Zeta avanza sin desviaciones."}$ej$),
  ('mensajes', 'LIT', $ej${"comite":"2027-04-14","ejemplo":true,"texto":"Eta pide usar la reserva de contingencia para un ensayo adicional, y Theta puede prestar al especialista compartido."}$ej$),
  ('mensajes', 'MIN', $ej${"comite":"2027-04-14","ejemplo":true,"texto":"Gamma necesita al especialista compartido que Theta puede liberar; si no se decide hoy, la aceptación se corre un trimestre. Delta regulariza su programación antes del 23 de abril."}$ej$),
  ('historial', '2027-02-12', $ej${"corte":"2027-01-29","ejemplo":true,"fecha":"2027-02-12","mensajes":{},"proyectos":{"EJ-DES-01":{"alerta":"No","aspectos":["Llegada del analizador de gases"],"cuellos":[],"decisiones":[],"dims":{"acuerdos":"VERDE","alcance":"VERDE","bloqueos":"VERDE","costo":"VERDE","plazo":"VERDE","riesgos":"VERDE"},"frase":"Avanza según el plan y el analizador de gases ya está comprado.","global":"VERDE","hito":"Llegada del analizador de gases","hitoFecha":"2027-04-26","imp":"","impTxt":"","indice":1,"jp":"JP Alfa","lider":"Líder Descarbonización","nombre":"Alfa – Captura de CO₂ en hornos","pilar":"DES","preparo":"JP Alfa","reviso":"Líder Descarbonización","verifica":"Recepción conforme del equipo."},"EJ-DES-02":{"alerta":"No","aspectos":["Despacho de los cargadores"],"cuellos":[],"decisiones":[],"dims":{"acuerdos":"VERDE","alcance":"VERDE","bloqueos":"VERDE","costo":"VERDE","plazo":"VERDE","riesgos":"VERDE"},"frase":"Avanza según el plan; los cargadores llegan en marzo.","global":"VERDE","hito":"Recepción de los cargadores","hitoFecha":"2027-03-31","imp":"","impTxt":"","indice":1,"jp":"JP Beta","lider":"Líder Descarbonización","nombre":"Beta – Electrificación de flota","pilar":"DES","preparo":"JP Beta","reviso":"Líder Descarbonización","verifica":"Cargadores instalados y probados."},"EJ-H2V-01":{"alerta":"No","aspectos":[],"cuellos":["Plan de entrega del proveedor"],"decisiones":[],"dims":{"acuerdos":"VERDE","alcance":"VERDE","bloqueos":"AMARILLO","costo":"VERDE","plazo":"AMARILLO","riesgos":"AMARILLO"},"frase":"El proveedor del electrolizador informa atrasos, así que se le pidió un plan de entrega.","global":"AMARILLO","hito":"Plan de entrega del proveedor","hitoFecha":"2027-02-26","imp":"","impTxt":"","indice":0.75,"jp":"JP Épsilon","lider":"Líder Hidrógeno","nombre":"Épsilon – Electrolizador demostrativo","pilar":"H2V","preparo":"JP Épsilon","reviso":"Líder Hidrógeno","verifica":"Plan con fechas comprometidas."},"EJ-H2V-02":{"alerta":"No","aspectos":[],"cuellos":[],"decisiones":[],"dims":{"acuerdos":"VERDE","alcance":"VERDE","bloqueos":"VERDE","costo":"VERDE","plazo":"VERDE","riesgos":"VERDE"},"frase":"Sin desviaciones; el modelo de almacenamiento está en validación.","global":"VERDE","hito":"Informe de avance del estudio","hitoFecha":"2027-03-10","imp":"","impTxt":"","indice":1,"jp":"JP Zeta","lider":"Líder Hidrógeno","nombre":"Zeta – Estudio de almacenamiento","pilar":"H2V","preparo":"JP Zeta","reviso":"Líder Hidrógeno","verifica":"Informe aceptado por el receptor."},"EJ-LIT-01":{"alerta":"No","aspectos":[],"cuellos":[],"decisiones":[],"dims":{"acuerdos":"VERDE","alcance":"VERDE","bloqueos":"VERDE","costo":"VERDE","plazo":"VERDE","riesgos":"VERDE"},"frase":"El montaje del ensayo de pureza va según el plan.","global":"VERDE","hito":"Primer ensayo de pureza","hitoFecha":"2027-03-19","imp":"","impTxt":"","indice":1,"jp":"JP Eta","lider":"Líder Litio","nombre":"Eta – Litio desde salmueras","pilar":"LIT","preparo":"JP Eta","reviso":"Líder Litio","verifica":"Informe del primer ensayo."},"EJ-LIT-02":{"alerta":"No","aspectos":[],"cuellos":[],"decisiones":[],"dims":{"acuerdos":"VERDE","alcance":"VERDE","bloqueos":"VERDE","costo":"VERDE","plazo":"VERDE","riesgos":"VERDE"},"frase":"Avanza según el plan; el lote piloto se fabrica en junio.","global":"VERDE","hito":"Lote piloto de material catódico","hitoFecha":"2027-06-15","imp":"","impTxt":"","indice":1,"jp":"JP Theta","lider":"Líder Litio","nombre":"Theta – Material catódico","pilar":"LIT","preparo":"JP Theta","reviso":"Líder Litio","verifica":"Certificado de análisis del lote."},"EJ-MIN-01":{"alerta":"No","aspectos":["Prueba en sitio con el socio"],"cuellos":[],"decisiones":[],"dims":{"acuerdos":"VERDE","alcance":"VERDE","bloqueos":"VERDE","costo":"VERDE","plazo":"VERDE","riesgos":"VERDE"},"frase":"El módulo está instalado y la prueba en sitio se hace a comienzos de marzo.","global":"VERDE","hito":"Prueba en sitio","hitoFecha":"2027-03-05","imp":"","impTxt":"","indice":1,"jp":"JP Gamma","lider":"Líder Minería","nombre":"Gamma – Módulo de datos del banco de pruebas","pilar":"MIN","preparo":"JP Gamma","reviso":"Líder Minería","verifica":"Al menos 980 mediciones válidas."},"EJ-MIN-02":{"alerta":"No","aspectos":[],"cuellos":["Alcance del piloto por acordar con el socio"],"decisiones":[],"dims":{"acuerdos":"VERDE","alcance":"VERDE","bloqueos":"VERDE","costo":"VERDE","plazo":"AMARILLO","riesgos":"AMARILLO"},"frase":"El socio pidió ajustar el alcance del piloto, que se acordará en marzo.","global":"AMARILLO","hito":"Alcance acordado con el socio","hitoFecha":"2027-03-05","imp":"","impTxt":"","indice":0.8333333333333334,"jp":"JP Delta","lider":"Líder Minería","nombre":"Delta – Relaves secos piloto","pilar":"MIN","preparo":"JP Delta","reviso":"Líder Minería","verifica":"Minuta firmada con el alcance."}}}$ej$),
  ('historial', '2027-03-12', $ej${"corte":"2027-02-26","ejemplo":true,"fecha":"2027-03-12","mensajes":{},"proyectos":{"EJ-DES-01":{"alerta":"No","aspectos":["Llegada del analizador de gases"],"cuellos":[],"decisiones":[],"dims":{"acuerdos":"VERDE","alcance":"VERDE","bloqueos":"VERDE","costo":"VERDE","plazo":"VERDE","riesgos":"VERDE"},"frase":"Avanza según el plan y el piloto en hornos parte en mayo.","global":"VERDE","hito":"Inicio del piloto en hornos","hitoFecha":"2027-05-10","imp":"","impTxt":"","indice":1,"jp":"JP Alfa","lider":"Líder Descarbonización","nombre":"Alfa – Captura de CO₂ en hornos","pilar":"DES","preparo":"JP Alfa","reviso":"Líder Descarbonización","verifica":"Acta de inicio del piloto firmada."},"EJ-DES-02":{"alerta":"No","aspectos":[],"cuellos":["Despacho de los cargadores atrasado"],"decisiones":[],"dims":{"acuerdos":"VERDE","alcance":"VERDE","bloqueos":"AMARILLO","costo":"VERDE","plazo":"AMARILLO","riesgos":"AMARILLO"},"frase":"El proveedor atrasó el despacho de los cargadores, por lo que se pidió confirmar la nueva fecha por escrito.","global":"AMARILLO","hito":"Pruebas de campo con dos camiones","hitoFecha":"2027-04-20","imp":"","impTxt":"","indice":0.75,"jp":"JP Beta","lider":"Líder Descarbonización","nombre":"Beta – Electrificación de flota","pilar":"DES","preparo":"JP Beta","reviso":"Líder Descarbonización","verifica":"Informe de pruebas con la autonomía medida."},"EJ-H2V-01":{"alerta":"No","aspectos":[],"cuellos":["Proveedor sin fecha comprometida"],"decisiones":[{"que":"Autorizar que se cotice un proveedor alternativo","quien":"Comité de Seguimiento"}],"dims":{"acuerdos":"VERDE","alcance":"AMARILLO","bloqueos":"ROJO","costo":"AMARILLO","plazo":"ROJO","riesgos":"ROJO"},"frase":"El proveedor no confirma la fecha de entrega, así que se le pidió un compromiso formal.","global":"ROJO","hito":"Compromiso formal del proveedor","hitoFecha":"2027-03-24","imp":"ALTO","impTxt":"Se atrasa 30 días y deja 1 hito en riesgo. Riesgo principal: el convenio o Corfo.","indice":0.3333333333333333,"jp":"JP Épsilon","lider":"Líder Hidrógeno","nombre":"Épsilon – Electrolizador demostrativo","pilar":"H2V","preparo":"JP Épsilon","reviso":"Líder Hidrógeno","verifica":"Carta del proveedor con la fecha comprometida."},"EJ-H2V-02":{"alerta":"No","aspectos":[],"cuellos":[],"decisiones":[],"dims":{"acuerdos":"VERDE","alcance":"VERDE","bloqueos":"VERDE","costo":"VERDE","plazo":"VERDE","riesgos":"VERDE"},"frase":"Sin desviaciones; el informe final se entrega en mayo.","global":"VERDE","hito":"Informe final del estudio","hitoFecha":"2027-05-05","imp":"","impTxt":"","indice":1,"jp":"JP Zeta","lider":"Líder Hidrógeno","nombre":"Zeta – Estudio de almacenamiento","pilar":"H2V","preparo":"JP Zeta","reviso":"Líder Hidrógeno","verifica":"Informe aceptado por el receptor."},"EJ-LIT-01":{"alerta":"No","aspectos":["Resultado del primer ensayo de pureza"],"cuellos":[],"decisiones":[],"dims":{"acuerdos":"VERDE","alcance":"VERDE","bloqueos":"VERDE","costo":"VERDE","plazo":"VERDE","riesgos":"VERDE"},"frase":"El primer ensayo de pureza está en curso y sus resultados llegan en abril.","global":"VERDE","hito":"Resultado del ensayo de pureza","hitoFecha":"2027-04-09","imp":"","impTxt":"","indice":1,"jp":"JP Eta","lider":"Líder Litio","nombre":"Eta – Litio desde salmueras","pilar":"LIT","preparo":"JP Eta","reviso":"Líder Litio","verifica":"Informe con la pureza obtenida."},"EJ-LIT-02":{"alerta":"No","aspectos":["Disponibilidad del especialista compartido"],"cuellos":[],"decisiones":[],"dims":{"acuerdos":"VERDE","alcance":"VERDE","bloqueos":"VERDE","costo":"VERDE","plazo":"VERDE","riesgos":"VERDE"},"frase":"Avanza según el plan y podría liberar al especialista compartido en abril.","global":"VERDE","hito":"Lote piloto de material catódico","hitoFecha":"2027-06-15","imp":"","impTxt":"","indice":1,"jp":"JP Theta","lider":"Líder Litio","nombre":"Theta – Material catódico","pilar":"LIT","preparo":"JP Theta","reviso":"Líder Litio","verifica":"Certificado de análisis del lote."},"EJ-MIN-01":{"alerta":"No","aspectos":[],"cuellos":["Mediciones bajo el requisito en la prueba en sitio"],"decisiones":[],"dims":{"acuerdos":"VERDE","alcance":"VERDE","bloqueos":"AMARILLO","costo":"AMARILLO","plazo":"AMARILLO","riesgos":"AMARILLO"},"frase":"La prueba en sitio tuvo observaciones y el equipo prepara un plan de recuperación.","global":"AMARILLO","hito":"Plan de recuperación de la prueba","hitoFecha":"2027-03-31","imp":"","impTxt":"","indice":0.6666666666666666,"jp":"JP Gamma","lider":"Líder Minería","nombre":"Gamma – Módulo de datos del banco de pruebas","pilar":"MIN","preparo":"JP Gamma","reviso":"Líder Minería","verifica":"Plan cargado en la plataforma."},"EJ-MIN-02":{"alerta":"No","aspectos":[],"cuellos":["Programación pendiente con el socio"],"decisiones":[],"dims":{"acuerdos":"VERDE","alcance":"VERDE","bloqueos":"AMARILLO","costo":"VERDE","plazo":"AMARILLO","riesgos":"VERDE"},"frase":"El alcance quedó acordado, pero falta completar la programación con el socio.","global":"AMARILLO","hito":"Programación completa con el socio","hitoFecha":"2027-04-23","imp":"","impTxt":"","indice":0.8333333333333334,"jp":"JP Delta","lider":"Líder Minería","nombre":"Delta – Relaves secos piloto","pilar":"MIN","preparo":"JP Delta","reviso":"Líder Minería","verifica":"Programación cargada con responsables y dependencias."}}}$ej$)
) as v (col, id, data)
where not exists (select 1 from public.docs);

-- Listo. Verifique abajo el mensaje «Success. No rows returned».
