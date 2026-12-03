const $=selector=>document.querySelector(selector);
const esc=value=>String(value??'').replace(/[&<>"']/g,char=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[char]));
const svg=id=>`<svg aria-hidden="true"><use href="#${id}"/></svg>`;
const time=value=>new Date(value).toLocaleString('es-AR',{dateStyle:'short',timeStyle:'short'});
let state=null,currentId=null,formId=null,formRevision=null,settingsRevision=null,updateAction='update',noticeTimer,reviewId=null,reviewVersion=null,releaseRequest=0;
const put=(selector,html)=>{const node=$(selector);if(node.innerHTML!==html)node.innerHTML=html};
function notify(message){$('#toast').textContent=message;$('#toast').classList.add('visible');clearTimeout(noticeTimer);noticeTimer=setTimeout(()=>$('#toast').classList.remove('visible'),6000)}
function project(){return state?.projects.find(item=>item.id===currentId)}
function errorAt(selector,message){$(selector).textContent=message;$(selector).hidden=!message}
const actionNames={automatic:'Comprobación automática',check:'Comprobar imágenes',save:'Guardar configuración',settings:'Guardar ajustes',update:'Actualizar proyecto',retry:'Reintentar actualización',recover:'Recuperar operación',remove:'Quitar proyecto',discover:'Leer servicios'};
const statusNames={queued:'Pendiente',running:'En curso',done:'Completada',error:'Fallida',cancelled:'Cancelada'};
function renderQueue(){
 const jobs=state.jobs||[],pending=jobs.filter(j=>j.status==='queued');
 $('#queue-panel').hidden=!jobs.length&&!state.busy;
 $('#queue-summary').textContent=`${pending.length} pendientes · Se ejecutan de a una. Se descartan al reiniciar Hestia.`;
 const active=jobs.filter(j=>['queued','running'].includes(j.status));
 const recent=jobs.filter(j=>!['queued','running'].includes(j.status)).slice(-5).reverse();
 put('#queue-list',[...active,...recent].map(j=>`<li class="job-row"><div><strong>${esc(actionNames[j.action]||j.action)}</strong><small>${esc(j.target||'Monitor')} · ${esc(time(j.created_at))}</small>${j.error?`<p class="job-error">${esc(j.error)}</p>`:''}</div><span class="job-status">${esc(statusNames[j.status])}${j.status==='queued'?` · ${pending.findIndex(p=>p.id===j.id)+1} en cola`:''}</span>${j.status==='queued'?`<button class="quiet" data-cancel-job="${esc(j.id)}" aria-label="Cancelar ${esc(actionNames[j.action]||j.action)}">Cancelar</button>`:''}</li>`).join(''));
}
function render(){
 if(!state)return;
 if(!state.projects.some(item=>item.id===currentId))currentId=state.projects[0]?.id||null;
 const p=project(),busy=!!state.busy;
 renderQueue();
 put('#project-list',state.projects.map(item=>`<button class="project-button" data-project="${esc(item.id)}" ${item.id===currentId?'aria-current="page"':''}>${svg('boxes')}<span>${esc(item.config.name)}</span></button>`).join(''));
 $('#monitor-state').textContent=busy?'Operación en curso':state.settings.automatic?'Monitor activo':'Monitor pausado';
 $('#operation').hidden=!busy&&!state.recovery_pending;
 put('#operation',state.recovery_pending?`Hay una recuperación pendiente. <button id="recover" class="secondary" >Recuperar operación pendiente</button>`:busy?`${esc(actionNames[state.busy.action]||'Operación')} en curso. Podés enviar cambios; se aplicarán cuando termine.`:'');
 errorAt('#connection-error',state.config_error||'');$('#empty').hidden=!!p;$('#project-content').hidden=!p;
 $('#add-project').disabled=false;$('#global-settings').disabled=false;
 if(!p){$('#breadcrumb').textContent='Sin proyectos';return}
 $('#project-title').textContent=p.config.name;$('#breadcrumb').textContent=p.config.name;
 $('#project-subtitle').textContent=p.kind==='compose'?`Docker Compose · ${p.config.project_name}`:'Contenedor independiente';
 const check=p.check;
 $('#pending-release').hidden=!check?.repository||!check?.version;
 $('#pending-release').dataset.release=check?.version||'';
 $('#pending-release').textContent=`Ver cambios de ${check?.version||''}`;
 $('#update-callout').hidden=!p.error&&!check;
 $('#update-title').textContent=p.error?'El proyecto requiere atención':check?.status==='available'?'Hay una actualización disponible':check?.status==='blocked'?'Actualización detenida para revisión':'Proyecto comprobado';
 $('#update-copy').textContent=p.error||check?.message||'';
 $('#review-update').textContent=check?.status==='available'?'Revisar actualización':'Ver documentación';
 $('#review-update').disabled=false;
 put('#services',p.services.map(service=>{const healthy=service.health==='healthy'&&service.state==='running';const label=service.state==='unavailable'?'No disponible':service.state!=='running'?service.state:service.health==='none'?'Sin healthcheck':({'healthy':'Saludable','unhealthy':'No saludable','starting':'Iniciando'})[service.health]||service.health;return `<div class="service-grid service-row"><div class="service-name">${svg('boxes')}<div><strong>${esc(service.name)}</strong><div class="image-ref">${esc(service.channel)}</div></div></div><span class="version">${esc(service.version||p.version||'—')}${service.repository&&service.version?`<button class="quiet release-link" data-release="${esc(service.version)}">Ver cambios<span class="sr-only"> de ${esc(service.name)}</span></button>`:''}</span><span class="state ${healthy?'':'pending'}"><span class="dot"></span>${esc(label)}</span></div>`}).join(''));
 $('#service-summary').textContent=p.kind==='compose'?'Actualización coordinada de los servicios seleccionados.':'Solo se gestiona este contenedor.';
 $('#service-note').textContent=p.kind==='compose'?`${p.config.file} · ${p.config.directory}`:'Hestia conserva puertos, variables personalizadas, volúmenes y política de reinicio.';
 $('#retry').hidden=!p.failed;$('#retry').disabled=false;
 $('#automatic').checked=p.config.enabled!==false;$('#automatic').disabled=false;
 const channels=p.services.map(s=>s.channel.split(':').pop());$('#channel-label').textContent=[...new Set(channels)].join(', ');
 $('.policy-main p').textContent=state.settings.automatic?(p.kind==='compose'?'Buscar versiones compatibles y actualizar los servicios juntos.':'Buscar nuevas imágenes y actualizar este contenedor.'):'El monitor está pausado desde Ajustes. Podés comprobar y actualizar manualmente.';
 $('#interval-label').textContent=`cada ${state.settings.interval} s`;
 $('#schema-label').textContent=p.config.compatibility||'No aplica';$('#configure').disabled=false;$('#check').disabled=false;
 const events=state.events.filter(event=>!event.target||event.target===currentId);
 put('#activity-list',events.slice(0,5).map(event=>`<li>${svg('clock')}<div>${esc(event.message)}<small>${esc(event.action)}</small></div><time>${esc(time(event.time))}</time></li>`).join('')||'<li>No hay actividad registrada para este proyecto.</li>');
}
async function refresh(){try{const response=await fetch('/api/state',{cache:'no-store'});if(!response.ok)throw Error('No se pudo leer el estado del monitor.');state=await response.json();render();return state}catch(error){errorAt('#connection-error',error.message);throw error}}
async function action(name,payload,onAccepted){
 if(!state)throw Error('Esperá a que se conecte el monitor.');
 const token=state.token;
 const response=await fetch(`/api/actions/${name}`,{method:'POST',headers:{'Content-Type':'application/json','X-Hestia-Token':state.token},body:JSON.stringify(payload)});
 const data=await response.json();if(!response.ok)throw Error(data.error||'No se pudo enviar la acción.');
 notify('Solicitud en cola. Se ejecutará al terminar las operaciones anteriores.');
 onAccepted?.();
 await refresh();
 const deadline=Date.now()+1200000;
 while(Date.now()<deadline){await new Promise(resolve=>setTimeout(resolve,1000));await refresh();if(state.token!==token)throw Error('Hestia se reinició. Revisá el estado antes de volver a enviar la solicitud.');const response=await fetch(`/api/jobs/${data.job_id}`);const job=await response.json();if(!response.ok)throw Error(job.error);if(job.status==='error')throw Error(job.error);if(job.status==='cancelled')throw Error('Solicitud cancelada.');if(job.status==='done')return job.result}
 throw Error('La operación sigue pendiente. Revisá la actividad del monitor antes de volver a ejecutarla.');
}
function handle(task){task().catch(error=>notify(error.message))}
let preferredTheme;try{preferredTheme=localStorage.getItem('hestia-theme')}catch{}
document.documentElement.dataset.theme=preferredTheme||(matchMedia('(prefers-color-scheme:dark)').matches?'dark':'light');
$('#theme').addEventListener('click',()=>{const theme=document.documentElement.dataset.theme==='dark'?'light':'dark';document.documentElement.dataset.theme=theme;try{localStorage.setItem('hestia-theme',theme)}catch{}});
document.querySelectorAll('.close').forEach(button=>button.addEventListener('click',()=>button.closest('dialog').close()));
$('#project-list').addEventListener('click',event=>{const button=event.target.closest('[data-project]');if(button){currentId=button.dataset.project;render()}});
$('#check').addEventListener('click',()=>handle(async()=>{await action('check',{id:currentId});notify('Comprobación completada. Se descargaron las imágenes sin reemplazar los contenedores.')}));
$('#automatic').addEventListener('change',event=>{const p=project();const enabled=event.target.checked;handle(async()=>{try{await action('save',{id:p.id,revision:state.revision,target:{...p.config,kind:p.kind,enabled}});notify(enabled?'Actualizaciones automáticas habilitadas.':'Proyecto pausado. Los contenedores siguen funcionando.')}catch(error){render();throw error}})});
function showConfig(edit){
 const p=edit?project():null;formId=p?.id||null;formRevision=state.revision;$('#config-form').reset();$('#config-title').textContent=p?'Configurar proyecto':'Agregar proyecto';
 const c=p?.config||{};$('#config-kind').value=p?.kind||'container';$('#config-kind').disabled=!!p;$('#config-name').value=c.name||'';$('#config-image').value=c.image||'';
 for(const [field,key,fallback] of [['project','project_name',''],['directory','directory',''],['file','file','compose.production.yaml'],['env','env_file','.env.production'],['version','version_variable','PRESUPUESTADOR_VERSION'],['schema','compatibility','']])$(`#config-${field}`).value=c[key]||fallback;
 $('#config-enabled').checked=p?c.enabled!==false:false;$('#remove-project').hidden=!p;$('#schema-ack').checked=false;$('#discover-status').textContent='';errorAt('#config-error','');
 showServices(Object.entries(c.services||{}).map(([name,channel])=>({name,channel,eligible:true})));toggleKind();$('#config-dialog').showModal();
}
function toggleKind(){const compose=$('#config-kind').value==='compose';$('#compose-fields').hidden=!compose;$('#container-fields').hidden=compose;$('#config-image').required=!compose;for(const field of ['project','directory','file','env','version','schema'])$(`#config-${field}`).required=compose}
function showServices(services){put('#config-services',services.map(service=>`<div class="service-field"><label class="check-row"><input type="checkbox" data-service="${esc(service.name)}" ${service.eligible?'checked':'disabled'}>${esc(service.name)}</label><input aria-label="Imagen de seguimiento de ${esc(service.name)}" data-channel="${esc(service.name)}" value="${esc(service.channel)}" ${service.eligible?'':'disabled'}>${service.eligible?'':'<small>Excluido: sin imagen, sin healthcheck o reservado a un perfil.</small>'}</div>`).join(''))}
function readTarget(){const target={kind:$('#config-kind').value,name:$('#config-name').value.trim(),enabled:$('#config-enabled').checked};if(target.kind==='container'){target.image=$('#config-image').value.trim();return target}for(const [field,key] of [['project','project_name'],['directory','directory'],['file','file'],['env','env_file'],['version','version_variable'],['schema','compatibility']])target[key]=$(`#config-${field}`).value.trim();target.services={};document.querySelectorAll('[data-service]:checked').forEach(input=>{const channel=[...document.querySelectorAll('[data-channel]')].find(node=>node.dataset.channel===input.dataset.service);target.services[input.dataset.service]=channel.value.trim()});return target}
$('#config-kind').addEventListener('change',toggleKind);
$('#configure').addEventListener('click',()=>showConfig(true));$('#add-project').addEventListener('click',()=>showConfig(false));$('#empty-add').addEventListener('click',()=>showConfig(false));
$('#discover').addEventListener('click',async()=>{const button=$('#discover');button.disabled=true;errorAt('#config-error','');$('#discover-status').textContent='Leyendo Compose en el servidor…';try{const result=await action('discover',{target:readTarget()});showServices(result.services);$('#discover-status').textContent=`Versión configurada: ${result.version}. Revisá las imágenes de seguimiento antes de guardar.`}catch(error){errorAt('#config-error',error.message);$('#discover-status').textContent=''}finally{button.disabled=false}});
$('#config-form').addEventListener('submit',async event=>{event.preventDefault();$('#save-config').disabled=true;errorAt('#config-error','');try{await action('save',{id:formId,revision:formRevision,target:readTarget(),acknowledge_schema:$('#schema-ack').checked},()=>{$('#config-dialog').close();$('#save-config').disabled=false});notify('Configuración guardada con respaldo.')}catch(error){errorAt('#config-error',error.message);notify(error.message)}finally{$('#save-config').disabled=false}});
$('#global-settings').addEventListener('click',()=>{settingsRevision=state.revision;$('#setting-interval').value=state.settings.interval;$('#setting-health').value=state.settings.health_timeout;$('#setting-stop').value=state.settings.stop_timeout;$('#setting-automatic').checked=state.settings.automatic;errorAt('#settings-error','');$('#settings-dialog').showModal()});
$('#settings-form').addEventListener('submit',async event=>{event.preventDefault();const button=event.submitter;button.disabled=true;try{await action('settings',{revision:settingsRevision,interval:Number($('#setting-interval').value),health_timeout:Number($('#setting-health').value),stop_timeout:Number($('#setting-stop').value),automatic:$('#setting-automatic').checked},()=>{$('#settings-dialog').close();button.disabled=false});notify('Ajustes guardados con respaldo.')}catch(error){errorAt('#settings-error',error.message);notify(error.message)}finally{button.disabled=false}});
$('#review-update').addEventListener('click',()=>{const p=project();if(p.check?.status!=='available'){location.href='/docs.html#compatibilidad';return}updateAction='update';reviewId=p.id;reviewVersion=p.check.version;$('#review-title').textContent='Actualizar proyecto';$('#review-copy').textContent=`Se actualizará ${p.config.name}${p.check.version?' a '+p.check.version:''}.`;$('#review-ack').checked=false;$('#apply-update').disabled=true;$('#apply-update').textContent='Actualizar';$('#review-dialog').showModal()});
$('#review-ack').addEventListener('change',event=>$('#apply-update').disabled=!event.target.checked);
$('#apply-update').addEventListener('click',()=>{if(!$('#review-ack').checked)return;const id=reviewId,name=updateAction,expected_version=reviewVersion;$('#review-dialog').close();handle(async()=>{await action(name,{id,confirm:true,expected_version});notify('Operación completada. Revisá el estado de los servicios.')})});
$('#remove-project').addEventListener('click',()=>$('#remove-dialog').showModal());
$('#confirm-remove').addEventListener('click',()=>handle(async()=>{await action('remove',{id:formId,revision:formRevision},()=>{$('#remove-dialog').close();$('#config-dialog').close()});notify('Proyecto quitado de Hestia. Sus contenedores siguen intactos.')}));
$('#logs').addEventListener('click',()=>{const events=state.events.filter(event=>!event.target||event.target===currentId);$('#log-output').textContent=events.map(event=>`[${time(event.time)}] ${event.action}\n${event.message}`).join('\n\n')||'Sin eventos registrados.';$('#logs-dialog').showModal()});
function reviewSpecial(action,title,copy){updateAction=action;reviewId=currentId;reviewVersion=null;$('#review-title').textContent=title;$('#review-copy').textContent=copy;$('#review-ack').checked=false;$('#apply-update').disabled=true;$('#apply-update').textContent='Confirmar';$('#review-dialog').showModal()}
$('#retry').addEventListener('click',()=>reviewSpecial('retry','Reintentar actualización','Se volverá a intentar la imagen que falló. Continuá únicamente después de corregir la causa.'));
$('#operation').addEventListener('click',event=>{if(event.target.closest('#recover'))reviewSpecial('recover','Recuperar operación pendiente','Hestia intentará completar la recuperación registrada, sin iniciar actualizaciones nuevas.')});
handle(refresh);setInterval(()=>refresh().catch(()=>{}),2500);

$('#queue-list').addEventListener('click',event=>{const button=event.target.closest('[data-cancel-job]');if(!button)return;handle(async()=>{const response=await fetch(`/api/jobs/${button.dataset.cancelJob}/cancel`,{method:'POST',headers:{'Content-Type':'application/json','X-Hestia-Token':state.token},body:'{}'});const result=await response.json();if(!response.ok)throw Error(result.error);await refresh();notify('Solicitud pendiente cancelada.')})});
document.addEventListener('click',event=>{const button=event.target.closest('[data-release]');if(!button)return;handle(async()=>{
 const id=currentId,version=button.dataset.release,request=++releaseRequest;
 $('#release-title').textContent=`Cambios de ${version}`;$('#release-body').textContent='Consultando las notas de GitHub…';$('#release-url').hidden=true;$('#release-dialog').showModal();
 try{const response=await fetch(`/api/releases?${new URLSearchParams({project:id,version})}`);const data=await response.json();if(request!==releaseRequest)return;if(!response.ok)throw Error(data.error);$('#release-body').textContent=data.status==='available'?data.body:data.message;$('#release-url').href=data.url;$('#release-url').hidden=false}
 catch(error){if(request===releaseRequest)$('#release-body').textContent=error.message}
})});
