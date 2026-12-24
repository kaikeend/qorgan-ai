const $ = s => document.querySelector(s)
const page = $('#page')
const routes = ['overview','investigation','lab','audit']
const titles = ['Обзор и инциденты','Расследование','Лаборатория','Карантин и аудит']
const paths = [
 'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
 'M17 10a7 7 0 1 1-14 0 7 7 0 0 1 14 0ZM15 15l6 6M6 10h2l2-3 2 6 2-3',
 'M8 3h8M10 3v7L4 19q-1 2 2 2h12q3 0 2-2l-6-9V3M7 15h10',
 'M12 2 3 6v6q0 6 9 10 9-4 9-10V6zM8 12l3 3 5-6',
 'M4 4h16v12H4zM8 20h8M12 16v4',
 'M12 3 2 21h20zM12 9v5m0 3v.1',
 'M12 7v6l4 2M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0',
 'M12 3v12m-5-5 5 5 5-5M4 16v5h16v-5',
 'M20 10a8 8 0 1 0-1 7M20 4v6h-6',
 'M7 4l13 8-13 8z',
 'M3 12h5l3-8 4 16 2-8h4',
 'M3 5h18v6H3zM3 14h18v6H3zM6 8h2M6 17h2'
]
const icon = i => `<svg aria-hidden="true" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="${paths[i]}"/></svg>`
const esc = v => String(v ?? '—').replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;')
const pre = data => `<pre>${esc(JSON.stringify(data,null,2))}</pre>`
const labels = {attack:'Атака',false_positive:'Ложное срабатывание',needs_review:'Нужна проверка',pending:'Ожидает решения',completed:'Завершено',rejected:'Отклонено',cancelled:'Отменено',new:'Новый',investigating:'Анализ',running:'Анализ',restored:'Восстановлен',quarantined:'В карантине'}
const verdicts = ['attack','false_positive','needs_review']
const badge = (v,size='') => `<span class="badge ${esc(v)} ${size}"><i class="dot"></i>${esc(labels[v] || v)}</span>`
const rules = {mass_change:'Массовое изменение файлов',protected_config:'Изменение конфигурации',archive_transfer:'Передача архива',file_integrity:'Нарушение целостности',integrity_unavailable:'Проверка целостности недоступна'}
const date = v => new Date(v).toLocaleString('ru-RU')
const inc = id => `INC-${String(id).padStart(3,'0')}`
const jump = id => `<a class="link mono" href="#investigation/${id}">${inc(id)}</a>`
const sleep = ms => new Promise(resolve => setTimeout(resolve,ms))
const table = (headers,body,empty='Нет записей') => `<div class="scroll"><table><thead><tr>${headers.map(h=>`<th>${h}</th>`).join('')}</tr></thead><tbody>${body || `<tr><td colspan="${headers.length}" class="empty">${empty}</td></tr>`}</tbody></table></div>`
const button = (action,text,cls='') => `<button class="${cls}" data-do="${action}">${text}</button>`
const file = (path,text) => `<a class="btn" download href="/api/${path}">${icon(7)}${text}</a>`
let follow=false
let version=0, current='', busy=false, activeJob=0, tab=0, selected='', start=0, notice, socket
let lastLLM='', config={}, lastProvider='', lastResult={}, query='', filter='', auditText=''
const live = new Map()
function toast(text){
 clearTimeout(notice)
 $('#toast').textContent=text
 $('#toast').hidden=false
 notice=setTimeout(()=>$('#toast').hidden=true,5000)
}
async function api(path,data){
 const res=await fetch('/api/'+path,data===undefined?{cache:'no-store'}:{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)})
 if(!res.ok){
  const detail=(await res.json().catch(()=>({}))).detail
  throw Error(typeof detail==='string'?detail:'Ошибка запроса '+res.status)
 }
 return res.json()
}
const post=(path,data={})=>api(path,data)
function statusLLM(status){
 const names={unchecked:'Статус не проверен',connected:'Connected',local_mode:'Local Analysis Mode',key_required:'API Key Required',unavailable:'Недоступен',checking:'Проверка…'}
 $('#llm').innerHTML=`<span class="${status}"><i class="dot"></i></span> ${esc(config.provider==='groq'?'Groq':'DeepSeek')} · ${esc(names[status]||status)}<small>${esc(config.model)}</small>`
 lastLLM=status
}
async function health(){
 try{
  const settings=await api('settings')
  $('#backend').innerHTML='<span class="green"><i class="dot"></i></span> Backend · Онлайн'
  config=settings
  const key=[config.provider,config.model,config.llm_status].join('/')
  if(lastProvider!==key){
   lastProvider=key
   statusLLM(config.llm_status)
   if(config.llm_status==='unchecked') await check()
  }
 }catch{
  $('#backend').textContent='Backend · Нет связи'
  lastProvider=''
  $('#llm').textContent='Статус LLM неизвестен'
 }
}
async function check(){
 if(lastLLM==='checking')return
 statusLLM('checking')
 try{ statusLLM((await post('llm/test')).status) }catch{statusLLM('unavailable')}
}
$('nav').innerHTML=routes.map((r,i)=>`<a href="#${r}">${icon(i)}${titles[i]}</a>`).join('')
async function render(){
 const v=++version
 const [route,arg]=location.hash.slice(1).split('/')
 const index=Math.max(0,routes.indexOf(route))
 current=routes[index]
 start=0
 document.querySelectorAll('nav a').forEach((a,i)=>a.classList.toggle('active',i===index))
 $('header').innerHTML=`<h1>${titles[index]}</h1><div class="tools">${button('refresh',icon(8)+' Обновить')}${index===0?'<a class="btn primary" href="#lab">'+icon(2)+' Лаборатория</a>':''}</div>`
 try{
  await [overview,investigation,lab,audit][index](v,Number(arg))
 }catch(e){if(v===version)page.innerHTML=`<div class="card">${esc(e.message)}</div>`}
}
async function overview(v){
 const [k,items,d]=await Promise.all(['dashboard','incidents','diagnostics'].map(x=>api(x)))
 if(v!==version)return
 const metrics=[['Инциденты',k.incidents,10,'blue'],['Атаки',k.attacks,5,'red'],['На согласовании',k.pending,6,'amber'],['Устройства',k.devices,4,'green']]
 const sources=[['processes','Процессы',10],['network','Сеть',11],['Security','Security Log',3],['Microsoft-Windows-Sysmon/Operational','Sysmon',4]]
 const counts=verdicts.map(x=>items.filter(i=>i.verdict===x).length)
 const total=counts.reduce((a,b)=>a+b,0)
 let offset=0
 const bars=counts.map((n,i)=>{
  const width=n*100/(total||1)
  const rect=`<rect x="${offset}%" width="${width}%" height="12" class="${verdicts[i]}" fill="currentColor"/>`
  offset+=width
  return rect
 }).join('')
 page.innerHTML=`<div class="grid four">${metrics.map(([title,count,id,color])=>`<section class="card metric"><span class="tile ${color}">${icon(id)}</span><div><small>${title}</small><b>${count}</b></div></section>`).join('')}</div>
 <div class="grid two"><section class="card"><h2>Источники данных</h2><div class="sources">${sources.map(([key,title,id])=>{
 const ok=['collected','empty'].includes(d[key].status)
 return `<div class="source" title="${esc(d[key].reason||d[key].status)}"><span class="muted">${icon(id)}</span><div>${title}<small class="${ok?'green':'amber'}"><i class="dot"></i> ${ok?'Доступен':'Недоступен'}</small></div></div>`
 }).join('')}</div></section>
 <section class="card"><div class="split"><h2>Распределение вердиктов</h2><small>Всего · ${total}</small></div>
 <svg class="chart" style="background:var(--line)">${bars}</svg><div class="legend">${verdicts.map((x,i)=>`<span><i class="dot ${x}"></i> ${labels[x]} <b>${counts[i]}</b></span>`).join('')}</div></section></div>
 <section class="card list"><div class="split"><h2>Инциденты</h2><div class="tools"><input id="query" placeholder="Поиск по ID, хосту, событию" value="${esc(query)}"><select id="filter"><option value="">Все вердикты</option>${verdicts.map(x=>`<option value="${x}">${labels[x]}</option>`).join('')}</select>${file('incidents/export/csv','CSV')}</div></div><div id="rows"></div></section>`
 items.reverse()
 $('#filter').value=filter
 function fill(){
  query=$('#query').value
  filter=$('#filter').value
  const list=items.filter(i=>(!filter||i.verdict===filter)&&[inc(i.id),i.host_id,i.title,rules[i.title]].join(' ').toLowerCase().includes(query.trim().toLowerCase()))
  $('#rows').innerHTML=table(['ID','Время','Событие','Хост','Вердикт','Риск',''],list.map(i=>`<tr><td>${jump(i.id)}</td><td class="muted">${date(i.created_at)}</td><td class="wrap"><a href="#investigation/${i.id}">${esc(rules[i.title]||i.title)}</a></td><td><code>${esc(i.host_id)}</code></td><td>${badge(i.verdict||i.status)}</td><td class="${i.verdict}">${i.risk_score??'—'}</td><td>${i.status==='investigating'?'':button('repeat:'+i.id,icon(8)+(i.status==='new'?'Начать':'Повтор'))}</td></tr>`).join(''),items.length?'Совпадений нет':'Инцидентов пока нет. <a href="#lab" class="link">Запустить сценарий</a>')
 }
 $('#query').oninput=$('#filter').onchange=fill
 fill()
}
function actions(rows){
 return table(['Инцидент','Действие','Файл','Статус','Решение'],rows.map(a=>`<tr><td>${jump(a.incident_id)}</td><td class="wrap" title="${esc(a.reason)}">${esc(a.title)}</td><td class="wrap" title="${esc(a.target_sha256)}"><code>${esc(a.target_path)}</code></td><td>${badge(a.status)}</td><td><div class="tools">${a.status==='pending'?button('approve:'+a.id,'Подтвердить','primary')+button('reject:'+a.id,'Отклонить'):'—'}</div></td></tr>`).join(''))
}
function timeline(rows){
 return rows.map(r=>`<div class="step"><i class="dot ${esc(r.status)}"></i><code>${esc(r.tool_name)}</code><small>${esc(r.status)} · ${r.duration_ms} мс</small>${r.error?`<small class="amber">${esc(r.error)}</small>`:''}</div>`).join('')||'<small>Ожидание данных…</small>'
}
function findings(verdict){
 if(!verdict)return '<p>Идёт сбор доказательств…</p>'
 const groups=[['benign_indicators','Согласованные действия','green'],['suspicious_indicators','Подозрительные признаки','red'],['missing_information','Недостающие сведения','amber']]
 return `<h2>${esc(verdict.summary)}</h2><p>${esc(verdict.explanation)}</p><h3>Установленные факты</h3>
 ${verdict.findings.map(f=>`<p>${esc(f.description)} ${f.evidence_ids.map(id=>button('ev:'+esc(id),esc(id),'link mono')).join(' ')}</p>`).join('')}
 ${groups.map(([key,title,color])=>verdict[key].length?`<h3 class="${color}">${title}</h3>${verdict[key].map(x=>`<p>${esc(x)}</p>`).join('')}`:'').join('')}`
}
function inventory(evidence){
 return ['get_processes','get_network_connections'].map((name,i)=>{
  const entry=evidence.find(e=>e.category===name)?.raw_excerpt
  const rows=Array.isArray(entry?.data)?entry.data:[]
  return `<h2>${i?'Соединения':'Процессы'} · ${rows.length}</h2>`+
   table(i?['Процесс','Локальный','Удалённый','Статус']:['PID','PPID','Процесс','Память, МБ'],rows.map(r=>`<tr>${(i?[r.process_name,r.laddr.join(':'),r.raddr.join(':')||'—',r.status]:[r.pid,r.ppid,r.name,r.memory_mb]).map(c=>`<td>${esc(c)}</td>`).join('')}</tr>`).join(''),esc(entry?.reason||entry?.status||'Сбор данных'))
 }).join('<br>')
}
async function investigation(v,id){
 if(!id)id=(await api('incidents')).at(-1)?.id
 if(!id){if(v===version)page.innerHTML='<div class="card empty">Выберите инцидент или <a href="#lab" class="link">запустите сценарий</a></div>';return}
 const info=await api('incidents/'+id)
 const job=info.investigations.at(-1)
 if(v!==version)return
 if(!job){page.innerHTML=button('repeat:'+id,'Начать расследование','primary');return}
 activeJob=job.id
 const base='investigations/'+job.id
 const data=await api(base+'/export/json')
 if(v!==version)return
 const {investigation:j,steps,evidence}=data
 const verdict=j.verdict
 const mode=j.analysis_mode==='groq'?'Groq LLM':j.analysis_mode
 if(!verdict)start=Date.parse(j.started_at)
 if(!verdict)live.set(j.id,steps.map(r=>({...r,step_id:r.id})))
 page.innerHTML=`<section class="card"><div class="split"><div><h2><span class="blue mono">${inc(id)}</span>　${esc(rules[info.title]||info.title)}</h2>
 <p class="mono">${esc(info.host_id)} · ${date(j.started_at)} · ${esc(verdict?mode:config.provider||'Сбор данных')} · <time id="elapsed">${j.total_ms??0} мс</time></p></div>
 ${badge(verdict?.verdict||j.status,'big')}</div>
 <div class="split"><div><b class="risk ${verdict?.verdict}">${verdict?.risk_score??'—'}</b> <small>/ 100 · ${esc(verdict?.severity)}</small></div><div class="row">${Object.entries(verdict?.risk_breakdown||{}).map(([k,n])=>`<small>${esc(k)} <b>+${n}</b></small>`).join('')}</div></div>
 <div class="bar"><div class="${verdict?.verdict}" style="width:${verdict?.risk_score||0}%"></div></div></section>
 <div class="tabs">${['Общее','Доказательства','Процессы и сеть','Действия (HITL)','JSON'].map((t,i)=>button('tab:'+i,t,tab===i?'on':'')).join('')}</div>
 <div class="grid invest"><section class="card flow"><h2>Ход расследования</h2><div id="timeline">${timeline(steps)}</div></section><section class="card flow" id="detail"></section></div>`
 const views=[
  ()=>findings(verdict),
  ()=>evidence.map(e=>`<details ${e.evidence_id===selected?'open':''}><summary><b class="mono blue">${esc(e.evidence_id)}</b> ${esc(e.summary)}</summary><small class="mono">SHA-256 ${esc(e.sha256)}</small>${pre(e.raw_excerpt)}</details>`).join(''),
  ()=>inventory(evidence),()=>actions(j.actions),
  ()=>`<div class="tools">${file(base+'/export/json','JSON')}${file(base+'/export/jsonl','JSONL')}</div>${pre(data)}`
 ]
 $('#detail').innerHTML=views[tab]()
 if(selected)$('#detail details[open]')?.scrollIntoView({block:'nearest'})
 if(!verdict)setTimeout(()=>{if(version===v)render()},1100)
}
const scenarios=[
 ['Изменение документов','Групповая правка файлов учебного отдела.'],
 ['Обновление документов','Переход на новую редакцию комплекта документов.'],
 ['Передача архива','Упаковка документов и отправка на порт 18082.'],
 ['Копирование архива','Упаковка документов и отправка на порт 18081.'],
 ['Настройки приложения','Изменение времени пользовательского сеанса.'],
 ['Обновление конфигурации','Применение новых параметров edu_app.conf.'],
 ['Проверка источников','Изменение файла при ограниченной доступности журналов.']
]
function lab(){
 const card=(s,i)=>`<section class="card scenario"><div class="split"><span class="mono blue">Сценарий 0${i+1}</span>${icon([11,11,7,7,6,6,10][i])}</div><h2>${s[0]}</h2><p>${s[1]}</p><div class="split">${button('run:'+(i+1),icon(9)+'Запустить')}<span id="s${i+1}">${lastResult[i+1]?jump(lastResult[i+1]):''}</span></div></section>`
 page.innerHTML=`<div class="flow"><div class="tools">${button('batch',icon(9)+'Запустить 6 обязательных сценариев по очереди','primary')}${button('reset','Сбросить лабораторию')}</div>
 <div class="grid three">${scenarios.map(card).join('')}</div>
 <section class="card flow"><div class="split"><h2>Испытание жюри</h2><span id="s0">${lastResult[0]?jump(lastResult[0]):''}</span></div>
 <div class="grid four"><label>Операция<select id="operation"><option value="documents">Документы</option><option value="backup">Архив</option><option value="settings">Конфигурация</option><option value="document">Один документ</option></select></label>
 <label id="param"></label><label>Заявка<select id="request"><option value="0">Отсутствует</option><option value="1">Активная</option></select></label>
 <label>Источники<select id="sources"><option value="1">Доступны</option><option value="0">Ограничены</option></select></label></div>
 <div class="tools">${button('custom','Запустить испытание','primary')}${button('random','Случайное испытание')}</div></section></div>`
 $('#operation').onchange=()=>{
  const type=$('#operation').value
  $('#param').innerHTML=type==='backup'?'Порт<select id="number"><option>18081</option><option>18082</option></select>':type==='settings'?'Сеанс, мин<input id="number" type="number" min="5" max="180" value="60">':'Редакция<input id="number" type="number" min="2" max="99" value="4">'
  $('#request').disabled=type==='document'
  if(type==='document')$('#request').value='0'
  $('#sources').disabled=type==='backup'
  if(type==='backup')$('#sources').value='1'
 }
 $('#operation').onchange()
}
async function audit(v){
 const [list,items,log]=await Promise.all(['actions','quarantine','audit'].map(x=>api(x)))
 if(v!==version)return
 page.innerHTML=`<div class="flow"><section class="card list"><h2>Действия оператора</h2>${actions(list.reverse())}</section>
 <section class="card list"><h2>Карантин</h2>${table(['Исходный файл','В карантине','Статус',''],items.map(q=>`<tr><td class="wrap" title="${esc(q.sha256)}">${esc(q.original_path)}</td><td><code>${esc(q.quarantine_path)}</code></td><td>${badge(q.status)}</td><td>${q.status==='quarantined'?button('restore:'+q.id,'Запросить восстановление'):''}</td></tr>`).join(''))}</section>
 <section class="card list"><div class="split"><h2>Журнал аудита</h2><input id="auditQuery" placeholder="Поиск по журналу" value="${esc(auditText)}"></div><div id="auditRows"></div></section></div>`
 log.reverse()
 $('#auditQuery').oninput=()=>{
  auditText=$('#auditQuery').value
  $('#auditRows').innerHTML=table(['Время','Инициатор','Событие','Подробности'],log.filter(x=>JSON.stringify(x).toLowerCase().includes(auditText.toLowerCase())).map(x=>`<tr><td>${date(x.timestamp)}</td><td>${esc(x.actor)}</td><td>${esc(x.event_type)}</td><td class="wrap mono">${esc(JSON.stringify(x.details))}</td></tr>`).join(''))
 }
 $('#auditQuery').oninput()
}
async function execute(path,body,n,batch=false){
 $('#work').textContent=batch?'Серия · '+n+' из 6':'Запуск расследования…'
 follow=!batch
 const data=await post(path,body)
 if(n!==null){
  lastResult[n]=data.incident_id
  const link=$('#s'+n)
  if(link)link.innerHTML=jump(data.incident_id)
 }
 if(data.llm_status)statusLLM(data.llm_status)
 if(!batch){
  tab=0
  selected=''
  const dest='#investigation/'+data.incident_id
  if(location.hash===dest)await render()
  else location.hash=dest
 }
}
function options(random){
 if(random){
  $('#operation').selectedIndex=Math.floor(Math.random()*4)
  $('#operation').onchange()
  for(const el of [$('#request'),$('#sources'),$('#number')]){
   if(el.disabled)continue
   if(el.tagName==='SELECT')el.selectedIndex=Math.floor(Math.random()*2)
   else el.value=+el.min+Math.floor(Math.random()*(+el.max-+el.min+1))
  }
 }
 const action=$('#operation').value
 const key=action==='backup'?'port':action==='settings'?'session_minutes':'revision'
 if(!$('#number').value||!$('#number').reportValidity())throw Error('Проверьте параметры')
 return {action,[key]:Number($('#number').value),change_request:$('#request').value==='1',sources_available:$('#sources').value==='1'}
}
document.addEventListener('click',async event=>{
 const el=event.target.closest('[data-do]')
 if(!el)return
 const [action,key]=el.dataset.do.split(':')
 if(action==='refresh')return render()
 if(action==='check')return check()
 if(action==='tab'||action==='ev'){
  tab=action==='tab'?Number(key):1
  selected=action==='ev'?key:''
  return render()
 }
 if(busy)return toast('Дождитесь завершения операции')
 busy=true
 el.disabled=true
 try{
  if(action==='run')await execute('lab/run',{scenario:+key},key)
  if(action==='custom'||action==='random')await execute('lab/custom',options(action==='random'),0)
  if(action==='batch'){
   for(let n=1;n<=6;n++){
    if(n>1)await sleep(2500)
    await execute('lab/run',{scenario:n},n,true)
   }
   toast('Завершено 6 расследований')
   await render()
  }
  if(action==='repeat'){
   const info=await api('incidents/'+key)
   await execute('incidents/'+key+'/investigate?repeat='+(info.status==='completed'),{},null)
  }
  if(action==='reset'&&confirm('Очистить рабочие файлы лаборатории и отменить ожидающие действия?')){
   await post('lab/reset')
   lastResult={}
   await render()
   toast('Лаборатория восстановлена')
  }
  if(['approve','reject','restore'].includes(action)){
   await post(action==='restore'?'quarantine/'+key+'/request-restore':'actions/'+key+'/'+action)
   await render()
   toast(action==='restore'?'Подтвердите восстановление в списке действий':action==='approve'?'Действие выполнено':'Действие отклонено')
  }
 }catch(e){toast(e.message)}finally{
  follow=false
  busy=false
  el.disabled=false
  $('#work').textContent=''
 }
})
function connect(){
 socket=new WebSocket('ws://'+location.host+'/ws/events')
 socket.onopen=()=>{if(current==='investigation')render()}
 socket.onmessage=msg=>{
  const step=JSON.parse(msg.data)
  const id=step.investigation_id
  if(!live.has(id))live.set(id,[])
  const list=live.get(id)
  if(!list.some(s=>s.step_id===step.step_id))list.push(step)
  if(follow){
   follow=false
   tab=0
   if(location.hash==='#investigation/'+step.incident_id)render()
   else location.hash='#investigation/'+step.incident_id
  }
  if(busy){
   $('#work').innerHTML=`${jump(step.incident_id)} · ${esc(step.tool_name)} · ${esc(step.status)} · ${step.duration_ms} мс`
  }
  if(current==='investigation'&&id===activeJob&&$('#timeline')){
   $('#timeline').innerHTML=timeline(list)
  }
  if(step.tool_name==='finalize'){
   live.delete(id)
   if(current==='overview'||(current==='investigation'&&id===activeJob))setTimeout(render,200)
  }
 }
 socket.onclose=()=>setTimeout(connect,1800)
}
window.onhashchange=()=>{tab=0;selected='';window.scrollTo(0,0);render()}
setInterval(()=>{
 if(start&&$('#elapsed'))$('#elapsed').textContent=Math.max(0,Date.now()-start)+' мс'
},100)
setInterval(health,10000)
health()
render()
connect()
