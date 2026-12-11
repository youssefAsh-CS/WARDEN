'use strict';
let key='',selected=null,busy=false,currentMode='enhanced',controlBusy=false;
const $=id=>document.getElementById(id);
const esc=x=>String(x??'—').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const label=x=>String(x).replaceAll('_',' ');
const short=x=>x?x.slice(0,10):'—';
const clock=x=>new Date(x).toLocaleTimeString([],{hour12:false});
const number=x=>typeof x==='number'?x.toLocaleString():'—';
const stateNames={applied:'Verified applied',applied_pending_verification:'Verification pending',recommended:'Recommended',failed:'Failed',simulated:'Simulated',baseline:'Baseline'};
const confirmedInteractions={read_confirmed:'READ CONFIRMED',credential_reused:'CREDENTIAL REUSED'};
const modeOrder=['baseline','static','enhanced'];
const modeNotes={
  baseline:'Plain Cowrie: no decoys or scoring (new SSH sessions)',
  static:'Base 4 decoys + scoring on; adaptive upgrades & live drops off',
  enhanced:'Full adaptive decoys, scoring, live drops & profile upgrades on'
};
const stateName=x=>stateNames[x]||(x?label(x):'Not observed');
const stateClass=x=>x==='applied'?'applied':x==='failed'?'failed':x==='applied_pending_verification'?'pending':'recommended';

async function api(path,payload){
  const headers={'X-Warden-Key':key};
  const init={headers,cache:'no-store'};
  if(payload!==undefined){init.method='POST';headers['Content-Type']='application/json';init.body=JSON.stringify(payload);}
  const r=await fetch(path,init);
  if(!r.ok)throw new Error(r.status===401?'Local API key required':`Engine returned ${r.status}`);
  return r.json();
}
function syncModeControls(state){
  currentMode=modeOrder.includes(state.mode)?state.mode:'enhanced';
  $('engine-mode').textContent=`MODE / ${currentMode.toUpperCase()}`;
  const slider=$('mode-slider');
  if(slider){
    slider.dataset.mode=currentMode;
    slider.querySelectorAll('.mode-stop').forEach(btn=>{
      const active=btn.dataset.mode===currentMode;
      btn.classList.toggle('active',active);
      btn.setAttribute('aria-checked',String(active));
    });
  }
  const liveBtn=$('live-adaptation-toggle');
  if(liveBtn){
    const disabled=currentMode!=='enhanced';
    const enabled=!disabled&&Boolean(state.live_adaptation);
    liveBtn.disabled=disabled;
    liveBtn.setAttribute('aria-checked',String(enabled));
    $('live-adaptation-state').textContent=enabled?'On':'Off';
    $('live-adaptation-status').textContent=disabled
      ?`Live drops are disabled in ${currentMode} mode.`
      :'Drops place decoys in unvisited directories during active sessions.';
  }
}
async function updateEngine(payload,message){
  if(!key||controlBusy)return;
  controlBusy=true;
  const stops=document.querySelectorAll('.mode-stop'),resetBtn=$('mode-reset'),liveBtn=$('live-adaptation-toggle');
  const feedback=$('mode-feedback'),liveError=$('live-adaptation-error');
  stops.forEach(b=>{b.disabled=true;});resetBtn.disabled=true;liveBtn.disabled=true;liveError.hidden=true;
  try{
    const res=await api('/engine/mode',payload);
    syncModeControls(res);
    if(message!==undefined)feedback.textContent=typeof message==='function'?message(res):message;
    await refresh();
  }catch(error){
    if(payload.live_adaptation!==undefined&&payload.mode===undefined){liveError.textContent=error.message;liveError.hidden=false;}
    else{feedback.textContent=error.message;}
  }finally{
    stops.forEach(b=>{b.disabled=false;});resetBtn.disabled=false;
    liveBtn.disabled=currentMode!=='enhanced';
    controlBusy=false;
  }
}
function empty(message){return `<div class="empty">${esc(message)}</div>`;}
function connectionReady(){
  $('connection').textContent='Telemetry connected';
  $('updated').textContent='Last sync / '+new Date().toLocaleTimeString([],{hour12:false});
  $('live-dot').classList.remove('muted');
}

function render(data){
  const ok=data.operational.status==='healthy'&&!data.collector_error;
  $('engine-status').textContent=ok?'Cowrie + relay / healthy':`Laboratory / ${data.operational.status}${data.collector_error?' · collector '+data.collector_error:''}`;
  $('engine-status').classList.toggle('degraded',!ok);
  if(!controlBusy)syncModeControls(data);
  const stats=[
    ['RECORDED EVENTS',number(data.total_events),'Live telemetry only'],
    ['OPEN SESSIONS',number(data.active_sessions),`${data.completed_sessions} completed / ${data.stale_sessions} stale`],
    ['AUTHENTICATIONS',number(data.authentication_success),`${data.authentication_failure} failed attempts`],
    ['DECOY INTERACTIONS',number(data.alerts.length),'Latest alert records'],
    ['INGEST / P95',data.ingest_latency_p95_ms===null?'—':data.ingest_latency_p95_ms.toFixed(0)+' ms',`${data.latency_samples} samples / clock-dependent`],
    ['DECISION / P95',data.decision_p95_ms===null?'—':data.decision_p95_ms.toFixed(2)+' ms','Measured before commit']
  ];
  $('metrics').innerHTML=stats.map(([name,value,note],i)=>`<div class="metric"><small>${esc(name)}<span>${String(i+1).padStart(2,'0')}</span></small><strong>${esc(value)}</strong><em>${esc(note)}</em></div>`).join('');
  if(!selected&&data.sessions.length)selected=data.sessions[0].id;
  $('session-count').textContent=`${number(data.sessions.length)} OBSERVED`;
  $('sessions').innerHTML=data.sessions.length?data.sessions.slice(0,40).map(s=>`
    <tr data-sid="${esc(s.id)}" class="${selected===s.id?'selected':''}" tabindex="0" aria-label="Inspect session ${esc(short(s.id))}">
    <td class="mono"><span class="session-code">${esc(short(s.id))}</span><small>${esc(s.source_ip)}</small></td>
    <td><span class="state-text">${esc(s.status)}</span><small>${(s.duration_seconds??s.dwell_seconds).toFixed(1)}s ${s.status==='active'?'elapsed':'observed'}</small></td>
    <td class="risk-cell ${esc(s.risk_level)}"><div class="risk-number"><span></span>${s.risk_score}</div><small>${esc(s.risk_level)}</small></td>
    <td class="behavior-list">${esc(s.behaviors.map(label).join(', '))}</td>
    <td>${esc(s.observed_profile||'Not observed')}<small>${esc(stateName(s.application_status))}<br>Requested / ${esc(s.desired_profile)}</small></td></tr>`).join(''):
    '<tr><td colspan="5" class="empty-row">No live sessions observed. Connect to the local SSH honeypot to begin.</td></tr>';
  document.querySelectorAll('[data-sid]').forEach(row=>{
    const inspect=()=>{selected=row.dataset.sid;document.querySelectorAll('[data-sid]').forEach(r=>r.classList.toggle('selected',r.dataset.sid===selected));refreshDetail();};
    row.addEventListener('click',inspect);
    row.addEventListener('keydown',event=>{if(event.key==='Enter'||event.key===' '){event.preventDefault();inspect();}});
  });
  const counts={};
  for(const s of data.sessions)for(const b of s.behaviors)counts[b]=(counts[b]||0)+1;
  $('behaviors').innerHTML=Object.entries(counts).sort((a,b)=>b[1]-a[1]).map(([b,n])=>`<div class="bar-row"><div><span>${esc(label(b))}</span><b>${number(n)}</b></div><div class="bar"><i data-width="${Math.min(100,100*n/Math.max(1,data.sessions.length))}"></i></div></div>`).join('')||empty('Awaiting live session evidence.');
  document.querySelectorAll('[data-width]').forEach(el=>{el.style.width=el.dataset.width+'%';});
  $('alert-count').textContent=`${data.alerts.length} RECENT`;
  $('alerts').innerHTML=data.alerts.map(a=>`<div class="feed-item">
    <div class="feed-top"><b>${esc(label(a.token_id))}</b><span class="severity ${a.severity==='high'?'HIGH':'MEDIUM'}">${esc(a.severity)}</span></div>
    <div class="feed-meta"><span class="interaction ${confirmedInteractions[a.interaction]?'confirmed':'attempt'}">${confirmedInteractions[a.interaction]||'ACCESS ATTEMPT'}</span><span>RISK ${a.risk_score}</span><span class="divider">/</span><span>${clock(a.timestamp)}</span></div>
    <small>${esc(a.explanation)}</small></div>`).join('')||empty('No registered decoy interactions observed.');
  $('profiles').innerHTML=Object.entries(data.profiles).map(([name,p],i)=>`<div class="profile-card"><div class="profile-label"><b>${esc(name)}</b><small>PROFILE / ${String(i+1).padStart(2,'0')}</small></div><p>${esc(p.description)}</p></div>`).join('');
  $('decisions').innerHTML=data.decisions.slice(0,15).map(d=>`<div class="feed-item">
    <div class="decision-path">${esc(d.previous)}<span>→</span>${esc(d.profile)}</div>
    <div class="decision-copy">${esc(d.reason)}<small>SESSION ${esc(short(d.session_id))} / ${d.timestamp?clock(d.timestamp):'historical'}${d.verified_at?' / SSH file hashes verified':''}</small></div>
    <span class="decision-status ${stateClass(d.application_status)}" title="${esc(d.application_status)}">${esc(stateName(d.application_status))}</span></div>`).join('')||empty('No next-connection persona changes requested.');
  $('event-count').textContent=`${data.timeline.length} RECENT`;
  $('timeline').innerHTML=data.timeline.map(({document:d})=>{
    const evidence=d.event.action==='warden.session.adapted'
      ?`Dropped ${d.warden.decoy_path} (${d.warden.profile})`
      :d.warden.behaviors?.map(label).join(', ')||'Historical event / no risk backfill';
    return `<tr><td class="mono">${clock(d['@timestamp'])}</td><td class="event-type ${d.event.action.startsWith('warden.')?'custom':''}">${esc(d.event.action)}</td><td class="mono">${esc(short(d.warden.session_id))}</td><td class="${esc(d.warden.risk_level||'LOW')}">${esc(d.warden.risk_score??'legacy')}</td><td>${esc(evidence)}</td></tr>`;
  }).join('')||'<tr><td colspan="5" class="empty-row">No live telemetry recorded.</td></tr>';
}

function chart(history){
  const samples=history.filter(s=>Number.isFinite(s.score)&&s.score>=0&&s.score<=100);
  if(!samples.length){$('chart').innerHTML=empty('No scored events in this session.');return;}
  const w=700,h=180,left=34,right=16,top=18,baseline=145;
  const pts=samples.map((s,i)=>[left+i*(w-left-right)/Math.max(1,samples.length-1),baseline-s.score*(baseline-top)/100]);
  const grid=[0,25,50,100].map(score=>{const y=baseline-score*(baseline-top)/100;return `<line x1="${left}" x2="${w-right}" y1="${y}" y2="${y}" stroke="#343a3f" stroke-dasharray="2 5"/><text x="3" y="${y+3}">${score}</text>`;}).join('');
  const path=pts.map(p=>p.join(',')).join(' ');
  const area=`${left},${baseline} ${path} ${pts[pts.length-1][0]},${baseline}`;
  $('chart').innerHTML=`<svg viewBox="0 0 ${w} ${h}" role="img" aria-label="Observed session risk score history">${grid}
    <polygon points="${area}" fill="#d99a70" opacity=".06"/><polyline fill="none" stroke="#d99a70" stroke-width="2" stroke-linejoin="round" points="${path}"/>
    ${pts.map(([x,y],i)=>`<circle cx="${x}" cy="${y}" r="${i===pts.length-1?3.5:2}" fill="${i===pts.length-1?'#e9e5de':'#d99a70'}"><title>${samples[i].score}/100 / ${esc(samples[i].explanation)}</title></circle>`).join('')}
    <text x="${left}" y="${h-8}">${esc(clock(samples[0].timestamp))}</text><text text-anchor="end" x="${w-right}" y="${h-8}">${esc(clock(samples[samples.length-1].timestamp))}</text></svg>`;
}

async function refreshDetail(){
  if(!selected)return;
  const requested=selected;
  try{
    const data=await api('/sessions/'+selected);
    if(requested!==selected)return;
    const s=data.session,snapshot=data.profile_snapshot;
    $('detail-title').textContent='Session / '+short(s.id);
    $('detail-risk').textContent=`${s.risk_score} / 100 · ${s.risk_level}`;
    $('detail-risk').className='risk-readout '+s.risk_level;
    const details=[['BEHAVIOR',s.behaviors.map(label).join(', ')],['ATT&CK MAPPING',s.techniques.join(', ')||'No justified mapping'],['DURATION',`${(s.duration_seconds??s.dwell_seconds).toFixed(1)}s ${s.status==='active'?'elapsed':'observed'}`],['ENVIRONMENT',snapshot?`${snapshot.profile} / ${stateName(snapshot.application_status)}`:'No observed profile snapshot']];
    $('session-detail').innerHTML=details.map(([name,value])=>`<div class="detail-field"><small>${name}</small><span>${esc(value)}</span></div>`).join('');
    chart(data.risk_history);
    $('history').innerHTML=data.risk_history.slice(-8).reverse().map(p=>`<div><b class="${p.score>=50?'HIGH':p.score>=25?'MEDIUM':'LOW'}">${p.score} / +${p.delta}</b><span>${esc(p.explanation)}</span></div>`).join('');
    $('live-adaptations').hidden=!data.live_adaptations.length;
    $('live-adaptation-events').innerHTML=data.live_adaptations.map(drop=>`<li><time datetime="${esc(drop.timestamp)}">${esc(clock(drop.timestamp))}</time> <code>${esc(drop.path)}</code> <span>${esc(drop.profile)}</span></li>`).join('');
  }catch(error){
    if(requested!==selected)return;
    $('session-detail').textContent=error.message;
    $('live-adaptations').hidden=true;
  }
}

async function refresh(){
  if(!key||busy)return;
  busy=true;
  try{render(await api('/dashboard/data'));await refreshDetail();connectionReady();}
  catch(error){$('connection').textContent='Telemetry interrupted';$('updated').textContent=error.message;$('live-dot').classList.add('muted');}
  finally{busy=false;}
}

$('login-form').addEventListener('submit',async event=>{
  event.preventDefault();key=$('api-key').value.trim();
  try{
    const data=await api('/dashboard/data');$('api-key').value='';$('login-error').textContent='';$('login').hidden=true;$('workspace').hidden=false;
    render(data);await refreshDetail();connectionReady();
  }catch(error){key='';$('login-error').textContent=error.message;}
});
$('key-file').addEventListener('change',async event=>{
  const file=event.target.files[0];if(!file)return;
  if(file.size>256){$('login-error').textContent='Choose the small WARDEN API key file.';return;}
  $('api-key').value=(await file.text()).trim();$('login-form').requestSubmit();event.target.value='';
});
document.querySelectorAll('.mode-stop').forEach(btn=>btn.addEventListener('click',()=>{
  if(btn.dataset.mode!==currentMode)updateEngine({mode:btn.dataset.mode,reset_recommendations:false},res=>modeNotes[res.mode]);
}));
$('mode-slider').addEventListener('keydown',event=>{
  const idx=modeOrder.indexOf(currentMode);
  if(event.key==='ArrowRight'&&idx<modeOrder.length-1){event.preventDefault();updateEngine({mode:modeOrder[idx+1],reset_recommendations:false},res=>modeNotes[res.mode]);}
  else if(event.key==='ArrowLeft'&&idx>0){event.preventDefault();updateEngine({mode:modeOrder[idx-1],reset_recommendations:false},res=>modeNotes[res.mode]);}
});
$('mode-reset').addEventListener('click',()=>updateEngine({mode:currentMode,reset_recommendations:true},res=>`Profiles reset · ${modeNotes[res.mode]}`));
$('live-adaptation-toggle').addEventListener('click',()=>{
  const enabled=$('live-adaptation-toggle').getAttribute('aria-checked')==='true';
  updateEngine({live_adaptation:!enabled});
});
document.querySelectorAll('.nav').forEach(link=>link.addEventListener('click',()=>{
  document.querySelectorAll('.nav').forEach(other=>other.classList.toggle('active',other===link));
}));
setInterval(refresh,2000);
