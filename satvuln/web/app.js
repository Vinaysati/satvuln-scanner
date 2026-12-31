'use strict';
const $ = s => document.querySelector(s);
const view=$('#view'), modal=$('#modal'), token=$('meta[name=session]').content;
const portable=!!$('#boot-data');
const {levels,stages,title}=Review;
const e = s => String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const icons={
  plus:'M12 5v14M5 12h14', down:'M12 3v12m-5-5 5 5 5-5M4 16v4h16v-4',
  up:'M12 15V3m-5 5 5-5 5 5M4 16v4h16v-4', arrow:'M4 12h16m-6-6 6 6-6 6',
  next:'m9 6 6 6-6 6', prev:'m15 6-6 6 6 6', close:'M6 6l12 12M18 6 6 18',
  folder:'M3 5h7l2 2h9v12H3zM3 10h18', clock:'M12 7v5l3 2M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0',
  file:'M5 3h9l5 5v13H5zM14 3v6h5M9 13h6M9 17h6', grid:'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
  search:'M16 16l5 5M18 10.5a7.5 7.5 0 1 1-15 0 7.5 7.5 0 0 1 15 0',
  help:'M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0M12 11v5M12 7.5v.5',
  check:'m4 12 5 5L20 6', compare:'M4 6h15l-4-4m5 16H5l4 4M5 11v2m14-2v2',
  shield:'M12 2 4 5v6q0 7 8 11 8-4 8-11V5zM9 12l2 2 4-5',
  layers:'m12 3 10 5-10 5L2 8zM2 12l10 5 10-5M2 16l10 5 10-5',
  radio:'M12 12a2 2 0 1 1 0-.1M6 6a8 8 0 0 0 0 12M3 3a12 12 0 0 0 0 18M18 6a8 8 0 0 1 0 12M21 3a12 12 0 0 1 0 18',
  lab:'M9 3h6M10 3v7L4 19q0 2 2 2h12q2 0 2-2l-6-9V3M8 14h8',
  pen:'M4 16 17 3 21 7 8 20 3 21zM14 6l4 4',
  play:'M6 4v16l14-8z', pause:'M8 5v14m8-14v14', print:'M6 9V3h12v6M6 17H3V9h18v8h-3M6 14h12v7H6z',
  lock:'M5 10h14v11H5zM8 10V7a4 4 0 0 1 8 0v3M12 14v3'
};
const icon=(key,n=17)=>`<svg class="ico" width="${n}" height="${n}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${icons[key]}"/></svg>`;
const cap=s=>s[0]+s.slice(1).toLowerCase();
const stamp=m=>new Date(m.scan_time_utc).toLocaleString('en-GB',{day:'numeric',month:'short',year:'numeric',hour:'2-digit',minute:'2-digit'});
const basename=p=>p.split(/[\\/]/).filter(Boolean).pop()||p;
const options=(arr,val='')=>arr.map(v=>`<option ${v===val?'selected':''} value="${e(v)}">${e(v)}</option>`).join('');
const button=(action,label,ic,cls='btn')=>`<button type="button" class="${cls}" data-do="${action}">${ic?icon(ic):''}${label}</button>`;
const pill=s=>`<span class="severity ${s}"><i></i>${cap(s)}</span>`;
const empty=s=>`<p class="empty">${e(s)}</p>`;
const lab=m=>m.synthetic?`<span class="tag">${icon('lab',14)} Synthetic lab</span>`:'';
const tag=stage=>`<span class="stage s${stages.indexOf(stage)}">${e(stage)}</span>`;
const PAGE=15;
let rfReference=null;
let boot,runs=[],active=0,route='overview',base=0,after=1,filters={},page=0,toastTimer,rfTimer,latestRf,rfBusy=false;
const run=()=>runs[active], meta=()=>run().report.metadata;
const nameOf=r=>r.name || basename(r.report.metadata.target_path);
const stageFor=(r,i)=>r.reviews.get(i)?.stage||'Open';
const newButton=()=>portable?button('import','Import report','up','btn primary'):button('scan','New scan','plus','btn primary');
const exportButton=()=>button('export','Export report','down');

function notice(message) {
  const out=$('#toast'); out.textContent=message;out.hidden=false;clearTimeout(toastTimer);
  toastTimer=setTimeout(()=>out.hidden=true,4800);
}
function fail(err) {
  const out=modal.open && $('#dialog-error');
  if(out){out.hidden=false;out.textContent=err.message;out.scrollIntoView({block:'nearest'});}
  else notice(err.message);
}
async function api(url,data,download=false){
  if(portable) throw Error('This action requires the local Python app.');
  const headers={'X-SatVuln-Session':token};
  const opts={headers};
  if(data){headers['Content-Type']='application/json';opts.method='POST';opts.body=JSON.stringify(data);}
  let response;
  try {response=await fetch('/api/'+url,opts);}
  catch {throw Error('Cannot reach the local app. Check that it is running. Your current report is unchanged.');}
  if(!response.ok)throw Error((await response.json()).error||'Request failed.');
  return download?response.blob():response.json();
}
function dialog(title,contents,drawer=false){
  modal.className=drawer?'drawer':'';
  modal.innerHTML=`<div class="dialog-head"><h2 id="dialog-title">${e(title)}</h2>
    <button class="square" data-do="close" aria-label="Close">${icon('close',20)}</button></div>
    <div class="body">${contents}<div id="dialog-error" class="warn" hidden role="alert"></div></div>`;
  if(!modal.open)modal.showModal();
  modal.scrollTop=0;
}
function start(){
  runs=[{...Review.parse(boot.demo),key:'lab',name:'Lab mission'},
        {...Review.parse(boot.revised),key:'revision',name:'Lab mission · revised'}];
  $('#mode').textContent=portable?'Offline review':'Local workspace';
  $('#help-btn').innerHTML=icon('help',20);
  $('#footer').innerHTML=`<span>SatVulnScan Pro &nbsp; / &nbsp; v${e(boot.version)}</span>
    <span>${icon('lock',13)} Reviews stay in this tab until exported</span>`;
  go('overview');
}
function go(next,initial={}) {
  if(modal.open)modal.close();
  stopSweep();
  route=next;
  filters={q:'',severity:'',module:'',stage:'',...initial};page=0;
  document.querySelectorAll('nav button').forEach(b=>{
    if(b.dataset.go===next)b.setAttribute('aria-current','page');
    else b.removeAttribute('aria-current');
  });
  $('#nav-count').textContent=run().report.findings.length;
  document.title=`${cap(route)} · SatVulnScan`;
  view.className='shell '+next;
  ({overview,segments,findings,history:historyPage,rf:radio,library,system:diagnostics})[route]();
  window.scrollTo(0,0);
}
function header(title,subtitle,actions=''){
  return `<div class="page-head"><div><h1>${title}</h1><div class="sub">${subtitle}</div></div><div class="actions">${actions}</div></div>`;
}
function gauge(score,cls,assessed) {
  const value=assessed?score:0;
  const ticks=Array.from({length:51},(_,i)=>{
    const a=(145+i*5)*Math.PI/180;
    const point=r=>[105+Math.cos(a)*r,105+Math.sin(a)*r];
    const [x,y]=point(95), [u,v]=point(i%5===0?88:91);
    return `<line x1="${x}" y1="${y}" x2="${u}" y2="${v}" stroke="#536576"/>`;
  }).join('');
  return `<svg viewBox="0 0 210 166" class="gauge ${cls}" aria-label="Risk ${assessed?score+' of 100':'unassessed'}">
    ${ticks}<g fill="none" stroke-width="12" stroke-linecap="round" transform="rotate(145 105 105)">
    <circle cx="105" cy="105" r="76" stroke="#253341" pathLength="360" stroke-dasharray="250 360"/>
    ${value?`<circle cx="105" cy="105" r="76" stroke="currentColor" pathLength="360" stroke-dasharray="${value*2.5} 360"/>`:''}</g>
    <text x="105" y="113" text-anchor="middle" class="number">${assessed?score:'—'}</text>
    <text x="105" y="134" text-anchor="middle" class="unit">OUT OF 100</text></svg>`;
}
function donut(count,n){
  let offset=0;
  const segments=levels.map(k=>{
    const len=n?100*count[k]/n:0;offset+=len;
    return len?`<circle class="${k}" r="60" cx="74" cy="74" pathLength="100" fill="none" stroke="currentColor" stroke-width="15" stroke-dasharray="${Math.max(.12,len-(len===100?0:.75))} 100" stroke-dashoffset="${len-offset}"/>`:'';
  }).join('');
  return `<svg class="donut" viewBox="0 0 148 148" aria-label="${n} total findings">
    <circle r="60" cx="74" cy="74" fill="none" stroke="#24313e" stroke-width="15"/>
    <g transform="rotate(-90 74 74)">${segments}</g>
    <text x="74" y="79" class="number" text-anchor="middle">${n}</text>
    <text x="74" y="97" class="unit" text-anchor="middle">TOTAL</text></svg>`;
}
function segmentArt(i){
  const shapes=[
    '<g transform="rotate(-25 160 52)"><path d="M63 35h61v34H63zM196 35h61v34h-61zM83 35v34m20-34v34m113-34v34m20-34v34M63 52h74m46 0h74"/><rect x="137" y="29" width="46" height="46" rx="5" fill="#163348"/><path d="M145 29v46m30-46v46M160 29V14m-8 0h16M148 75q12 24 24 0"/></g>',
    '<path d="M148 96h60m-48 0 18-33 18 33M132 43q-2 56 64 29zM132 43l42-9 22 38M159 55l15-21M108 40q13-27 40-29M119 44q9-20 30-24M130 47q6-14 21-19"/><circle cx="174" cy="34" r="3" fill="currentColor"/>',
    '<rect x="78" y="26" width="164" height="56" rx="4"/><path d="M144 82v12h32V82m-44 12h56M88 40h31m-31 8h23m-23 8h29m-29 8h17m96-8h7l6-19 6 29 4-10h9M128 26v56m64-56v56"/><circle cx="160" cy="54" r="21"/><ellipse cx="160" cy="54" rx="10" ry="21"/><path d="M139 54h42m-38-12h34m-34 24h34"/>'
  ];
  return `<svg viewBox="0 0 320 112" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round" aria-hidden="true">
    <path d="M0 110Q160 65 320 110" opacity=".32"/><path d="M0 115Q160 70 320 115" opacity=".14"/>
    <path d="M18 62h3m37-41h3m202 62h3m26-54h3m-64-16h2M54 80h2" opacity=".7"/>${shapes[i]}</svg>`;
}
function segments(){
  const r=run(), m=meta();
  view.innerHTML=header('Mission segments',e(nameOf(r))+' · '+stamp(m)+' '+lab(m),newButton()+exportButton())+
    `<div class="segment-intro">Open a .mission.zip to measure recorded inputs or compare lab records. Each result applies to the supplied files and policy. Reviewer decisions stay separate.
    ${portable?'':button('missionTest','Run synthetic self-test','play','link')}</div>
    ${m.files_partial||m.files_unassessed||m.findings_hidden||!m.files_inspected||m.files_skipped||m.min_severity!=='INFO'?
      '<div class="warn">Coverage or visible findings may be limited. '+button('scope','View scope',null,'link')+'</div>':''}
    <div class="segments-grid">${Review.segments.map((seg,i)=>{
      const covered=seg.modules.filter(k=>m.module_files?.[k]>0);
      return `<article class="card segment"><div class="segment-art"><b>0${i+1}</b>${segmentArt(i)}</div>
        <h2>${seg.name} segment</h2><p>${seg.subtitle}</p>
        <small>${m.module_files?covered.length+' / '+seg.modules.length+' modules read files':'Module coverage unavailable'} · ${seg.controls.filter(([id])=>r.evidence.has(id)).length} / 5 records</small>
        ${seg.controls.map(c=>{
          const {decision,related,measured,checks}=Review.assessment(r,c);
          const method=checks.every(x=>x.mode==='direct')?'Measured':checks.some(x=>x.mode==='direct')?'Combined':'Records';
          return `<button class="control-row" data-control="${c[0]}"><span>${c[1]}${measured?`<small data-outcome="${measured}">${method} · ${measured}</small>`:''}<small data-outcome="${decision}">${measured&&decision==='No evidence'?'Manual review pending':decision}${related.length?' · '+related.length+' related':''}</small></span>${icon('next')}</button>`;
        }).join('')}
        <div class="actions">${portable?'':`<button class="btn" data-segment="${i}">${icon('play')} Scan ${seg.name.toLowerCase()} files</button>`}${i===1?'<button class="link" data-go="rf">RF lab</button>':''}</div>
        </article>`;
    }).join('')}</div><p class="muted">New scans create separate reports. Use New scan with all modules for one combined assessment. Save evidence with Export report → Review file.</p>`;
}
function controlDialog(id){
  const r=run(), control=Review.controls.find(c=>c[0]===id);
  const [,label,hint,questions]=control;
  const {values,related,checks}=Review.assessment(r,control);
  const old=r.evidence.get(id);
  dialog(label,`${checks.map(row=>`<p class="mono">File ${row.file} · ${row.status} · ${row.differences??'Unknown'} differences</p>
    ${row.detail?`<p>${e(row.detail)}</p>`:''}
    ${row.artifacts?`<details><summary>Evidence fingerprints · SHA-256</summary>${Object.entries(row.artifacts).map(([k,v])=>`<p>${e(k)}<br><code style="overflow-wrap:anywhere">${e(v)}</code></p>`).join('')}</details>`:''}`).join('')}<p>${hint}</p><form id="control-form">
    <label>Evidence reference<input name="reference" maxlength="180" required value="${e(old?.reference)}" placeholder="Report ID and revision"></label>
    ${questions.map((q,i)=>`<label>${q}<select name="answer">${options(Review.answers,values[i])}</select></label>`).join('')}
    <label>Reviewer notes<textarea name="note" maxlength="1000">${e(old?.note)}</textarea></label>
    <div class="actions"><button class="btn primary">Save evidence</button>${old?button('removeEvidence','Remove record',null,'link'):''}</div>
    </form><h3>Related observations · ${related.length}</h3>
    ${related.slice(0,20).map(j=>`<button class="choice" data-observation="${j}">${pill(r.report.findings[j].severity)} ${e(r.report.findings[j].title)}</button>`).join('')||
      '<p class="muted">No linked observations in this report. This control requires outside evidence.</p>'}
    ${related.length>20?button('all','Open all findings',null,'link'):''}`,true);
  const form=$('#control-form');
  const remove=form.querySelector('[data-do="removeEvidence"]');
  if(remove)remove.onclick=ev=>{ev.stopPropagation();r.evidence.delete(id);r.dirty=true;go('segments');};
  form.onsubmit=ev=>{
    ev.preventDefault();
    const data=new FormData(form),reference=data.get('reference').trim();
    if(!reference)return fail(Error('Supply a report reference.'));
    r.evidence.set(id,{reference,answers:data.getAll('answer'),note:data.get('note').trim()});
    if(new Blob([Review.serialize(r)]).size>32*1024*1024){
      if(old)r.evidence.set(id,old);else r.evidence.delete(id);
      return fail(Error('Review file too large. Shorten the note and try again.'));
    }
    r.dirty=true;
    go('segments');
  };
}
function overview(){
  const r=run(), {metadata:m,summary:s,findings:f}=r.report;
  const groups=new Map();
  f.forEach(item=>{if(!groups.has(item.module))groups.set(item.module,[]);groups.get(item.module).push(item);});
  const buckets=[...groups.entries()].sort((a,b)=>b[1].length-a[1].length);
  const assessed=m.files_inspected>0 && s.risk_rating!=='UNASSESSED';
  const level=assessed?s.risk_rating:'UNASSESSED';
  const open=f.map((_,i)=>i).filter(i=>['Open','Reviewing'].includes(stageFor(r,i)));
  open.sort((a,b)=>levels.indexOf(f[a].severity)-levels.indexOf(f[b].severity)||f[b].cvss_score-f[a].cvss_score);
  const stats=[['file',m.files_inspected+' files inspected'],['grid',m.modules_executed.length+' modules'],['clock',stamp(m)]];
  view.innerHTML=`<section class="hero">
    <canvas id="orbit" aria-hidden="true"></canvas>
    <div class="hero-copy"><div class="eyebrow">${icon('folder',16)}<button class="mission-name" data-go="history" title="Change assessment">${e(nameOf(r))}</button> ${lab(m)}</div>
    <h1>Mission overview</h1>
    <div class="facts">${stats.map(([ic,label])=>`<span>${icon(ic,15)}${e(label)}</span>`).join('')}</div>
    <div class="actions">${newButton()}${exportButton()}${!portable?button('import','Import','up','link subtle'):''}</div></div>
    </section>
    ${(!assessed||m.files_skipped||m.files_partial||m.notes?.length||m.min_severity!=='INFO')?`<div class="warn">${!assessed?'No inspected local files. ':''}${m.min_severity!=='INFO'?'Minimum severity '+e(m.min_severity||'unknown')+'. ':''}${e(m.notes?.join(' '))} ${button('scope','View scope',null,'link')}</div>`:''}
    ${m.mission_checks?.length?`<div class="training">${icon('lab')} ${m.mission_checks.length} record checks · ${m.mission_checks.filter(c=>c.status==='GAP').length} gaps · ${m.mission_checks.filter(c=>c.status==='UNASSESSED').length} unassessed <button class="link" data-go="segments">View segments</button></div>`:''}
    <div class="metrics">
      <section class="card risk"><div class="card-head"><h2>Risk score</h2><button class="square" data-do="scope" title="Scoring and scope" aria-label="Scoring and scope">${icon('help')}</button></div>
        <div class="meter">${gauge(s.risk_score,level,assessed)}<b class="rating ${level}">${cap(level)}${assessed?' risk':''}</b></div>
      </section>
      <section class="card"><div class="card-head"><h2>Findings by severity</h2>${button('all','View all','arrow','link reverse')}</div>
        <div class="severity-body">${donut(s.severity_counts,f.length)}
        <div class="legend">${levels.map(k=>`<button data-severity="${k}"><i class="dot ${k}"></i>${cap(k)}<b>${s.severity_counts[k]}</b></button>`).join('')}</div></div>
      </section>
      <section class="card"><div class="card-head"><h2>Module breakdown</h2><span class="muted tiny">Findings</span></div>
       <div class="modules">${buckets.map(([k,items])=>{
         return `<button data-module="${e(k)}" title="${e(title(k))} · ${items.length}"><span>${e(title(k))}</span><svg viewBox="0 0 100 6" preserveAspectRatio="none" aria-hidden="true">
           <rect width="100" height="6" fill="#233240"/><rect width="${100*items.length/buckets[0][1].length}" height="6" fill="#55dccc"/></svg><b>${items.length}</b></button>`;
       }).join('')||empty('No findings returned.')}</div>
      </section>
    </div>
    <section class="card flush"><div class="card-head"><h2>Priority findings <span class="count">${open.length}</span></h2>${button('all','View all findings','arrow','link reverse')}</div>
      ${table(r,open.slice(0,5),'No findings awaiting review.')}</section>
    ${m.synthetic?`<div class="training">${icon('lab')} This exercise includes a second scan after ground station settings changed. ${button('compareLab','Compare lab scans','arrow','link reverse')}</div>`:''}`;
  drawOrbit($('#orbit'));
}
function table(r,ids,none='No matching findings. Try clearing your filters.',compared=null){
  if(!ids.length)return empty(none);
  return `<table><thead><tr><th>Severity</th><th>Finding</th><th class="opt">Module</th><th class="opt">Confidence</th><th class="statecol">Status</th><th aria-label="Details"></th></tr></thead><tbody>${ids.map(i=>{
    const f=r.report.findings[i];
    const prior=compared?.get(i);
    let transition='';
    if(prior && prior.severity!==f.severity)transition+=' · was '+cap(prior.severity);
    if(prior && prior.location!==f.location)transition+=' · '+prior.location+' → '+f.location;
    return `<tr data-id="${i}" data-run="${runs.indexOf(r)}"><td>${pill(f.severity)}</td>
      <td><button class="row-title" title="${e(f.title)}">${e(f.title)}</button><div class="mono muted truncate">${e(f.id+transition)}</div></td>
      <td class="opt">${e(title(f.module))}</td><td class="opt">${e(cap(f.confidence||'Unknown'))}</td>
      <td class="statecol">${tag(stageFor(r,i))}</td><td>${icon('next',15)}</td></tr>`;
  }).join('')}</tbody></table>`;
}

function findings(){
  const modules=[...new Set(run().report.findings.map(f=>f.module))];
  view.innerHTML=header('Findings',e(nameOf(run()))+' '+lab(meta()),exportButton())+`
    <div class="controls">
      <label class="search">${icon('search')}<input type="search" id="query" aria-label="Search findings" placeholder="Search finding, file or owner" value="${e(filters.q)}"></label>
      <select id="level" aria-label="Severity"><option value="">All severities</option>${options(levels,filters.severity)}</select>
      <select id="module" aria-label="Module"><option value="">All modules</option>${modules.map(k=>`<option value="${e(k)}" ${filters.module===k?'selected':''}>${e(title(k))}</option>`).join('')}</select>
      <select id="stage" aria-label="Status"><option value="">All statuses</option>${options(stages,filters.stage)}</select>
      ${button('clear','Reset',null,'link')}
    </div><section class="card flush" id="results"></section>`;
  for(const [sel,key] of Object.entries({query:'q',level:'severity',module:'module',stage:'stage'})){
    $('#'+sel).oninput=ev=>{filters[key]=ev.target.value;page=0;results();};
  }
  results();
}
function results(){
  const r=run(), ids=[], q=filters.q.trim().toLowerCase();
  r.report.findings.forEach((f,i)=>{
    if(filters.severity && f.severity!==filters.severity || filters.module && f.module!==filters.module
       || filters.stage && stageFor(r,i)!==filters.stage)return;
    const review=r.reviews.get(i);
    if(!q || [f.id,f.target,f.location,f.title,f.category,f.standard_ref,f.sparta_id,title(f.module),
        f.evidence,review?.owner,review?.note].join(' ').toLowerCase().includes(q))ids.push(i);
  });
  page=Math.max(0,Math.min(page,Math.ceil(ids.length/PAGE)-1));
  $('#results').innerHTML=table(r,ids.slice(page*PAGE,(page+1)*PAGE))+`<div class="pager"><span>${ids.length?1+page*PAGE:0}–${Math.min(ids.length,(page+1)*PAGE)} of ${ids.length}</span>
    <div class="actions"><button class="btn" data-do="prev" ${page?'':'disabled'}>${icon('prev')} Previous</button>
    <button class="btn" data-do="next" ${(page+1)*PAGE>=ids.length?'disabled':''}>Next ${icon('next')}</button></div></div>`;
}
function details(r,i) {
  const f=r.report.findings[i], rec=r.reviews.get(i);
  dialog('Finding details',`<div class="actions">${pill(f.severity)} ${tag(stageFor(r,i))} <span class="muted">${e(nameOf(r))}</span></div>
    <h3>${e(f.title)}</h3><div class="mono muted">${e(f.id)}</div>
    ${f.id.startsWith('SAT-CVE-')?'<p class="warn">Version match only. Verify the installed build and vendor backports.</p>':''}
    <p>${e(f.description)}</p><div class="subhead">Evidence</div>
    <pre>${e(f.target)} ${e(f.location)}<br>${e(f.evidence)}</pre>
    <section class="fix"><b>Suggested remediation</b><p>${e(f.remediation)}</p></section>
    <details><summary>Classification and references</summary><p>${e(f.category)} · ${e(f.source_tool)} · ${e(f.confidence)} confidence</p>
    <p>SPARTA mapping &nbsp; ${e(f.sparta_id)} ${e(f.sparta_tactic)}</p>
    <p>Priority estimate &nbsp; ${f.cvss_score.toFixed(1)} / 10 · Severity-based estimate. No verified CVSS vector.</p><p>${e(f.standard_ref)}</p></details>
    <form id="review-form"><div class="two"><label>Review status<select name="stage">${options(stages,rec?.stage)}</select></label>
      <label>Owner<input name="owner" maxlength="80" value="${e(rec?.owner)}" placeholder="Unassigned"></label></div>
      <label>Review note<textarea rows="3" name="note" maxlength="2000" placeholder="Decision, evidence or follow-up">${e(rec?.note)}</textarea></label>
      <p class="muted">Saved in this tab. Export a review file to keep your decisions.</p>
      <button class="btn primary">${icon('check')} Save review</button></form>`,true);
  $('#review-form').onsubmit=ev=>{
    ev.preventDefault();
    const previous=r.reviews.get(i);
    r.reviews.set(i,Object.fromEntries(new FormData(ev.target)));
    if(new Blob([Review.serialize(r)]).size>32*1024*1024){
      if(previous)r.reviews.set(i,previous);else r.reviews.delete(i);
      return fail(Error('Review file too large. Shorten the note and try again.'));
    }
    r.dirty=true;modal.close();
    if(route==='findings')results();else if(route==='history')comparison();else if(route==='segments')segments();else overview();
    notice('Review saved in this tab.');
  };
}
function historyPage(){
  const choices=index=>runs.map((r,i)=>`<option value="${i}" ${i===index?'selected':''}>#${i+1} · ${e(nameOf(r))}</option>`).join('');
  view.innerHTML=header('Scan history','Compare two reports or reopen an assessment from this tab.',button('import','Import report','up','btn primary'))+`
    <section class="card compare">
      <div class="two"><label>Baseline<select id="before">${choices(base)}</select></label>
        <label>Comparison<select id="after">${choices(after)}</select></label></div>
      <div id="comparison"></div>
    </section>
    <section class="card flush"><div class="card-head"><h2>Assessments</h2><span class="tiny muted">${runs.length} in this tab</span></div>
      ${runs.map((r,i)=>`<div class="run-row">
        <span class="mono muted">#${i+1}</span>
        <div class="grow"><strong>${e(nameOf(r))}</strong> ${lab(r.report.metadata)}
          <div class="sub">${stamp(r.report.metadata)} · ${r.report.findings.length} findings · ${r.reviews.size} reviewed</div></div>
        <button class="btn" data-open="${i}">${active===i?'Current':'Open'} ${icon('arrow')}</button>
      </div>`).reverse().join('')}</section>`;
  $('#before').onchange=ev=>{base=+ev.target.value;comparison();};
  $('#after').onchange=ev=>{after=+ev.target.value;comparison();};
  comparison();
}
function comparison(){
  const old=runs[base], recent=runs[after], box=$('#comparison');
  if(base===after){box.innerHTML=empty('Select two different reports.');return;}
  const diff=Review.compare(old.report,recent.report);
  const oldRows=new Map([...diff.links].map(([i,n])=>[i,old.report.findings[n]]));
  const cats=[['added','New'],['changed','Severity changed'],['same','Recurring'],['absent','Not seen again']];
  box.innerHTML=`${diff.caution?'<p class="warn">The scope, coverage or scanner settings may differ. Check both reports before interpreting changes.</p>':''}
    ${base===0 && after===1?'<p>The revised lab enables authentication, MFA, logging and TLS, removes the default password and restricts network settings.</p>':''}
    <div class="diff">${cats.map(([k,label])=>`<button data-diff="${k}"><b>${diff[k].length}</b>${label}</button>`).join('')}</div>
    <p class="muted">Matched by source, rule, module and file. ${diff.moved.length} matched after a line shift using unique, unchanged evidence. Verify missing findings before closure.</p>
    ${button('handover','Export handover summary','down','link')}
    <div id="delta" class="delta"></div>`;
  let offset=0;
  function show(key) {
    const ids=diff[key],r=key==='absent'?old:recent;
    box.querySelectorAll('[data-diff]').forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.diff===key)));
    const delta=$('#delta');
    delta.innerHTML=table(r,ids.slice(offset,offset+5),'No findings in this group.',r===recent?oldRows:null)+
      (ids.length>5?`<div class="pager">${offset+1}–${Math.min(ids.length,offset+5)} of ${ids.length}
        <div class="actions"><button class="btn" id="dprev" ${offset?'':'disabled'}>Previous</button>
        <button class="btn" id="dnext" ${offset+5>=ids.length?'disabled':''}>Next</button></div></div>`:'');
    if(ids.length>5){
      $('#dprev').onclick=()=>{offset-=5;show(key);};
      $('#dnext').onclick=()=>{offset+=5;show(key);};
    }
  }
  box.querySelectorAll('[data-diff]').forEach(b=>b.onclick=()=>{offset=0;show(b.dataset.diff);});
  show(['added','changed','absent','same'].find(k=>diff[k].length)||'added');
}
function selectRun(i) {
  active=i;go('overview');
}
function addRun(r) {
  if(runs.length>=12)throw Error('This tab holds 10 assessments plus the lab. Export your reviews before opening a fresh tab.');
  runs.push(r);base=active;after=runs.length-1;selectRun(after);
}
function scope(){
  const m=meta(), rows=[
    ['Target',m.target_path],['Assessment',stamp(m)],['Scanner',m.scanner_version],
    ['Modules',m.modules_executed.map(title).join(', ')],['Minimum severity',m.min_severity||'Unknown'],
    ['Files inspected',m.files_inspected],['Skipped',m.files_skipped??'Unknown'],['Partial',m.files_partial??'Unknown'],
    ['Unassessed inputs',m.files_unassessed??'Unknown'],['Hidden findings in score',m.findings_hidden??'Unknown'],
    ['Data inspected',m.bytes_inspected.toLocaleString()+' bytes'],['Duration',m.duration_ms+' ms'],
    ['Adapters',m.integrations_executed?.join(', ')||'None'],['OSV requested',m.live_cve_enabled?'Yes':'No']
  ];
  dialog('Scoring and scope',`<p>Risk is a 0–100 estimate based on severity and confidence. Repeated findings contribute less. The score can change very little after fixes. Compare individual findings to measure change.</p>
    <p>Review labels do not change the underlying score. A zero score cannot certify a system as secure.</p>
    <dl>${rows.map(([k,v])=>`<dt>${k}</dt><dd>${e(v)}</dd>`).join('')}</dl>
    ${(m.notes||[]).map(n=>`<p class="warn">${e(n)}</p>`).join('')}`);
}
function save(data,name,type='application/json'){
  const url=URL.createObjectURL(data instanceof Blob?data:new Blob([data],{type}));
  const a=document.createElement('a');a.href=url;a.download=name;document.body.append(a);
  a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),10000);
}
function exportDialog(){
  const r=run();
  const exports=[['review','Review file','JSON with segment evidence, review notes and the full report. Reopen with Import report.'],
    ['summary','Executive summary','Markdown with aggregate counts only. Excludes paths, notes, titles and evidence.'],
    ['json','Original assessment','SatVulnScan JSON with full paths and evidence, without review notes.']];
  if(r.key && !portable)exports.push(['html','Interactive HTML','Standalone technical report.'],['md','Technical Markdown','Detailed findings and remediation.'],['sarif','SARIF 2.1.0','Machine-readable results for CI tools.']);
  dialog('Export report',`<p>${e(nameOf(r))} · ${r.report.findings.length} findings. Exports include all rows regardless of filters.</p>
    ${exports.map(([fmt,label,sub])=>`<button class="choice" data-export="${fmt}">${icon('down',18)}<span><b>${label}</b><small>${sub}</small></span>${icon('next')}</button>`).join('')}
    <p class="muted">Check full reports for sensitive content before sharing.</p>`);
}
async function download(fmt){
  const r=run(),prefix='satvuln-'+(active+1)+'-';
  if(fmt==='review'){save(Review.serialize(r),prefix+'review.json');r.dirty=false;}
  else if(fmt==='json')save(JSON.stringify(r.report,null,2),prefix+'report.json');
  else if(fmt==='summary')save(Review.brief(r),prefix+'summary.md','text/markdown');
  else save(await api('export?format='+fmt+'&id='+encodeURIComponent(r.key),null,true),prefix+'report.'+fmt);
  modal.close();
}
function scanDialog(selected=boot.modules){
  dialog('New scan',`<form id="scan-form">
    <label>File or directory<input name="target" required placeholder="Example: examples/lab_mission" autocomplete="off" autofocus></label>
    <small>Select a .mission.zip with direct inputs or records, or a .mission.json bundle. Firmware runs Space, Protocols runs Link and Ground station runs Ground.</small>
    <small>Use a relative path or an absolute path inside <code>${e(boot.workspace)}</code>. Choose a trusted local folder without symbolic links.</small>
    <div class="subhead">Assessment modules</div>
    <div class="two checks">${boot.modules.map(k=>`<label><input type="checkbox" name="modules" ${selected.includes(k)?"checked":""} value="${k}">${e(title(k))}</label>`).join('')}</div>
    <label>Minimum severity<select name="min_severity">${options([...levels].reverse())}</select></label>
    <details><summary>Optional external services</summary>
      <div class="checks"><label><input type="checkbox" name="live_cve">Check component names and versions with OSV. May query FIRST for CVE scores and download CISA KEV.</label>
      <label><input type="checkbox" name="integrate_auto">Run installed adapters with local user permissions</label></div>
      <small>Third-party tools may access the network and read other files. Only enable them on trusted inputs.</small></details>
    <div class="actions"><button class="btn primary" id="submit-scan">${icon('play')} Run scan</button>${button('demo','Open synthetic lab','lab','link')}</div>
    <small>Maximum 64 MiB per file, 256 MiB per scan and 5,000 entries. Closing the dialog leaves a running scan active.</small>
    </form>`);
  $('#scan-form').onsubmit=async ev=>{
    ev.preventDefault();
    const form=ev.target, btn=$('#submit-scan'), data=new FormData(form);
    const modules=data.getAll('modules');
    if(!modules.length)return fail(Error('Select at least one module.'));
    if(runs.length>=12)return fail(Error('Export your reviews and open a fresh tab to run more assessments.'));
    btn.disabled=true;btn.textContent='Scanning…';$('#dialog-error').hidden=true;
    try{
      const result=await api('scan',{target:data.get('target').trim(),modules,min_severity:data.get('min_severity'),
                                   live_cve:data.has('live_cve'),integrate_auto:data.has('integrate_auto')});
      const item={...Review.parse(result),key:result.report_id};
      if(!modal.open || !form.isConnected){
        if(runs.length<12){runs.push(item);notice('Scan complete. Open History to review it.');}
      }else addRun(item);
    }catch(err){fail(err);}
    finally{btn.disabled=false;btn.textContent='Run scan';}
  };
}

function library(){
  view.innerHTML=header('Advisories','Bundled reference material · Confirm applicability and versions with the vendor.')+`
    <div class="controls"><label class="search">${icon('search')}<input id="adv-q" maxlength="100" type="search" placeholder="Search by component, advisory or keyword" aria-label="Search advisories"></label>
    ${portable?'':button('nvd','Search NIST NVD online','search')}</div>
    <section id="adv-items" class="card"></section>`;
  function list(){
    const q=$('#adv-q').value.toLowerCase().trim();
    const rows=boot.advisories.filter(a=>[a.id,a.title,a.category,...a.components].join(' ').toLowerCase().includes(q));
    $('#adv-items').innerHTML=`<h2>Local references <span class="count">${rows.length}</span></h2>`+
      (rows.map(a=>`<details><summary>${pill(a.severity)} ${e(a.title)}</summary><div class="mono muted">${e(a.id)} · ${e(a.standard_ref)}</div>
      <p>Candidate versions · ${e(a.bounds)} (upper limits excluded)</p>
      <p>${e(a.description)}</p><p>${e(a.remediation)}</p></details>`).join('')||empty('No local matches.'));
  }
  $('#adv-q').oninput=list;list();
}
async function nvd(){
  const q=$('#adv-q').value.trim();
  if(!q)throw Error('Enter a keyword to send to NIST.');
  const box=$('#adv-items');
  box.innerHTML=empty('Searching NIST NVD…');
  const data=await api('nvd',{q}).catch(err=>{box.innerHTML=empty(err.message);});
  if(data && $('#adv-q')?.value.trim()===q)box.innerHTML=`<h2>NIST NVD</h2><p>${e(data.note)}</p>`+
   data.entries.map(r=>`<details><summary>${e(r.id)} · CVSS ${e(r.cvss)}</summary><p>${e(r.description)}</p></details>`).join('')+
   button('local','Back to local references','prev');
}
async function diagnostics(){
  view.innerHTML=header('System','Mission Control · '+e(boot.version))+
    `<section class="card"><h2>${portable?'Portable review':'Local workspace'}</h2>
      ${portable?`<p>This HTML file runs without a server. Import JSON reports, compare assessments and export reviews. Local file scans, RF input and device checks require the Python package.</p>
        <pre>python3 -m satvuln gui</pre>${button('import','Import report','up','btn primary')}`:
        `<p class="mono">${e(boot.workspace)}</p><p>Run Mission Control with <code>--workspace</code> to choose another directory. Only this computer can connect.</p>
          <div id="sdr"></div>${button('probe','Check connected receivers','radio')}`}
      <p>Reviews are kept in this browser tab. Export a review file before refreshing or closing it. ${portable?'No device checks or online lookups are available offline.':'The local server keeps the last ten scan results in memory until eviction or shutdown.'}</p>
    </section>`;
  if(portable)return;
  const box=document.createElement('section');box.className='card';box.innerHTML=empty('Checking local tools…');view.append(box);
  try{
    const data=await api('status');
    if(!box.isConnected)return;
    $('#sdr').innerHTML=`<p>${data.sdr.installed_count} receiver utilities available. Hardware has not been probed.</p>`;
    box.innerHTML=`<h2>Optional tools</h2>`+data.tools.map(t=>`<details><summary>${e(t.name)} · ${t.installed==='YES'?'Installed':'Optional'}</summary>
      <p>${e(t.purpose)} · ${e(t.license)}</p><pre>${e(t.installed==='YES'?t.path:t.install_hint)}</pre></details>`).join('');
  }catch(err){box.innerHTML=empty(err.message);}
}
function radio(){
  view.innerHTML=header('RF lab','Receive only · '+(portable?'Bundled synthetic spectrum':'Local signal analysis'))+`
    <div class="rf-grid"><section class="card"><h2>RF Catcher</h2>${portable?`<p>Explore the bundled synthetic signal. The Python app supports IQ files and local receivers.</p>
       <pre>python3 -m satvuln gui</pre>`:`<form id="rf-form">
      <label>Input<select id="source" name="source"><option value="demo">Synthetic demo</option><option value="file">IQ file</option>
      <option value="rtl_sdr">RTL-SDR USB</option><option value="rtl_tcp">Local rtl_tcp</option></select></label>
      <div id="iq-fields" hidden><label>IQ file in workspace<input name="iq_file"></label><label>Format<select name="iq_format">${options(['cu8','cs8','cs16','cf32'])}</select></label>
        <label>Start at sample<input type="number" name="sample_offset" step="1" min="0" value="0"></label>
        <small>Use the recording’s actual center and sample rate. GPS L1 review needs 10 ms of centered IQ.</small></div>
      <div id="tcp-fields" hidden><label>Local port<input type="number" min="1" max="65535" name="rtl_tcp_port" value="1234"></label></div>
      <label>Preset<select id="preset">${boot.presets.map((p,i)=>`<option value="${i}" ${p.id==='uhf_cubesat'?'selected':''}>${e(p.name)}</option>`).join('')}</select></label>
      <div class="two"><label>RF (MHz)<input type="number" required step="any" name="rf_freq_mhz" min="0.001"></label>
      <label>LO (MHz)<input type="number" required step="any" name="lnb_lo_mhz" min="0"></label></div>
      <div class="mono" id="if"></div>
      <div class="two"><label>Sample rate (Hz)<input name="sample_rate_hz" type="number" min="1" required></label>
      <label>Gain (dB)<input name="gain_db" type="number" step="any" value="32" required></label></div>
      <label>FFT size<select name="fft_size">${options(['256','512','1024','2048'],'512')}</select></label>
      <div class="checks"><label id="save-option"><input type="checkbox" name="save_iq">Save demo IQ in captures</label></div>
      <small id="rx-note"></small><div class="actions"><button class="btn primary" id="capture">${icon('radio')} Capture</button>
      <button type="button" class="btn" id="sweep" title="Up to 60 snapshots">Start sweep</button></div></form>`}</section>
      <section class="card spectrum" id="spectrum"></section></div>`;
  if(latestRf || portable) plot(latestRf||boot.rf);
  else $('#spectrum').innerHTML=empty('Capture a snapshot to view the spectrum, waterfall and carrier peaks.');
  if(portable)return;
  const form=$('#rf-form');
  function tune(){
    const p=boot.presets[+$('#preset').value];
    for(const k of ['rf_freq_mhz','lnb_lo_mhz','sample_rate_hz'])form.elements[k].value=p[k];
    readout();
  }
  function readout(){
    const {rf_freq_mhz:rf,lnb_lo_mhz:lo}=form.elements;
    $('#if').textContent='Tuner IF · '+Math.abs(+rf.value-lo.value).toFixed(3)+' MHz';
  }
  function source(){
    const src=$('#source').value;
    $('#tcp-fields').hidden=src!=='rtl_tcp';$('#iq-fields').hidden=src!=='file';
    $('#sweep').hidden=src==='file';form.elements.sample_offset.disabled=src!=='file';
    $('#save-option').hidden=src!=='demo';form.elements.save_iq.checked=false;
    $('#rx-note').textContent=src==='rtl_sdr'?'USB snapshots write IQ files to captures.':src==='rtl_tcp'?'Uses a receiver at 127.0.0.1.':'';
  }
  $('#preset').onchange=tune;$('#source').onchange=source;
  form.oninput=()=>{stopSweep();readout();};
  form.onsubmit=ev=>{ev.preventDefault();capture(form);};
  $('#sweep').onclick=()=>{
    if(rfTimer)return stopSweep();
    if(!form.reportValidity())return;
    $('#sweep').textContent='Stop sweep';
    let remaining=59;
    rfTimer=setInterval(()=>{
      if(!remaining--){stopSweep();notice('Sweep complete.');return;}
      capture(form);
    },1700);
    capture(form);
  };
  tune();source();
}
function stopSweep(){
  clearInterval(rfTimer);rfTimer=null;
  if($('#sweep'))$('#sweep').textContent='Start sweep';
}
async function capture(form){
  if(rfBusy)return;
  const data=Object.fromEntries(new FormData(form));data.save_iq=!!data.save_iq;
  if(data.source==='file'){
    data.sample_offset=Number(data.sample_offset);
    const settings={...data,center_rf_mhz:+data.rf_freq_mhz,sample_rate_hz:+data.sample_rate_hz,
      fft_size:+data.fft_size,lnb_lo_mhz:+data.lnb_lo_mhz,gain_db:+data.gain_db};
    if(rfReference && referenceKey(rfReference)===referenceKey(settings))data.baseline_psd_dbfs=rfReference.psd_dbfs;
  }
  const btn=$('#capture');btn.disabled=true;rfBusy=true;
  const label=btn.innerHTML;
  if(data.source==='file')btn.textContent='Analyzing file…';
  try{
    const result=await api('rf/capture',data);
    if(form.isConnected){latestRf=result;plot(result);}
  }catch(err){stopSweep();fail(err);}
  finally{btn.innerHTML=label;btn.disabled=false;rfBusy=false;}
}
function fileSummary(r){
  const c=r.coverage;
  if(!c)return '';
  const gps=r.gps_l1;
  const status={'insufficient':'Need at least 10 ms','inconclusive':'Too few acquired codes',
    'review':'Multiple peaks · review required','no-pattern':'No matching pattern',
    'unsupported-rate':'Unsupported sample rate'};
  const gpsText=gps.status==='not-applicable'?'':`<small>GPS L1 · ${e(status[gps.status]||'Unavailable')}${
    gps.samples?` · ${e(gps.multiple)} of ${e(gps.acquired)} codes with multiple peaks in the first 10 ms · GPS screened ${e(gps.samples)} of ${e(r.samples_analyzed)} samples`:''}</small>
    ${r.sidebands?.tested?`<small>Sideband imbalance · ${e(r.sidebands.flagged)} of ${e(r.sidebands.tested)} blocks flagged · maximum ${e(r.sidebands.max_imbalance_db)} dB</small>`:''}
    <small>Repetition · ${e(r.repetition.flagged)} of ${e(r.repetition.tested)} blocks flagged · Band check · ${e(r.band_review.status)}</small>`;
  return `<div class="floor-check" data-floor="${c.complete?'no-shift':'partial'}">
    <b>${c.complete?'Full file':'Partial file'} · ${e(r.samples_analyzed)} of ${e(c.total)} samples</b>
    <small>Samples ${e(c.start)}–${e(c.end-1)} · ${e(c.blocks)} blocks · Displayed spectrum starts at ${e(c.display_start)}</small>
    ${gpsText}${r.reference_contrast_db==null?'':`<small>Maximum adjacent-band change vs reference · ${e(r.reference_contrast_db)} dB</small>`}
    ${c.next_offset==null?'':`<small>To continue, set Start at sample to ${e(c.next_offset)} and capture again.</small>`}
    </div>`;
}
function floorSummary(change) {
  if(!change)return '';
  const labels={'insufficient':'Need at least 6 full windows','floor-limited':'Measurement floor reached',
    'rise':'Sustained rise','drop':'Sustained drop','no-shift':'No sustained shift'};
  const delta=change.delta_db;
  return `<div class="floor-check" data-floor="${e(change.status)}">
    <b>Noise floor · ${e(labels[change.status]||'Unavailable')}</b>
    <small>${e(change.windows)} FFT windows${delta==null?'':` · Δ ${delta>0?'+':''}${e(delta)} dB · Threshold ${e(change.threshold_db)} dB`}</small>
    <small>Compares early and late FFT windows in this snapshot. A shift alone cannot identify interference.</small></div>`;
}
function referenceKey(r){
  return JSON.stringify([r.source,r.center_rf_mhz,r.sample_rate_hz,r.fft_size,r.lnb_lo_mhz,r.gain_db,r.iq_format]);
}
function referenceView(r){
  if(portable || !['file','demo'].includes(r.source))return '';
  const usable=['rise','drop','no-shift'].includes(r.floor_change?.status);
  const clear=rfReference?button('clearReference','Clear reference',null,'link'):'';
  const pin=usable?button('setReference',rfReference?'Replace reference':'Set as reference',null,'btn'):'';
  let message=usable?'Compare the next snapshot with this one.':'A reference requires six usable windows.';
  if(rfReference===r)message='Reference saved for this tab. Capture another matching snapshot.';
  else if(rfReference && referenceKey(rfReference)!==referenceKey(r))
    message='Source or settings changed. Reference comparison paused.';
  else if(rfReference && usable){
    const delta=r.noise_floor_dbfs-rfReference.noise_floor_dbfs;
    message='Median floor change '+(delta>0?'+':'')+delta.toFixed(2)+' dB vs '+rfReference.timestamp_utc+
      '. Check calibration before comparing files.';
  }
  return `<div class="rf-reference"><small id="comparison-note">${e(message)}</small>
    <div class="actions">${pin}${clear}</div></div>`;
}
function setReference(value){
  rfReference=value;
  const panel=$('#reference-box');
  if(panel)panel.innerHTML=referenceView(latestRf);
}
function plot(r){
  const box=$('#spectrum'),old=$('#water');
  const key=[r.source,r.mode_label,r.center_rf_mhz,r.sample_rate_hz,r.fft_size,r.lnb_lo_mhz,r.gain_db].join('/');
  box.innerHTML=`<h2>Spectrum</h2><p class="mono">${e(r.mode_label)} · ${e(r.timestamp_utc)}</p>
    <div class="facts"><span>Peak ${r.peak_freq_mhz} MHz</span><span>SNR ${r.peak_snr_db} dB</span><span>Floor ${r.noise_floor_dbfs} dBFS</span></div>
    ${fileSummary(r)}${floorSummary(r.floor_change)}
    <div id="reference-box">${referenceView(r)}</div>
    <canvas id="plot" width="960" height="290" aria-label="Signal power by frequency"></canvas>
    <h2>Waterfall</h2><small>One row per snapshot, newest at the top</small>
    <canvas id="water" width="960" height="116" aria-label="Recent snapshots"></canvas>
    <div class="facts"><span>Flatness ${e(r.spectral_flatness)}</span><span>Excess kurtosis ${e(r.spectral_kurtosis)}</span><span>Noise spread ${e(r.noise_sigma_db)} dB</span></div>
    <h2>Carrier peaks</h2><div class="peaks">${r.peaks.map(p=>`<div><b>${p.freq_mhz} MHz</b>${p.power_dbfs} dBFS <span>${p.snr_db} dB SNR</span></div>`).join('')||empty('No peaks in this snapshot.')}</div>
    ${r.anomalies.map(a=>`<p><b>${e(a.title)}</b> · ${e(a.detail)}${a.blocks?`<br><small>${e(a.blocks)} block(s) · First at sample ${e(a.first_sample)}</small>`:''}</p>`).join('')}
    ${r.saved_iq_path?`<p>Saved to ${e(r.saved_iq_path)}</p>`:''}`;
  const ctx=$('#plot').getContext('2d'), wf=$('#water'),wc=wf.getContext('2d');wf.dataset.key=key;
  if(old?.dataset.key===key)wc.drawImage(old,0,6);
  ctx.font='15px monospace';ctx.fillStyle='#a3b7c9';ctx.strokeStyle='#253746';
  const low=Math.min(-90,Math.floor(r.noise_floor_dbfs/10)*10-10);
  for(let i=0;i<=4;i++){
    const y=20+i*55;ctx.fillText(Math.round(low*i/4),4,y+5);
    ctx.beginPath();ctx.moveTo(46,y);ctx.lineTo(950,y);ctx.stroke();
    const index=Math.round((r.freqs_mhz.length-1)*i/4);
    const label=r.freqs_mhz[index].toFixed(3)+(i===4?' MHz':'');
    ctx.textAlign=i===0?'left':i===4?'right':'center';
    ctx.fillText(label,46+904*index/(r.freqs_mhz.length-1),272);
    ctx.textAlign='left';
  }
  ctx.beginPath();ctx.strokeStyle='#5ef2d1';ctx.lineWidth=2;
  const n=r.psd_dbfs.length;
  r.psd_dbfs.forEach((db,i)=>{
    const v=Math.max(0,Math.min(1,db/low));
    ctx.lineTo(46+904*i/(n-1),20+220*v);
    wc.fillStyle=`hsl(${195*v+20} 92% ${62-50*v}%)`;wc.fillRect(46+904*i/n,0,Math.ceil(904/n),6);
  });ctx.stroke();
}
function help(){
  dialog('Mission Control',`<p>Start with the two synthetic lab scans in History. Select a severity or module to open matching findings, then select a row to record a decision.</p>
    <p>Use <b>Import report</b> to load SatVulnScan JSON or a saved review file. Import happens in this browser. Reports stay in memory until you close or reload the tab.</p>
    <p>Export a review file before leaving. Use the executive summary to share counts without paths or evidence.</p>
    ${portable?'<p>For local file scans, launch the full app.</p><pre>python3 -m satvuln gui</pre>':''}
    <p><kbd>/</kbd> Search findings &nbsp; <kbd>Esc</kbd> Close panel</p>
    <div class="actions">${button('compareLab','Compare lab scans','compare','btn primary')}${button('import','Import report','up')}</div>`);
}

async function missionTest(){
  dialog('Mission self-test','<p id="test-busy" role="status">Running local checks on synthetic inputs…</p>');
  const result=await api('mission-selftest',{});
  if(!modal.open || !$('#test-busy'))return;
  const rows=Object.entries(result.baseline), changes=Object.entries(result.deviations);
  const label=id=>e(Review.controls.find(c=>c[0]===id)?.[1]||id);
  dialog('Synthetic self-test · '+(result.passed?'Passed':'Check results'),`
    <p>Local software checks only. No hardware or live services were tested. Your open assessment is unchanged.</p>
    <h3>Expected gaps detected · ${changes.filter(([,v])=>v.passed).length} / ${changes.length}</h3>
    ${changes.map(([id,v])=>`<p>${label(id)} · ${v.passed?'Detected':e(JSON.stringify(v.observed))}</p>`).join('')}
    <h3>Baseline matches · ${rows.filter(([,v])=>v.status==='MATCH').length} / ${rows.length}</h3>
    ${rows.map(([id,v])=>`<details><summary>${label(id)} · ${e(v.status)}</summary>
      ${Object.entries(v.measurements).map(([k,n])=>`<p>${e(k.replaceAll('_',' '))} · ${e(String(n))}</p>`).join('')}</details>`).join('')}
    <div class="actions"><button id="save-selftest" class="btn">Save self-test JSON</button></div>`);
  $('#save-selftest').onclick=()=>save(JSON.stringify(result,null,2),'synthetic-selftest.json');
}
const actions={
  missionTest,
  setReference:()=>setReference(latestRf),clearReference:()=>setReference(null),
  help, scope, scan:scanDialog, close:()=>modal.close(), export:exportDialog, import:()=>{modal.close();$('#import').click();},
  demo:()=>selectRun(0),compareLab:()=>{base=0;after=1;go('history');},
  clear:()=>go('findings'),all:()=>go('findings'),prev:()=>{page--;results();},next:()=>{page++;results();},
  handover:()=>save(Review.handover(runs[base],runs[after]),'mission-handover.md','text/markdown'),
  local:library,nvd,probe:async()=>{
    const out=$('#sdr');out.textContent='Checking receivers…';
    try{const s=await api('probe',{});out.textContent=s.detected_devices.join(' · ')||'No receiver detected by the available utilities.';}
    catch(err){out.textContent=err.message;}
  }
};
document.addEventListener('click',async ev=>{
  const b=ev.target.closest('button,[data-id]');if(!b)return;
  const d=b.dataset;
  try{
    if(d.go)go(d.go);
    else if(d.control)controlDialog(d.control);
    else if(d.observation!==undefined)details(run(),+d.observation);
    else if(d.segment!==undefined)scanDialog(Review.segments[+d.segment].modules);
    else if(d.do)await actions[d.do]();
    else if(d.open!==undefined)selectRun(+d.open);
    else if(d.export)await download(d.export);
    else if(d.severity)go('findings',{severity:d.severity});
    else if(d.module)go('findings',{module:d.module});
    else if(b.closest('[data-id]')){
      const row=b.closest('[data-id]').dataset;details(runs[+row.run],+row.id);
    }
  }catch(err){fail(err);}
});
document.addEventListener('keydown',ev=>{
  if(!boot || modal.open || ev.target.closest('input,textarea,select') || ev.ctrlKey || ev.metaKey)return;
  if(ev.key==='/'){ev.preventDefault();go('findings');$('#query').focus();}
  if(ev.key==='?')help();
});
$('#import').onchange=async ev=>{
  const file=ev.target.files[0];ev.target.value='';if(!file)return;
  try{
    if(file.size>32*1024*1024)throw Error('Reports must be 32 MiB or smaller.');
    const item=Review.parse(JSON.parse(await file.text()));
    addRun(item);notice('Imported in this tab.');
  }catch(err){fail(err instanceof SyntaxError?Error('Unreadable JSON. Your current report is unchanged.'):err);}
};
window.addEventListener('beforeunload',ev=>{
  if(runs.some(r=>r.dirty)){ev.preventDefault();ev.returnValue='';}
});
document.addEventListener('visibilitychange',()=>{if(document.hidden)stopSweep();});
(async()=>{
  try{
    boot=portable?JSON.parse($('#boot-data').textContent):await api('bootstrap');
    start();
  }catch(err){view.innerHTML=empty('Mission Control could not open. '+err.message);}
})();
