'use strict';
const assert = require('node:assert/strict');
const {test} = require('node:test');
const {execFileSync} = require('node:child_process');
const path = require('node:path');
const R = require('../satvuln/web/review.js');
const initial = JSON.parse(execFileSync(process.env.PYTHON || 'python3', ['-c',
  'from satvuln.mission import bootstrap,exercise; import json; print(json.dumps(bootstrap(*exercise())))'
], {cwd:path.resolve(__dirname,'..'),encoding:'utf8'}));
const lab=()=>R.parse(structuredClone(initial.demo));
const revised=()=>R.parse(structuredClone(initial.revised));

test('synthetic revisions match two line shifts and have no new findings',()=>{
  const before=lab(), after=revised();
  const d=R.compare(before.report,after.report);
  assert.deepEqual([d.added.length,d.changed.length,d.same.length,d.absent.length,d.moved.length],[0,0,34,11,2]);
  assert.equal(d.caution,false);
  assert.match(R.handover(before,after),/CRITICAL · 6 to 4/);
  assert.equal(R.compare(after.report,before.report).added.length,11);
});
test('different roots match relative files but warn about comparability',()=>{
  const a=lab().report, b=lab().report;
  b.metadata.target_path='D:\\project';
  b.findings.forEach(f=>f.target=f.target.replace('lab_mission/','D:\\project\\'));
  const d=R.compare(a,b);
  assert.equal(d.same.length,a.findings.length);
  assert.equal(d.caution,true);
});
test('severity changes and changed scope are visible',()=>{
  const a=lab().report,b=lab().report;
  b.findings[0].severity='MEDIUM';
  b.metadata.min_severity='MEDIUM';
  const d=R.compare(a,b);
  assert.deepEqual(d.changed,[0]); assert.equal(d.caution,true);
});
test('ambiguous locations and changes to evidence are not silently merged',()=>{
  const a=lab().report,b=lab().report;
  const row=a.findings.find(f=>f.location.startsWith('line '));
  a.findings=[{...row,location:'line 2'},{...row,location:'line 3'}];
  b.findings=[{...row,location:'line 4'}];
  assert.deepEqual(R.compare(a,b).moved,[]);
  a.findings=[{...row,location:'line 2',evidence:'different'}];
  assert.deepEqual(R.compare(a,b).moved,[]);
});
test('save and reopen an annotated review without changing the scanner data',()=>{
  const r=lab(), entry={stage:'Reviewing',owner:'Lab lead',note:'Check again after review.'};
  r.reviews.set(1,entry);
  const restored=R.parse(JSON.parse(R.serialize(r)));
  assert.deepEqual(restored.reviews.get(1),entry);
  assert.deepEqual(restored.report,r.report);
  assert.equal(r.report.summary.risk_score,99);
  assert.match(R.handover(revised(),r),/25 of these have no owner/);
});
test('aggregate summaries exclude content from private free-text fields',()=>{
  const r=lab(), value='SENSITIVE_MARKER';
  r.reviews.set(0,{stage:'Accepted',owner:value,note:value});
  Object.assign(r.report.metadata,{target_path:value,notes:[value]});
  Object.assign(r.report.findings[0],{target:value,title:value,evidence:value});
  assert.ok(!R.brief(r).includes(value));
  assert.ok(!R.handover(revised(),r).includes(value));
});
test('input validation rejects bad reports and stale review indexes',()=>{
  for (const edit of [
    x=>x.metadata.notes='error', x=>x.summary.risk_rating='other',
    x=>x.summary.risk_score=101, x=>x.findings[0].title={},
    x=>x.findings[0].severity='FAKE', x=>x.findings[1]=x.findings[0],
    x=>x.metadata.min_severity='all', x=>x.metadata.scan_time_utc='in the future'
  ]){
    const item=lab().report;edit(item);
    assert.throws(()=>R.parse(item),/valid SatVulnScan/);
  }
  assert.throws(()=>R.parse({format:'satvuln-review-1',report:lab().report,
    reviews:[{index:999,owner:'',note:'',stage:'Open'}]}));
});
test('rebuild severity totals and discard any imported server key',()=>{
  const item=lab().report;
  item.summary.severity_counts.CRITICAL=0;item.report_id='revision';
  const restored=R.parse(item);
  assert.equal(restored.report.summary.severity_counts.CRITICAL,6);
  assert.equal(restored.report.report_id,undefined);
  assert.equal(restored.key,undefined);
});
test('older reports keep missing metadata explicit',()=>{
  const item=lab().report;
  delete item.metadata.min_severity;
  delete item.metadata.files_skipped;
  const r=R.parse(item);
  assert.match(R.brief(r),/severity unknown/);
  assert.ok(R.compare(r.report,revised().report).caution);
});

// Exercise template and controller code with inert element stubs. No browser or network.
const vm=require('node:vm');
const fs=require('node:fs');
function controller(local=false) {
  const slots=new Map();
  function slot(key){
    if(local && key==='#boot-data')return null;
    if(!slots.has(key))slots.set(key,{innerHTML:'',dataset:{},value:'',
      querySelectorAll:()=>[],showModal(){this.open=true;},close(){this.open=false;}});
    return slots.get(key);
  }
  if(!local)slot('#boot-data').textContent=JSON.stringify(initial);
  const context=vm.createContext({
    document:{querySelector:slot,querySelectorAll:()=>[],addEventListener:()=>{}},
    window:{addEventListener:()=>{},scrollTo:()=>{}},
    drawOrbit:()=>{}, clearInterval:()=>{}, console
  });
  for(const filename of ['review.js','app.js']){
    const source=fs.readFileSync(path.resolve(__dirname,'../satvuln/web',filename),'utf8');
    const code=filename==='app.js'?source.slice(0,source.lastIndexOf('(async()=>{')):source;
    vm.runInContext(code,context,{filename});
  }
  context.seed=structuredClone(initial);
  const call=src=>vm.runInContext(src,context);
  call('boot=seed;start()');
  return {call,slot};
}
test('dashboard templates, severity filtering, review drawer and comparisons',()=>{
  const {call,slot}=controller();
  assert.match(slot('#view').innerHTML,/Mission overview/);
  assert.match(slot('#view').innerHTML,/Import report/);
  assert.equal(slot('#nav-count').textContent,45);
  call("go('findings',{severity:'CRITICAL'})");
  assert.equal(slot('#results').innerHTML.match(/<tr data-id/g).length,6);
  call('details(run(),0)');
  assert.match(slot('#modal').innerHTML,/Save review/);
  call("go('history')");
  assert.match(slot('#comparison').innerHTML,/2 matched after a line shift/);
  assert.match(slot('#comparison').innerHTML,/Export handover summary/);
  call("go('library')");
  assert.match(slot('#adv-items').innerHTML,/Local references/);
});
test('served UI offers local scans and all server export types',()=>{
  const {call,slot}=controller(true);
  assert.match(slot('#view').innerHTML,/New scan/);
  call('scanDialog()');
  assert.equal(slot('#modal').innerHTML.match(/name="modules"/g).length,9);
  call('exportDialog()');
  for(const name of ['review','json','summary','html','md','sarif']){
    assert.ok(slot('#modal').innerHTML.includes('data-export="'+name+'"'));
  }
});
test('imported values render as text in tables and details',()=>{
  const {call,slot}=controller();
  call("run().report.findings[0].title='<i>private & item</i>';overview();details(run(),0)");
  for (const key of ['#view','#modal']) {
    assert.ok(!slot(key).innerHTML.includes('<i>private'));
    assert.ok(slot(key).innerHTML.includes('&lt;i&gt;private &amp; item&lt;/i&gt;'));
  }
});

test('coverage summary preserves unreadable capture count and rejects invalid counts',()=>{
  const r=lab();
  r.report.metadata.captures_unassessed=2;
  assert.match(R.brief(r),/Unassessed captures 2/);
  r.report.metadata.captures_unassessed=-1;
  assert.throws(()=>R.parse(r.report),/valid SatVulnScan/);
});

test('RF summary distinguishes a shift from missing baseline data',()=>{
  const {call}=controller();
  assert.match(call("floorSummary({status:'rise',windows:8,delta_db:10,threshold_db:6})"),/Sustained rise/);
  assert.match(call("floorSummary({status:'insufficient',windows:3})"),/at least 6 full windows/);
  assert.equal(call("floorSummary(null)"),'');
});

test('advisory search displays the Requests package boundary',()=>{
  const {call,slot}=controller();
  call("go('library')");
  slot('#adv-q').value='CVE-2024-35195';
  slot('#adv-q').oninput();
  const text=slot('#adv-items').innerHTML;
  assert.match(text,/Requests session/);
  assert.match(text,/2\.32\.0/);
  assert.doesNotMatch(text,/urllib3/);
});

test('RF reference is session-local and pauses on incompatible settings',()=>{
  const {call}=controller(true);
  call("rfReference={source:'demo',sample_rate_hz:1000,fft_size:512,noise_floor_dbfs:-50,floor_change:{status:'no-shift'}}");
  assert.match(call("referenceView({...rfReference,noise_floor_dbfs:-42})"),/\+8.00 dB/);
  for(const prop of ["source:'file'","sample_rate_hz:2000","fft_size:256","gain_db:40","iq_format:'cu8'"]){
    assert.match(call("referenceView({...rfReference,"+prop+"})"),/comparison paused/);
  }
  assert.equal(call("referenceView({source:'rtl_sdr'})"),'');
});

test('IQ file results distinguish partial coverage from a short GPS input',()=>{
  const {call}=controller(true);
  const view=call(`fileSummary({coverage:{start:0,end:8192,blocks:1,display_start:0,total:16384,next_offset:8192},
    samples_analyzed:8192,gps_l1:{status:'insufficient'},repetition:{tested:1,flagged:0},
    band_review:{status:'insufficient'},reference_contrast_db:0})`);
  assert.match(view,/Partial file/);
  assert.match(view,/Start at sample to 8192/);
  assert.match(view,/Need at least 10 ms/);
  assert.match(view,/0 dB/);
  assert.equal(call('fileSummary({})'),'');
});

test('segment controls keep manual evidence separate from findings and risk',()=>{
  const r=lab(), raw=JSON.stringify(r.report);
  assert.equal(new Set(R.controls.map(c=>c[0])).size,15);
  const control=R.controls.find(c=>c[0]==='api');
  const record={reference:'External report 19',answers:['Yes','Yes'],note:'Restricted lab notes'};
  assert.equal(R.assessment(r,control).decision,'No evidence');
  r.evidence.set('api',record);
  assert.equal(R.assessment(r,control).decision,'Reconcile findings');
  record.answers[0]='No';
  assert.equal(R.assessment(r,control).decision,'Gap reported');
  assert.equal(JSON.stringify(r.report),raw);
  const saved=JSON.parse(R.serialize(r));
  assert.deepEqual(R.parse(saved).evidence.get('api'),record);
  assert.doesNotMatch(R.brief(r),/External report|Restricted lab/);
  assert.match(R.brief(r),/Ground · 1 of 5 records · 1 reported gaps/);
  saved.evidence[0].answers[0]='pass';
  assert.throws(()=>R.parse(saved),/valid SatVulnScan/);
});
test('segment panels support combined or independent local scans and offline review',()=>{
  for(const local of [true,false]){
    const {call,slot}=controller(local);
    call("go('segments')");
    const html=slot('#view').innerHTML;
    assert.equal(html.match(/data-control=/g).length,15);
    assert.equal((html.match(/data-segment=/g)||[]).length,local?3:0);
    if(local){
      call('scanDialog(Review.segments[0].modules)');
      assert.equal(slot('#modal').innerHTML.match(/name="modules" checked/g).length,2);
    }
  }
});

test('automated records persist separately from decisions and reject inconsistent data',()=>{
  const report=lab().report;
  const row={file:1,segment:'space',control:'apid',status:'GAP',differences:1};
  report.metadata.mission_checks=[row];
  const run=R.parse(report);
  const c=R.controls.find(control=>control[0]==='apid');
  assert.equal(R.assessment(run,c).measured,'GAP');
  assert.equal(R.assessment(run,c).decision,'No evidence');
  run.evidence.set('apid',{answers:['Yes','Yes'],reference:'Lab 1',note:''});
  const reopened=R.parse(JSON.parse(R.serialize(run)));
  assert.equal(R.assessment(reopened,c).measured,'GAP');
  assert.match(R.brief(reopened),/GAP · 1/);
  row.status='MATCH';
  assert.throws(()=>R.parse(report),/valid SatVulnScan/);
  row.differences=0;
  row.segment='ground';
  assert.throws(()=>R.parse(report),/valid SatVulnScan/);
});

test('archive evidence survives review export and rejects invalid fingerprints',()=>{
  const report=lab().report;
  const row={file:1,segment:'link',control:'frames',status:'MATCH',differences:0,
    artifacts:{'frames.csv':'a'.repeat(64)},detail:'Compared frames.csv'};
  report.metadata.mission_checks=[row];
  const reopened=R.parse(JSON.parse(R.serialize(R.parse(report))));
  assert.deepEqual(reopened.report.metadata.mission_checks,[row]);
  row.artifacts['frames.csv']='BAD';
  assert.throws(()=>R.parse(report),/valid SatVulnScan/);
});

test('direct IQ measurements round trip with capture fingerprints',()=>{
  const report=lab().report;
  const row={file:1,segment:'link',control:'channel',status:'MATCH',differences:0,
    mode:'direct',measurements:{sent:3,p95_ms:60},
    artifacts:{'channel.cu8':'b'.repeat(64),'timing.csv':'c'.repeat(64)}};
  report.metadata.mission_checks=[row];
  const reopened=R.parse(JSON.parse(R.serialize(R.parse(report))));
  assert.deepEqual(reopened.report.metadata.mission_checks,[row]);
  row.artifacts['../channel.cu8']='c'.repeat(64);
  assert.throws(()=>R.parse(report),/valid SatVulnScan/);
});

test('synthetic self-test is local and does not replace the operator report',async()=>{
  const {call,slot}=controller(true);
  call("go('segments')");
  assert.match(slot('#view').innerHTML,/Run synthetic self-test/);
  const before=call('run()');
  call("api=async()=>({passed:true,baseline:{hardware:{status:'MATCH',measurements:{peak_us:120000}}},deviations:{hardware:{passed:true}}})");
  await call('actions.missionTest()');
  assert.match(slot('#modal').innerHTML,/peak us · 120000/);
  assert.equal(call('run()'),before);
  const offline=controller(false);
  offline.call("go('segments')");
  assert.doesNotMatch(offline.slot('#view').innerHTML,/Run synthetic self-test/);
});
