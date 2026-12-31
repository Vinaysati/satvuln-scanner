// Pure review logic is shared by the offline and served workspaces.
const Review = (() => {
  const levels = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
  const stages = ['Open', 'Reviewing', 'Mitigated', 'Accepted', 'False positive'];
  // Criteria are analyst attestations. Related scanner observations never certify a control.
  const segments = [
    {name:'Space', subtitle:'Onboard systems', modules:['firmware','fsw_sast'], controls:[
      ['firmware','Firmware review','Record the approved Ghidra or IDA report and build identifier.',
        ['Image matches the reviewed build','Reviewer signed off the disassembly report'],/^SAT-FW-/],
      ['hardware','Hardware assurance','Review sampled reset, ready and debug signals. Confirm hardware behavior separately.',
        ['Production debug access is restricted','Fault recovery meets the safety plan'],/^SAT-FW-DEBUG/],
      ['apid','Command handlers & APIDs','Compare the approved command register with the handler inventory.',
        ['Every assigned APID has an owner','Every handler has an approved mapping'],null],
      ['source','Source safety','Review the source revision and the resolution of memory safety and input handling findings.',
        ['Memory safety findings resolved','Untrusted input handling reviewed'],/^SAT-(SAST-C-|FW-UNSAFE)/],
      ['dictionary','CCSDS dictionary','Check the released command dictionary against the flight build.',
        ['Schema and revision match','Command identifiers are unique'],null]
    ]},
    {name:'Link', subtitle:'RF & communications', modules:['protocol','pcap','rf'], controls:[
      ['frames','AX.25 & CCSDS conformance','Inspect AX.25 integrity and CCSDS packet boundaries for the supplied profile.',
        ['Frame formats conform to the approved profile','Malformed frame handling reviewed'],/^SAT-PROTO-(AX25|CCSDS)/],
      ['commands','Command authorization','Compare local role decisions with policy. Verify receiver enforcement separately.',
        ['Unauthorized requests are rejected','Rejections are logged'],/^SAT-PROTO-(MAV|SDLS|CSP)/],
      ['keys','Authentication & keys','Reference a key management audit. Never paste key material.',
        ['Authentication is required','Rotation and revocation records are current'],/^SAT-(RF-TRANSEC|PROTO-SDLS|SAST-C-HARDCODED)/],
      ['freshness','Replay protection','Check freshness policy and the approved sequence handling report.',
        ['Freshness checks are enabled','Reset and restart behavior is documented'],/^SAT-(RF-NO-ANTIREPLAY|PROTO-CCSDS-SEQ)/],
      ['channel','RF & hardware in the loop','Reference a calibrated recording and the channel emulator or HIL report.',
        ['Receiver settings and coverage verified','Channel results meet the lab acceptance limits'],/^SAT-RF-(FREQ|NO-INTERFERENCE|STATIC|SPECTRUM)/]
    ]},
    {name:'Ground', subtitle:'Mission control & station', modules:['ground','supply_chain','fsw_sast'], controls:[
      ['client','Station client software','Review the deployed client build and local security settings.',
        ['Approved client version deployed','Secrets and logging controls reviewed'],/^SAT-(SAST-PY|GND-(DEFAULT|AUDIT|PLAINTEXT))/],
      ['api','API access & transport','Compare configuration and access review records against station policy.',
        ['API access requires authentication','TLS and certificate validation enforced'],/^SAT-GND-(AUTH|MFA|TLS|CERT|CLEARTEXT|CORS)/],
      ['orbit','TLE data integrity','Check provenance, age and integrity of orbital inputs.',
        ['Approved source and freshness confirmed','Checksum and object identity verified'],/^SAT-RF-TLE/],
      ['network','Network segmentation','Use the approved zone diagram and reviewed firewall policy.',
        ['Command and business networks separated','Cross-zone access limited to approved flows'],/^SAT-(GND-WILDCARD|PCAP-SENSITIVE)/],
      ['inventory','Dependency review','Check the package digests and compare the release with supplier records.',
        ['Versions and digests reconciled','Outstanding advisories triaged'],/^SAT-(SC-|CVE-|ADV-)/]
    ]}
  ];
  const controls=segments.flatMap(s=>s.controls);
  const answers=['Unknown','Yes','No'];
  function assessment(run,control) {
    const [id,,,questions,pattern]=control;
    const record=run.evidence.get(id);
    const related=[];
    run.report.findings.forEach((f,i)=>{
      if(pattern?.test(f.id)||f.id==='SAT-LAB-'+id.toUpperCase())related.push(i);
    });
    const checks=(run.report.metadata.mission_checks||[]).filter(row=>row.control===id);
    const measured=['GAP','UNASSESSED','MATCH'].find(status=>checks.some(row=>row.status===status));
    const values=record?.answers||questions.map(()=>'Unknown');
    const decision=values.includes('No')?'Gap reported':!record?.reference.trim()?'No evidence':
      values.includes('Unknown')?'Incomplete':related.length?'Reconcile findings':'Reviewed';
    return {related,decision,values,measured,checks};
  }
  const labels = {
    fsw_sast:'Source review', ground_segment:'Ground station', protocol_audit:'Protocols', pcap_audit:'Packet capture',
    supply_chain:'Supply chain', firmware_audit:'Firmware', rf_config_audit:'RF & orbit',
    protocol:'Protocols', pcap:'Packet capture', firmware:'Firmware', rf:'RF & orbit', ground:'Ground station'
  };
  const title = key => Object.hasOwn(labels,key) ? labels[key] : key;
  const clean = value => value.replaceAll('\\','/').replace(/\/$/,'');
  function identity(report,f) {
    const path = clean(f.target), base = clean(report.metadata.target_path);
    const file = path.startsWith(base+'/') ? path.slice(base.length+1)
               : path === base ? path.split('/').pop() : path;
    return JSON.stringify([f.source_tool||'satvuln-native',f.module,f.id,file,f.location||'']);
  }

  function counts(items) {
    const tally = Object.fromEntries(levels.map(l=>[l,0]));
    items.forEach(f=>tally[f.severity]++);
    return tally;
  }

  function compare(base, current) {
    const prior = new Map(base.findings.map((f,i)=>[identity(base,f),i]));
    const unmatched=[], added=[], same=[], changed=[], moved=[];
    const links=new Map();
    function match(i,n) {
      links.set(i,n);
      if (base.findings[n].severity!==current.findings[i].severity) changed.push(i);
      else same.push(i);
    }
    current.findings.forEach((f,i)=>{
      const k=identity(current,f), n=prior.get(k);
      if (n===undefined) unmatched.push(i);
      else { match(i,n); prior.delete(k); }
    });
    // Only pair uniquely identifiable, unchanged evidence at a shifted line.
    const moveKey=(r,f)=> /^line \d+$/.test(f.location) && f.evidence
      ? JSON.stringify([identity(r,{...f,location:''}),f.title,f.evidence]) : null;
    function unique(r,indices) {
      const map=new Map();
      for(const i of indices){
        const k=moveKey(r,r.findings[i]);
        if(k)map.set(k,map.has(k)?null:i);
      }
      return map;
    }
    const earlier=unique(base,prior.values()), later=unique(current,unmatched);
    for(const i of unmatched){
      const k=moveKey(current,current.findings[i]), n=earlier.get(k);
      if(later.get(k)!==i || n==null){added.push(i);continue;}
      prior.delete(identity(base,base.findings[n]));
      moved.push(i);
      match(i,n);
    }
    const a=base.metadata, b=current.metadata;
    const signature = m => JSON.stringify([[...m.modules_executed].sort(),
      [...(m.integrations_executed||[])].sort(), m.min_severity, m.live_cve_enabled,
      m.scanner_version, m.files_inspected, m.files_skipped, m.files_partial, !!m.synthetic]);
    const caution = signature(a)!==signature(b) || !a.min_severity || !b.min_severity
       || clean(a.target_path)!==clean(b.target_path) || [a,b].some(m=>m.files_partial || m.files_skipped || !m.files_inspected);
    return {added,same,changed,moved,links,absent:[...prior.values()],caution};
  }

  function parse(input) {
    const fail = () => { throw Error('Choose a valid SatVulnScan JSON report or review file.'); };
    const wrapped = input?.format === 'satvuln-review-1';
    const r = wrapped ? input.report : input;
    const m=r?.metadata, s=r?.summary;
    const string = x=>typeof x==='string' && x.length<=65536;
    const list = a=>Array.isArray(a) && a.length<=1000 && a.every(string);
    const nat = n=>Number.isSafeInteger(n) && n>=0;
    if (!m || !s || !Array.isArray(r.findings) || r.findings.length>10000 ||
        !string(m.target_path) || !m.target_path || !list(m.modules_executed) ||
        !list(m.notes??[]) || !list(m.integrations_executed??[]) ||
        !string(m.scan_time_utc) || !Number.isFinite(Date.parse(m.scan_time_utc)) ||
        !string(m.scanner_version) || !nat(m.files_inspected) || !nat(m.bytes_inspected) ||
        !Number.isFinite(m.duration_ms) || m.duration_ms<0 ||
        !nat(s.risk_score) || s.risk_score>100 ||
        !['MINIMAL','LOW','MODERATE','HIGH','CRITICAL','UNASSESSED','PARTIAL'].includes(s.risk_rating) ||
        s.total_findings!==r.findings.length ||
        (m.min_severity!==undefined && !levels.includes(m.min_severity)) ||
        ['files_seen','files_skipped','files_partial','captures_unassessed','files_unassessed','findings_hidden'].some(k=>m[k]!==undefined && !nat(m[k])) ||
        ['synthetic','live_cve_enabled'].some(k=>m[k]!==undefined && typeof m[k]!=='boolean')) fail();
    if (m.notes===null || m.integrations_executed===null) fail();
    const seen = new Set();
    for (const f of r.findings) {
      if (!f || !levels.includes(f.severity) || !['id','module','title','target','confidence',
            'description','remediation','evidence'].every(k=>string(f[k])) ||
          !['location','source_tool','category','sparta_id','standard_ref','sparta_tactic']
            .every(k=>f[k]===undefined || string(f[k])) ||
          !Number.isFinite(f.cvss_score) || f.cvss_score<0 || f.cvss_score>10) fail();
      const key=identity(r,f);
      if(seen.has(key)) fail();
      seen.add(key);
    }
    if(m.module_files!==undefined && (!m.module_files || typeof m.module_files!=='object' ||
       Array.isArray(m.module_files) || !Object.values(m.module_files).every(nat)))fail();
    if(m.mission_checks!==undefined){
      if(!Array.isArray(m.mission_checks)||m.mission_checks.length>75000)fail();
      for(const row of m.mission_checks){
        if(!row||!nat(row.file)||!row.file||!segments.some(s=>s.name.toLowerCase()===row.segment&&
           s.controls.some(c=>c[0]===row.control)))fail();
        if(row.detail!==undefined&&(!string(row.detail)||row.detail.length>256))fail();
        if(row.artifacts!==undefined&&(!row.artifacts||typeof row.artifacts!=='object'||Array.isArray(row.artifacts)||
          Object.keys(row.artifacts).length>4||!Object.entries(row.artifacts).every(([key,value])=>
            (key==='channel.cu8'||/^[a-z.]{1,48}$/.test(key))&&string(value)&&/^[a-f0-9]{64}$/.test(value))))fail();
        if(row.status==='UNASSESSED'?row.differences!==null:
           !nat(row.differences)||row.status!==(row.differences?'GAP':'MATCH'))fail();
      }
    }
    const evidence=new Map();
    if(wrapped && input.evidence!==undefined){
      if(!Array.isArray(input.evidence)||input.evidence.length>controls.length)fail();
      for(const item of input.evidence){
        const control=controls.find(c=>c[0]===item?.id);
        if(!control||evidence.has(item.id)||!string(item.reference)||!item.reference.trim()||
          item.reference.length>180||!string(item.note)||item.note.length>1000||
          !Array.isArray(item.answers)||item.answers.length!==control[3].length||
          !item.answers.every(v=>answers.includes(v)))fail();
        evidence.set(item.id,{reference:item.reference,answers:item.answers,note:item.note});
      }
    }
    const reviews = new Map();
    if(wrapped) {
      if(!Array.isArray(input.reviews) || input.reviews.length>r.findings.length) fail();
      for (const item of input.reviews) {
        if(!item || !nat(item.index) || item.index>=r.findings.length ||
          !stages.includes(item.stage) || !string(item.owner) || !string(item.note) ||
          item.owner.length>80 || item.note.length>2000 || reviews.has(item.index)) fail();
        reviews.set(item.index,{stage:item.stage,owner:item.owner,note:item.note});
      }
    }
    // Derive totals from the actual rows. Never take a server-side export ID from a file.
    const report={metadata:m,findings:r.findings,summary:{...s,severity_counts:counts(r.findings)}};
    return {report,reviews,evidence};
  }

  function serialize(run) {
    const reviews=Array.from(run.reviews,([index,record])=>({index,...record}));
    const evidence=Array.from(run.evidence,([id,record])=>({id,...record}));
    return JSON.stringify({format:'satvuln-review-1', report:run.report,reviews,evidence});
  }

  function brief(run) {
    const {metadata:m,summary:s,findings:f}=run.report;
    const count=counts(f);
    const lines=['# Mission assessment summary','',m.synthetic?'Synthetic lab exercise':'Local assessment',
      '', '## Scope','',m.files_inspected+' files inspected across '+m.modules_executed.length+' modules.',
      'Minimum severity '+(m.min_severity || 'unknown')+'.',
      'Skipped files '+(m.files_skipped??'unknown')+'. Partial files '+(m.files_partial??'unknown')+'.','',
      ...(m.files_unassessed?['Unassessed inputs '+m.files_unassessed+'.','']:[]),
      ...(m.findings_hidden?['Risk includes '+m.findings_hidden+' hidden findings.','']:[]),
      ...(m.captures_unassessed?['Unassessed captures '+m.captures_unassessed+'.','']:[]),
      '## Findings','',f.length+' findings. '+(m.files_inspected ? 'Risk estimate '+s.risk_score+'/100 ('+s.risk_rating+').' : 'Local coverage unverified.'),'',
      ...levels.map(l=>'- '+l+' · '+count[l]),'','## Review progress','',
      ...stages.map(stage=>'- '+stage+' · '+f.filter((_,i)=>(run.reviews.get(i)?.stage||'Open')===stage).length),
      '', '## Lab evidence','',
      ...['MATCH','GAP','UNASSESSED'].map(status=>'- '+status+' · '+(m.mission_checks||[]).filter(row=>row.status===status).length),
      '',
      ...segments.map(seg=>'- '+seg.name+' · '+seg.controls.filter(([id])=>run.evidence.has(id)).length+
        ' of 5 records · '+seg.controls.filter(c=>assessment(run,c).decision==='Gap reported').length+' reported gaps'),
      '', 'These are scanner observations. Validate the evidence and scope before making a release decision.',''];
    return lines.join('\n');
  }
  function handover(previous,recent) {
    const d=compare(previous.report,recent.report);
    const left=counts(previous.report.findings), right=counts(recent.report.findings);
    const pending=recent.report.findings.map((f,i)=>[f,recent.reviews.get(i)])
      .filter(([f,r])=>levels.indexOf(f.severity)<2 && (!r || ['Open','Reviewing'].includes(r.stage)));
    return ['# Mission handover','',
      previous.report.metadata.synthetic || recent.report.metadata.synthetic ? 'Includes synthetic data.' : 'Assessment comparison.',
      d.caution ? 'Coverage may differ. Check both scopes before interpreting changes.' : 'Reported scope settings match.',
      '', '## Changes','',
      '- New · '+d.added.length,
      '- Recurring at the same severity · '+d.same.length,
      '- Severity changed · '+d.changed.length,
      '- Matched after a line shift · '+d.moved.length+' (included above)',
      '- Not seen again · '+d.absent.length,
      '', '## Baseline and latest counts','',
      ...levels.map(level=>'- '+level+' · '+left[level]+' to '+right[level]),'',
      '## Review queue','',
      pending.length+' critical or high findings still open or under review.',
      pending.filter(([,r])=>!r?.owner?.trim()).length+' of these have no owner.',
      '', 'Verify missing findings before closure. Review decisions apply only to the report in which they were made.',''
    ].join('\n');
  }
  return {segments,controls,answers,assessment,levels,stages,title,identity,parse,counts,compare,serialize,brief,handover};
})();
if (typeof module!=='undefined') module.exports=Review;
