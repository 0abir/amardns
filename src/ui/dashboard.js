var BASE='',_D=null,_tmr=null,_bo=500,_BMAX=60000,_ref=false,_listsLoaded=false,_sleeping=false,_lastActive=Date.now(),_idleCheckTmr=null;var _CURRENT_MACHINE_ID=document.documentElement.dataset.machine;var _FLY_REGION=document.documentElement.dataset.region;var _TARGET_INSTANCE=_CURRENT_MACHINE_ID;
var _isMouseDown=false;
if(typeof window!=='undefined'){
  window.addEventListener('mousedown',function(){_isMouseDown=true;},true);
  window.addEventListener('mouseup',function(){_isMouseDown=false;},true);
  window.addEventListener('blur',function(){_isMouseDown=false;});
}
var _expandedGroups=new Set();
var _blockPage=1, _blockPageSize=25;
var _wlPage=1, _wlPageSize=25;
var _bpPage=1, _bpPageSize=25;
var _lastBlkCount=null;
var _lastWlCount=null;
var _lastBpCount=null;
function isNodeSelected(node){
  if(!node)return false;
  var sel=typeof window!=='undefined'&&window.getSelection&&window.getSelection();
  if(!sel||sel.isCollapsed||!sel.rangeCount)return false;
  for(var i=0;i<sel.rangeCount;i++){
    var r=sel.getRangeAt(i);
    try{
      if(r.intersectsNode?r.intersectsNode(node):(node.contains(r.commonAncestorContainer)||r.commonAncestorContainer.contains(node)))return true;
    }catch(e){
      if(node.contains(r.commonAncestorContainer)||r.commonAncestorContainer.contains(node))return true;
    }
  }
  return false;
}try { sessionStorage.removeItem('amardns_token'); sessionStorage.removeItem('amardns_key'); } catch (_) {}
if(!_TARGET_INSTANCE&&typeof window!=='undefined'&&window.location.search){var _u=new URL(window.location.href);_TARGET_INSTANCE=_u.searchParams.get('instance')||'';}
function wp(p){return BASE+p;}
function tc(r){if(!r)return'var(--sub)';var ru=r.toUpperCase();if(ru.includes('ABIR'))return'#00e5cc';if(ru.includes('GSB'))return'#4285f4';if(ru.includes('MALWARE')||ru.includes('RANSOMWARE'))return'#ff2d6b';if(ru.includes('DGA'))return'#9d4edd';if(ru.includes('PHISH')||ru.includes('SOCIAL_ENGINEERING'))return'#fbbf24';if(ru.includes('TYPOSQUAT'))return'#f97316';if(ru.includes('BRAND_IMPERSONAT')||ru.includes('LEET_IMPERSONAT'))return'#e879f9';if(ru.includes('ALIKE')||ru.includes('LOOKALIKE')||ru.includes('SCRIPT_MIX')||ru.includes('IDN'))return'#f43f5e';if(ru.includes('REBIND'))return'#fb7185';if(ru.includes('TRACK'))return'#00ffe7';if(ru.includes('MINER'))return'#c084fc';if(ru.includes('C2')||ru.includes('BEACON'))return'#a855f7';if(ru.includes('TUNNEL'))return'#34d399';if(ru.includes('BURST')||ru.includes('FLOOD'))return'#38bdf8';if(ru.includes('SCAN'))return'#facc15';if(ru.includes('AI'))return'#b8ff57';if(ru.includes('MANUAL')||ru.includes('BLOCKLIST'))return'#fcd34d';if(ru.includes('AD'))return'#6ee7b7';if(ru.includes('AUTO'))return'#ff8c00';return'var(--sub)';}
function fd(s){if(!s)return'';if(s<60)return s+'s';var m=Math.round(s/60);if(m<60)return m+'m';var h=Math.round(m/60);if(h<24)return h+'h';var d=Math.round(h/24);if(d<7)return d+'d';var w=Math.round(d/7);if(w<4)return w+'w';var mo=Math.round(d/30);if(mo<12)return mo+'mo';return Math.round(d/365)+'y';}
function tab(el){
  var id=el.dataset.tab;
  document.querySelectorAll('.tab').forEach(function(t){t.classList.remove('on');});
  document.querySelectorAll('.tc').forEach(function(t){t.classList.remove('on');});
  el.classList.add('on');
  var tcEl=document.getElementById('tc-'+id);
  if(tcEl){tcEl.classList.add('on');renderTab(id);}
}
var _tabData={};
function renderTab(id){
  if(id==='console'){initConsole();return;}
  if(!_D)return;
  if(id==='logs')renderLogs(_D);
  if(id==='brain')renderBrain(_D);
  if(id==='heatmap')loadHeatmap();
  if(id==='intelligence'){renderIntelligence(_D);loadBlock();loadWhitelist();loadBypasslist();}
  if(id==='security')renderSecurity(_D);
  if(id==='admin')renderAdmin(_D);
}

// Themed Cyberpunk Modal System
var _modalResolver = null;
function uiConfirm(msg, opts, cb) {
  if (typeof opts === 'function') { cb = opts; opts = {}; }
  opts = opts || {};
  return new Promise(function(resolve) {
    if (_modalResolver) { _modalResolver(false); }
    _modalResolver = function(val) {
      _closeModal();
      if (cb) cb(val);
      resolve(val);
    };

    var bd = document.getElementById('ui-modal-backdrop');
    var titleEl = document.getElementById('ui-modal-title');
    var msgEl = document.getElementById('ui-modal-msg');
    var submsgEl = document.getElementById('ui-modal-submsg');
    var iconBadge = document.getElementById('ui-modal-icon-badge');
    var confirmBtn = document.getElementById('ui-modal-confirm');
    var cancelBtn = document.getElementById('ui-modal-cancel');

    if (!bd || !confirmBtn || !cancelBtn) {
      if (cb) cb(false);
      resolve(false);
      return;
    }

    bd.className = 'modal-backdrop';
    if (opts.danger || opts.type === 'danger') {
      bd.classList.add('type-danger');
      confirmBtn.className = 'btn btn-d modal-btn';
      iconBadge.textContent = '!';
    } else if (opts.warning || opts.type === 'warning') {
      bd.classList.add('type-warning');
      confirmBtn.className = 'btn btn-w modal-btn';
      iconBadge.textContent = '!';
    } else {
      confirmBtn.className = 'btn btn-p modal-btn';
      iconBadge.textContent = '›_';
    }

    titleEl.textContent = opts.title || 'AMARDNS // SYSTEM CONFIRMATION';
    msgEl.textContent = msg || '';
    if (opts.submsg) {
      submsgEl.textContent = opts.submsg;
      submsgEl.style.display = 'block';
    } else {
      submsgEl.style.display = 'none';
    }

    confirmBtn.textContent = opts.confirmText || (opts.alertOnly ? 'OK' : 'CONFIRM');
    cancelBtn.textContent = opts.cancelText || 'CANCEL';
    cancelBtn.style.display = opts.alertOnly ? 'none' : 'inline-flex';

    bd.classList.add('open');
    bd.setAttribute('aria-hidden', 'false');

    setTimeout(function() {
      if (opts.danger && cancelBtn && cancelBtn.style.display !== 'none') {
        cancelBtn.focus();
      } else if (confirmBtn) {
        confirmBtn.focus();
      }
    }, 50);
  });
}

function uiAlert(msg, opts, cb) {
  if (typeof opts === 'function') { cb = opts; opts = {}; }
  opts = opts || {};
  opts.alertOnly = true;
  opts.title = opts.title || 'AMARDNS // NOTICE';
  return uiConfirm(msg, opts, cb);
}

function _closeModal() {
  var bd = document.getElementById('ui-modal-backdrop');
  if (bd) {
    bd.classList.remove('open');
    bd.setAttribute('aria-hidden', 'true');
  }
  _modalResolver = null;
}

// Wire modal click & keyboard interactions
(function _initModalEvents() {
  function _bind() {
    var bd = document.getElementById('ui-modal-backdrop');
    var closeBtn = document.getElementById('ui-modal-close');
    var cancelBtn = document.getElementById('ui-modal-cancel');
    var confirmBtn = document.getElementById('ui-modal-confirm');

    if (confirmBtn) {
      confirmBtn.onclick = function() {
        if (_modalResolver) _modalResolver(true);
      };
    }
    if (cancelBtn) {
      cancelBtn.onclick = function() {
        if (_modalResolver) _modalResolver(false);
      };
    }
    if (closeBtn) {
      closeBtn.onclick = function() {
        if (_modalResolver) _modalResolver(false);
      };
    }
    if (bd) {
      bd.onclick = function(e) {
        if (e.target === bd && _modalResolver) {
          _modalResolver(false);
        }
      };
    }
    document.addEventListener('keydown', function(e) {
      var backdrop = document.getElementById('ui-modal-backdrop');
      if (!backdrop || !backdrop.classList.contains('open') || !_modalResolver) return;
      if (e.key === 'Escape') {
        e.preventDefault();
        _modalResolver(false);
      } else if (e.key === 'Enter') {
        var cancelEl = document.getElementById('ui-modal-cancel');
        if (document.activeElement === cancelEl) {
          e.preventDefault();
          _modalResolver(false);
        } else {
          e.preventDefault();
          _modalResolver(true);
        }
      }
    });
  }
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', _bind);
  } else {
    _bind();
  }
})();

// Intercept browser alert and confirm to enforce theme
window.alert = function(msg) {
  return uiAlert(msg);
};
window.confirm = function(msg) {
  console.warn('[AmarDNS] Intercepted native confirm(); routed to themed uiConfirm');
  uiConfirm(msg);
  return false;
};

function toast(msg,type,dur){
  var t=document.createElement('div');t.className='toast '+(type||'in');t.textContent=msg;
  document.getElementById('tarea').appendChild(t);
  setTimeout(function(){t.remove();},dur||3000);
}
function feedCrossMatchRow(ai) {
  var label = 'Feed Cross-Match';
  if (ai.feedSyncInProgress) return [label, 'Synchronizing', 'cv-w'];
  if (!ai.abirOk || !ai.commonOk) return [label, 'Feed unavailable', 'cv-b'];
  if (ai.abirCrossMatched && ai.commonCrossMatched) return [label, '100% Verified', 'cv-g'];
  if (!ai.feedTotalsAvailable) return [label, 'Loaded · published totals unavailable', 'cv-w'];
  var threat = ai.abirSize - ai.abirTotalEntries;
  var whitelist = ai.commonSize - ai.commonTotalEntries;
  function difference(count) {
    if (count === 0) return 'matches';
    return Math.abs(count).toLocaleString() + (count < 0 ? ' below' : ' above') + ' expected';
  }
  return [label, 'Loaded · threat ' + difference(threat) + '; whitelist ' + difference(whitelist), 'cv-w'];
}
function fmt(n){if(n==null)return'—';n=+n;if(n>=1e6)return(n/1e6).toFixed(1)+'M';if(n>=1e3)return(n/1e3).toFixed(1)+'k';return''+Math.round(n);}
function fms(ms){if(!ms&&ms!==0)return'—';if(ms>=1000)return(ms/1000).toFixed(1)+'s';return ms+'ms';}
function su(u){return ' '+u.trim();}
function st(id,html){
  var el=document.getElementById(id);
  if(!el)return;
  if(isNodeSelected(el)||(_isMouseDown&&el.contains(document.activeElement)))return;
  if(el.innerHTML!==html)el.innerHTML=html;
}
function setAlert(msg){var el=document.getElementById('alertbar');if(!el)return;if(msg){el.classList.add('on');document.getElementById('alerttxt').textContent=msg;}else{el.classList.remove('on');}}

function renderDP(id,rows){
  var el=document.getElementById(id);
  if(!el)return;
  if(isNodeSelected(el)||(_isMouseDown&&el.contains(document.activeElement)))return;
  var children=el.children;
  if(children.length===rows.length){
    for(var i=0;i<rows.length;i++){
      var rowEl=children[i];
      var kEl=rowEl.querySelector('.dk');
      var vEl=rowEl.querySelector('.dv');
      if(kEl&&kEl.textContent!==rows[i][0])kEl.textContent=rows[i][0];
      if(vEl){
        var newV=rows[i][1];
        var newCls='dv '+(rows[i][2]||'');
        if(vEl.className!==newCls)vEl.className=newCls;
        if(vEl.textContent!==String(newV)&&!isNodeSelected(vEl))vEl.textContent=newV;
      }
    }
    return;
  }
  var html='';
  rows.forEach(function(r){html+='<div class="dr"><span class="dk">'+escHtml(r[0])+'</span><span class="dv '+escHtml(r[2]||'')+'">'+escHtml(r[1])+'</span></div>';});
  if(el.innerHTML!==html&&!isNodeSelected(el)&&!_isMouseDown)el.innerHTML=html;
}

function dismissAppLoader(){
  var l=document.getElementById('app-loader');
  if(l&&!l.classList.contains('loaded')){
    l.classList.add('loaded');
    setTimeout(function(){if(l&&l.parentNode)l.parentNode.removeChild(l);},450);
  }
}

function render(d){
  dismissAppLoader();
  _D=d;
  if(d.isViewOnly){
    var vb=document.getElementById('view-badge');
    if(!vb){
      var hdr=document.querySelector('header');
      if(hdr){
        vb=document.createElement('div');
        vb.id='view-badge';
        vb.style.cssText='background:rgba(0,229,204,0.12);border:1px solid rgba(0,229,204,0.4);border-radius:6px;padding:6px 12px;margin:8px 0;display:flex;align-items:center;gap:8px;font-size:10px;color:var(--txt)';
        vb.innerHTML='<span style="color:var(--acc1);font-weight:700">VIEW-ONLY ACCESS</span><span style="color:var(--mut)">Logged in via HMAC token. All changes and token generation are locked.</span>';
        hdr.parentNode.insertBefore(vb,hdr.nextSibling);
      }
    }
    ['btn-add-block','btn-clear-block','btn-add-wl','btn-clear-wl','btn-add-bp','btn-clear-bp','btn-is-allow','btn-is-block','btn-is-save','btn-is-clear','btn-block-active','btn-block-deactive','btn-mode-public','btn-mode-private','btn-reset-cb','btn-clear-sh','btn-clear-inc','btn-nuke','btn-prune-noise','btn-import-brain','btn-apply-update','btn-rollback-update'].forEach(function(id){
      var b=document.getElementById(id);
      if(b){b.disabled=true;b.style.opacity='0.4';b.style.cursor='not-allowed';b.title='Locked in View-Only Mode';}
    });
    var tf=document.getElementById('tok-form');
    var tp=document.getElementById('tok-perm-msg');
    if(tf)tf.style.display='none';
    if(tp)tp.style.display='block';
  }
  var ai=d.ai||{},sh=d.selfHeal||{},cfg=d.config||{},nn=(d.perpetualAI&&d.perpetualAI.nn)||{};
  var now=Date.now();
  // Autoload lists once on first data
  if(!_listsLoaded){_listsLoaded=true;loadBlock();loadWhitelist();loadBypasslist();loadInstantBlocker();}
  var isBlockerActive=(typeof cfg.instantBlockEnabled==='boolean')?cfg.instantBlockEnabled:(d.intelligence&&typeof d.intelligence.instantBlockEnabled==='boolean'?d.intelligence.instantBlockEnabled:false);
  if(typeof isBlockerActive==='boolean'){
    updateInstantBlockerUI(isBlockerActive,null,cfg.instantBlockSourcesCount,cfg.instantBlockRulesCount);
  }

  // Header
  var iso=document.getElementById('iso-lbl');
  var nInfo=d.node||{};var mId=nInfo.machineId||d.isolateId||_CURRENT_MACHINE_ID||'local';var reg=nInfo.region?(nInfo.region+'').toUpperCase():(_FLY_REGION?_FLY_REGION.toUpperCase():'EDGE');var shortId=mId.length>14?mId.slice(0,14):mId;
  iso.textContent=reg+' '+shortId;
  iso.title='Edge region: '+reg+' · Machine UID: '+mId;
  iso.style.display='';
  var rps=ai.rps||0;
  var mode=(ai.lbMode&&ai.lbMode.length)?ai.lbMode:rps>200?'STRESS':rps<5?'FAST':'BALANCED';
  var lbbar=document.getElementById('lbbar');
  var modeMap={'FAST':'fast','BALANCED':'balance','STRESS':'flood'};
  lbbar.className='lbbar '+(modeMap[mode]||'balance');
  document.getElementById('lb-ico').innerHTML=mode==='FAST'?'>>':mode==='STRESS'?'~~':'=';
  st('lb-mode',mode+' MODE');
  var subMap={'FAST':'Single best upstream · Low load','BALANCED':'Hedged race · Normal load','STRESS':'All upstreams raced · High load'};
  st('lb-sub',subMap[mode]);
  st('lb-rps',rps.toFixed(1)+su('R/s'));

  // Narrative
  var nm=document.getElementById('nar-msg');if(d.narrative&&nm&&!isNodeSelected(nm))nm.textContent=d.narrative;
  var nt=document.getElementById('nar-ts');if(nt&&!isNodeSelected(nt))nt.textContent=new Date().toLocaleTimeString();

  // Stats grid
  var cts=ai.cts||0;
  var grid=document.getElementById('sgrid');
  var dbInfo=d.db||(d.storage&&d.storage.db)||{};
  var dbCount=dbInfo.totalRecords||((dbInfo.blocklistDomains||0)+(dbInfo.whitelistDomains||0))||0;
  var walB=(dbInfo.walBytes!=null)?dbInfo.walBytes:((dbInfo.walMB||0)*1048576);
  var dbWalStr=walB>=1048576?(walB/1048576).toFixed(2)+' MB WAL':(walB/1024).toFixed(1)+' KB WAL';
  var rawPeak = (ai.rpsPeak != null) ? Number(ai.rpsPeak) : (Number(ai.rps) || 0);
  window._maxNetworkPeak = Math.max(window._maxNetworkPeak || 0, rawPeak, Number(ai.rps) || 0);
  var peakLoad = window._maxNetworkPeak;
  var stats=[
    {id:'req',label:'DNS Requests',val:fmt(d.dnsRequestsTotal),sub:'Total processed',color:'#38bdf8'},
    {id:'hit',label:'Cache Hit',val:(d.cache&&d.cache.hitRate)||'0%',sub:fmt(d.cache&&d.cache.hits||0)+' hits',color:'#a78bfa'},
    {id:'neg',label:'Neg-Cache',val:fmt(ai.negCacheHits),sub:'Upstream saves',color:'#34d399'},
    {id:'users',label:'Active Devices',val:fmt(ai.activeDevices!=null?ai.activeDevices:0),sub:(ai.activeDevices!=null?ai.activeDevices:0)+' dev · '+(ai.activeIps!=null?ai.activeIps:0)+' IP',color:'#22d3ee'},
    {id:'cts',label:'Threat Score',val:cts,sub:cts<20?'Nominal':cts<50?'Elevated':'High',color:cts>60?'#ff2d6b':cts>30?'#ffcc00':'#34d399'},
    {id:'brain',label:'Brain',val:ai.brainLoading?'Warming…':(ai.brainUtilization||0)+su('%'),sub:ai.brainLoading?'Loading from PulseDB…':(ai.domainIQSize||0)+' domains learned',color:'#b8ff57'},
    {id:'dga',label:'DGA Blocked',val:fmt(ai.dgaBlocked||0),sub:ai.dgaBlocked?'Classifier blocked':'0 detected · Active',color:ai.dgaBlocked?'#ff2d6b':'#38bdf8'},
    {id:'burst',label:'Burst Events',val:fmt(ai.burstEvents||0),sub:ai.burstEvents?'Query spikes':'0 spikes · Normal flow',color:ai.burstEvents?'#f97316':'#38bdf8'},
    {id:'rep',label:'Rep Blocks',val:fmt(ai.repBlocks),sub:'Reputation engine',color:'#ff2d6b'},
    {id:'rebind',label:'Rebind Blocks',val:fmt(ai.rebindBlocks),sub:'DNS rebinding',color:'#fbbf24'},
    {id:'alike',label:'Alike Domain',val:fmt(ai.alikeBlocks),sub:'Brand lookalike',color:'#f97316'},
    {id:'ab',label:'Auto-Blocked',val:fmt(ai.autoBlockActive||0),sub:ai.autoBlockActive?ai.autoBlockActive+' active blocks':(ai.alikeBlocks||0)+' total AI blocks',color:ai.autoBlockActive?'#ff2d6b':'#38bdf8'},
    {id:'drift',label:'Answer Drifts',val:fmt(ai.answerDrifts),sub:'IP set changes',color:'#38bdf8'},
    {id:'dcc',label:'Category Hits',val:fmt(ai.dccHits||0),sub:(ai.dccHits?ai.dccHits+' categorized':'miner·c2·tracker'),color:'#c084fc'},
    {id:'nx',label:'NX Alarms',val:fmt(ai.nxAlarms),sub:'Upstream filter',color:'#f97316'},
    {id:'swarm',label:'Swarm Alarms',val:fmt(ai.swarmAlarms||(ai.swarmSnap&&ai.swarmSnap.alarms)||0),sub:ai.swarmAlarms?'Cross-client flood':'0 floods · Nominal',color:ai.swarmAlarms?'#f472b6':'#38bdf8'},
    {id:'wal_records',label:'PulseDB Records',val:fmt(dbCount),sub:dbWalStr,color:'#00ffe7'},
    {id:'lat',label:'Avg Latency',val:(d.avgLatency!=null?d.avgLatency:0)+su(' ms'),sub:'Resolution time',color:'#00ffe7'},
    {id:'abir',label:'ABIR Blocks',val:fmt(ai.abirBlocks||0),sub:ai.abirBlocks?'Custom feed blocks':'0 blocked · Active',color:'#38bdf8'},
    {id:'blk_rate',label:'Block Rate',val:d.blockRate||'0.0%',sub:'Threats filtered',color:'#ff2d6b'},
    {id:'load',label:'Network Load',val:peakLoad.toFixed(1)+su(' peak'),sub:(ai.lbMode||'FAST')+' mode',color:'#a78bfa'},
    {id:'aero_cache',label:'AERO Cache',val:fmt((d.cache&&d.cache.size)||(d.storage&&d.storage.cache&&d.storage.cache.size)||0),sub:'In-memory wire',color:'#38bdf8'},
    {id:'shield',label:'Shield',val:fmt((ai.repBlocks||0)+(ai.dgaBlocked||0)+(ai.rebindBlocks||0)+(ai.alikeBlocks||0)+(ai.abirBlocks||0)+(ai.autoBlockActive||0)+(ai.gsbBlocked||0)+(ai.ttlGuardBlocks||0)+(ai.scheduleBlocks||0)),sub:'Total blocked',color:'#00ffe7'},
    {id:'mem',label:'RAM Allocation',val:((d.node&&d.node.memory&&d.node.memory.rssMB!=null)?d.node.memory.rssMB:((d.memory&&d.memory.rssMB!=null)?d.memory.rssMB:0))+su(' MB'),sub:'Zero-GC · '+((d.node&&d.node.memory&&d.node.memory.totalCapMB)||(d.memory&&d.memory.totalCapMB)||200)+'MB Cap',color:'#00ffe7'},
    {id:'fp',label:'Rogue Clients',val:fmt((ai.fpSuspicious&&ai.fpSuspicious.length)||ai.fpEvents||0),sub:(ai.fpSuspicious&&ai.fpSuspicious.length)?ai.fpSuspicious.length+' scanners flagged':'0 detected · Clean',color:(ai.fpSuspicious&&ai.fpSuspicious.length)?'#ff2d6b':'#34d399'},
    {id:'dnssec',label:'DNSSEC forwarding',val:fmt(d.dnssec&&d.dnssec.validationsTotal||0),sub:(d.dnssec&&d.dnssec.secure!=null?d.dnssec.secure+' trusted AD · '+(d.dnssec.status||'Unknown'):'Waiting for status'),color:'#50fa7b'},
    {id:'singleflight',label:'Singleflight Dedup',val:fmt(d.singleflight&&d.singleflight.coalesced||0),sub:(d.singleflight&&d.singleflight.inFlight!=null?d.singleflight.inFlight+' in-flight':'Coalesced dedup'),color:'#bd93f9'},
    {id:'aiver',label:'AI Version',val:(ai.brainVersion||'1.00.00'),sub:'v'+fmt(ai.learningCycles||0)+' cycles',color:'#9d4edd'},
    {id:'abir-bf',label:'ABIR Feed',val:ai.isFeedSyncing?'SYNCING...':(ai.abirOk?fmt(ai.abirSize)+' loaded':'OFFLINE'),sub:(ai.abirTotalEntries||ai.abirSize)?(Number(String(ai.abirTotalEntries||ai.abirSize).replace(/_/g,'')).toLocaleString()+' total'):'—',color:ai.isFeedSyncing?'#38bdf8':(ai.abirOk?'#00e5cc':'#ff2d6b')},
    {id:'com-bf',label:'Common Feed',val:ai.isFeedSyncing?'SYNCING...':(ai.commonOk?fmt(ai.commonSize)+' loaded':'OFFLINE'),sub:(ai.commonTotalEntries||ai.commonSize)?(Number(String(ai.commonTotalEntries||ai.commonSize).replace(/_/g,'')).toLocaleString()+' total'):'—',color:ai.isFeedSyncing?'#38bdf8':(ai.commonOk?'#b8ff57':'#ff2d6b')},
  ];
  if(!grid.children||grid.children.length!==stats.length||!document.getElementById('sc-mem')||!document.getElementById('sc-fp')||!document.getElementById('sc-dnssec')||!document.getElementById('sc-singleflight')){
    grid.innerHTML=stats.map(function(s){
      var cls=s.val&&s.val!=='0'&&s.val!=='0.0'&&s.val!=='—'&&s.val!=='0%'?'sc-active':'';
      return'<div class="sc '+cls+'" id="sc-'+s.id+'">'+
        '<div class="sl" style="color:'+s.color+'">'+s.label+'</div>'+
        '<div class="sv cv-t" id="sc-v-'+s.id+'">'+s.val+'</div>'+
        '<div class="ss" id="sc-s-'+s.id+'">'+s.sub+'</div>'+
        '</div>';
    }).join('');
  }else{
    for(var si=0;si<stats.length;si++){
      var sc=stats[si];
      var elCard=document.getElementById('sc-'+sc.id);
      if(elCard){
        var isActive=sc.val&&sc.val!=='0'&&sc.val!=='0.0'&&sc.val!=='—'&&sc.val!=='0%';
        if(isActive&&!elCard.classList.contains('sc-active'))elCard.classList.add('sc-active');
        else if(!isActive&&elCard.classList.contains('sc-active'))elCard.classList.remove('sc-active');
        var elV=document.getElementById('sc-v-'+sc.id);
        if(elV&&elV.innerHTML!==sc.val&&!isNodeSelected(elV)&&!_isMouseDown)elV.innerHTML=sc.val;
        var elS=document.getElementById('sc-s-'+sc.id);
        if(elS&&elS.innerHTML!==sc.sub&&!isNodeSelected(elS)&&!_isMouseDown)elS.innerHTML=sc.sub;
        if(sc.id==='users'&&d.devices&&d.devices.length){
          elCard.title=d.devices.map(function(dv){return (dv.id===dv.ip?'':dv.id+' · ')+(dv.type||'device')+' ('+dv.ip+') - '+dv.count+' reqs';}).join(String.fromCharCode(10));
        }
        if(sc.id==='abir-bf'){
          elCard.title='ABIR Feed: '+(ai.abirSize||0).toLocaleString()+' loaded / '+(ai.abirTotalEntries||0).toLocaleString()+' total'+(ai.abirCrossMatched?' (Cross-matched 100%)':'');
        }
        if(sc.id==='com-bf'){
          elCard.title='Common Feed: '+(ai.commonSize||0).toLocaleString()+' loaded / '+(ai.commonTotalEntries||0).toLocaleString()+' total'+(ai.commonCrossMatched?' (Cross-matched 100%)':'');
        }
      }
    }
  }

  // Cache
  var c = d.cache || {};
  var threatBloom = (c.threatBloomDomains != null) ? c.threatBloomDomains : 0;
  var wlBloom = (c.whitelistBloomDomains != null) ? c.whitelistBloomDomains : 0;
  var totalBloom = (c.bloomTotalDomains != null) ? c.bloomTotalDomains : (threatBloom + wlBloom);

  renderDP('dp-cache', [
    ['Hits', fmt(c.hits), 'cv-g'],
    ['Misses', fmt(c.misses), ''],
    ['Hit Rate', c.hitRate || '—', 'cv-i'],
    ['Neg-Cache Size', fmt(ai.negCacheSize), ''],
    ['Bloom Domains (Total)', Number(totalBloom).toLocaleString(), 'cv-t'],
    ['Threat Bloom Loaded', Number(threatBloom).toLocaleString(), 'cv-b'],
    ['Whitelist Bloom Loaded', Number(wlBloom).toLocaleString(), 'cv-g'],
  ]);

  // Config
  renderDP('dp-cfg',[
    ['Hedge', (cfg.hedgeMs != null ? cfg.hedgeMs + 'ms' : '—'), ''],
    ['Timeout', (cfg.fetchTimeoutMs != null ? cfg.fetchTimeoutMs + 'ms' : '—'), ''],
    ['CB Threshold', (cfg.cbThreshold != null ? Math.round(cfg.cbThreshold * 100) + '%' : '—'), ''],
    ['Cache TTL', (cfg.minCacheTtl != null && cfg.maxCacheTtl != null ? cfg.minCacheTtl + 's – ' + cfg.maxCacheTtl + 's' : '—'), ''],
    ['Storage', cfg.storageEngine || 'PulseDB (WAL) + AeroCache', 'cv-g'],
    ['HMAC Auth', cfg.hmacAuth ? 'on' : 'off', cfg.hmacAuth ? 'cv-g' : 'cv-w'],
    ['DNS Mode', (cfg.dnsMode || 'private').toUpperCase(), cfg.dnsMode === 'public' ? 'cv-g' : 'cv-w']
  ]);

  // DNSSEC forwarding
  var sec = d.dnssec || {};
  renderDP('dp-dnssec', [
    ['Forwarding mode', sec.status || 'Unknown', ''],
    ['Upstream answers assessed', fmt(sec.validationsTotal || 0), 'cv-t'],
    ['Trusted upstream AD', fmt(sec.secure || 0), 'cv-g'],
    ['Rejected answers', fmt(sec.bogus || 0), sec.bogus > 0 ? 'cv-b' : ''],
    ['Insecure answers', fmt(sec.insecure || 0), ''],
    ['Trusted upstreams configured', fmt(sec.trustedUpstreams || 0), ''],
    ['IANA anchor inventory', fmt(sec.rootTrustAnchors || 0), '']
  ]);

  // Protocols & Dedup Panel
  var proto = d.protocols || {};
  var sf = d.singleflight || {};
  var feat = d.features || {};
  renderDP('dp-protocols', [
    ['DNS-over-HTTPS (DoH)', fmt(proto.doh || 0), 'cv-t'],
    ['DNS-over-TLS (DoT)', fmt(proto.dot || 0), 'cv-t'],
    ['DNS-over-QUIC (DoQ)', fmt(proto.doq || 0), 'cv-t'],
    ['DNS-over-HTTP/3 (DoH3)', fmt(proto.doh3 || 0), 'cv-t'],
    ['Plain DNS (UDP/TCP 53)', fmt(proto.plain || 0), 'cv-t'],
    ['Singleflight Dedup Savings', fmt(sf.coalesced || 0) + ' coalesced', 'cv-g'],
    ['Active In-Flight Locks', fmt(sf.inFlight || 0), 'cv-i'],
    ['CNAME Chain Flattening', fmt((feat.cnameFlattening && feat.cnameFlattening.resolved) || 0) + ' resolved', 'cv-g']
  ]);

  // Threat Intel Summary card
  var ttlBlocks=(feat.ttlGuard&&feat.ttlGuard.blocks)||ai.ttlGuardBlocks||0;
  var canaryHits=(feat.canary&&feat.canary.hits)||ai.canaryHits||0;
  var raceWins=(feat.upstreamRacing&&feat.upstreamRacing.wins)||ai.raceWins||0;
  var schedBlocks=(feat.scheduledBlocking&&feat.scheduledBlocking.totalBlocks)||ai.scheduleBlocks||0;
  var totalBlocked=(ai.repBlocks||0)+(ai.dgaBlocked||0)+(ai.rebindBlocks||0)+(ai.alikeBlocks||0)+(ai.autoBlockActive||0)+(ai.abirBlocks||0)+ttlBlocks+schedBlocks;
  var threatLevel=totalBlocked===0?'All Clear':totalBlocked<10?'Low Activity':totalBlocked<50?'Elevated':'High Activity';
  var threatColor=totalBlocked===0?'cv-g':totalBlocked<10?'cv-t':totalBlocked<50?'cv-w':'cv-b';
  renderDP('dp-threat-summary',[
    ['Status',threatLevel,threatColor],
    ['TTL Manipulation Guard',feat.ttlGuard&&feat.ttlGuard.enabled!==false?'ACTIVE ('+fmt(ttlBlocks)+' blocked)':'OFF',ttlBlocks>0?'cv-b':'cv-g'],
    ['Canary Detector',canaryHits>0?'LEAK DETECTED ('+fmt(canaryHits)+')':'ARMED (Clean)',canaryHits>0?'cv-b':'cv-g'],
    ['Upstream Hedged Race',fmt(raceWins)+' queries won','cv-g'],
    ['Passive DNS Timeline',fmt((feat.passiveDns&&feat.passiveDns.trackedDomains)||ai.passiveDnsCount||0)+' domains · '+fmt((feat.passiveDns&&feat.passiveDns.driftEvents)||0)+' drifts','cv-t'],
    ['Scheduled Blocking',fmt(feat.scheduledBlocking&&feat.scheduledBlocking.activeRules||0)+' rules ('+fmt(schedBlocks)+' blocked)','cv-w'],
    ['Cache Compression (zstd)',(feat.cacheCompression&&feat.cacheCompression.ratio)||'Active','cv-t'],
    ['Burst Rate Watcher',fmt((feat.rateLimiter&&feat.rateLimiter.softLimitHits)||ai.softLimitHits||0)+' bursts',((feat.rateLimiter&&feat.rateLimiter.softLimitHits>0)||ai.softLimitHits>0)?'cv-w':'cv-g'],
    ['DGA / Algorithmic Blocked',fmt(ai.dgaBlocked),ai.dgaBlocked>0?'cv-b':'cv-g'],
    ['Alike Domains Detected',fmt(ai.alikeBlocks),ai.alikeBlocks>0?'cv-w':'cv-b'],
    ['DNS Rebinding Attempts',fmt(ai.rebindBlocks),ai.rebindBlocks>0?'cv-b':'cv-g'],
    ['AI Auto-Blocks Active',fmt(ai.autoBlockActive),ai.autoBlockActive>0?'cv-w':'cv-g'],
    ['Reputation Blocks',fmt(ai.repBlocks),ai.repBlocks>0?'cv-b':'cv-g'],
    ['ABIR Threat Blocks',fmt(ai.abirBlocks||0),ai.abirBlocks>0?'cv-b':'cv-g'],
    ['Category Hits (C2/Miner)',fmt(ai.dccHits||0),ai.dccHits>0?'cv-w':'cv-g'],
    ['Swarm Flood Alarms',fmt(ai.swarmAlarms||0),ai.swarmAlarms>0?'cv-b':'cv-g'],
    ['ABIR Feed',ai.abirTotalEntries||ai.abirSize?Number(String(ai.abirTotalEntries||ai.abirSize).replace(/_/g,'')).toLocaleString()+' domains':'OFFLINE',ai.abirOk?'cv-g':'cv-b'],
    ['Common Whitelist',ai.commonTotalEntries||ai.commonSize?Number(String(ai.commonTotalEntries||ai.commonSize).replace(/_/g,'')).toLocaleString()+' rules':'OFFLINE',ai.commonOk?'cv-g':'cv-b'],
    feedCrossMatchRow(ai),
    ['Google Safe Browsing',ai.gsbOk?'ACTIVE ('+ai.gsbKeyCount+' keys)':'OFFLINE (No API key)',ai.gsbOk?'cv-g':'cv-b'],
    ['Domains in IQ Map',fmt(ai.domainIQSize||0),'cv-i'],
    ['Neural AI Inferences',fmt(ai.decisionsMade||0),'cv-t'],
  ]);

  // Upstreams
  renderUpstreams(d);
  // Profiles
  renderProfiles(d);

  // Incident
  renderInc(d.intelligence||{},'inc-ov');

  // Logs
  var acts=(sh.recentActions||[]).slice().reverse();
  var anos=(sh.recentAnomalies||[]).slice().reverse();
  st('act-cnt',acts.length);st('ano-cnt',anos.length);
  function lhtml(entries,tp){
    if(!entries.length)return'<div style="color:var(--mut);font-size:11px;padding:4px">Nothing logged.</div>';
    return entries.map(function(e){
      var d=new Date(e.t);var ts=(d.getHours()<10?'0':'')+d.getHours()+':'+(d.getMinutes()<10?'0':'')+d.getMinutes()+':'+(d.getSeconds()<10?'0':'')+d.getSeconds();
      var lbl=tp==='act'?e.action:e.type,det=tp==='act'?e.reason:(e.err||e.ip||'');
      var clr=tp==='act'?tc(det):'var(--sub)';
      return'<div class="le '+(tp==='act'?'act':'ano')+'"><span class="lt">'+ts+'</span><span><span class="ltype">'+escHtml(lbl)+'</span>'+(det?'<span class="lbody">— <span style="color:'+clr+'">'+escHtml(det)+'</span></span>':'')+'</span></div>';
    }).join('');
  }
  var elAct=document.getElementById('log-act');if(elAct&&!isNodeSelected(elAct)&&!_isMouseDown){var hAct=lhtml(acts,'act');if(elAct.innerHTML!==hAct){var t=elAct.scrollTop;elAct.innerHTML=hAct;elAct.scrollTop=t;}}
  var elAno=document.getElementById('log-ano');if(elAno&&!isNodeSelected(elAno)&&!_isMouseDown){var hAno=lhtml(anos,'ano');if(elAno.innerHTML!==hAno){var t2=elAno.scrollTop;elAno.innerHTML=hAno;elAno.scrollTop=t2;}}

  // Security
  renderSecurity(d);

  var actTab=document.querySelector('.tab.on');if(actTab&&actTab.dataset&&actTab.dataset.tab){
    var tid=actTab.dataset.tab;
    if(tid==='intelligence'){
      renderIntelligence(d);
      var curBlk=(dbInfo.blocklistDomains||0)+(ai.autoBlockActive||0);
      curBlk += ':' + (dbInfo.blockObservationsRevision||0);
      var curWl=(dbInfo.whitelistDomains||0) + ':' + (dbInfo.whitelistHitsRevision||0);
      var curBp=(cfg.bypasslistCount||0);
      if(_lastBlkCount!==curBlk){_lastBlkCount=curBlk;loadBlock();}
      if(_lastWlCount!==curWl){_lastWlCount=curWl;loadWhitelist();}
      if(_lastBpCount!==curBp){_lastBpCount=curBp;loadBypasslist();}
      var isBlockerActive=(typeof cfg.instantBlockEnabled==='boolean')?cfg.instantBlockEnabled:(d.intelligence&&typeof d.intelligence.instantBlockEnabled==='boolean'?d.intelligence.instantBlockEnabled:false);
      if(typeof isBlockerActive==='boolean'){
        updateInstantBlockerUI(isBlockerActive,null,cfg.instantBlockSourcesCount,cfg.instantBlockRulesCount);
      }
    }
    else if(tid==='logs')renderLogs(d);
    else if(tid==='brain')renderBrain(d);
    else if(tid==='security')renderSecurity(d);
    else if(tid==='admin')renderAdmin(d);
  }

  var foot=document.getElementById('footer');if(foot&&!isNodeSelected(foot))foot.textContent='Updated '+new Date().toLocaleTimeString()+' · Amar DNS';
}

var _logs = [];
var _selectedLogId = null;
var _logAutoScroll = true;
var _logPaused = false;
var _logFilter = '';
var _filterStatus = 'ALL';
var _filterProto = 'ALL';
var _filterSearch = '';
var _dnssecFilter = 'all';
var _userScrolledLogs = false;
var _lastTotalQueries = 0;
var _lastLogTime = 0;
var _lastRenderedLogSig = '';

function escHtml(s){
  if(s==null)return '';
  return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');
}
var _esc = escHtml;

function padStr(s, len) {
  s = '' + (s || '');
  while (s.length < len) s += ' ';
  return s;
}

function formatReasonTag(raw) {
  if (!raw || raw === 'none' || raw === '-') return '';
  var s = String(raw).toLowerCase().trim();
  if (s === 'dga_threat' || s === 'dga_block' || s === 'dga_algorithmic_threat' || s === 'dga') return 'DGA';
  if (s === 'threat_negative_cache' || s === 'negative_threat_cache' || s.includes('negative_cache') || s.includes('threat_negative') || s === 'neg_hit') return 'ThreatCache';
  if (s === 'ttl_manipulation_guard' || s === 'ttl_guard_block' || s === 'ttl_guard') return 'TTLGuard';
  if (s === 'dns_rebind_attack' || s === 'rebind_block' || s.includes('rebind')) return 'RebindGuard';
  if (s === 'google_safe_browsing' || s === 'gsb_threat' || s === 'gsb_block' || s.includes('safe_browsing') || s === 'gsb') return 'GSB';
  if (s === 'lookalike_threat' || s === 'typosquat_lookalike' || s === 'alike_domain_block' || s.includes('lookalike') || s.includes('typosquat')) return 'Typosquat';
  if (s === 'neural_brain_block' || s === 'neural_zero_day' || s.includes('neural') || s.includes('brain')) return 'AIBrain';
  if (s === 'threat_feed_abir' || s === 'threat_feed' || s === 'feed_block' || s.includes('threat_feed') || s === 'threat') return 'ThreatFeed';
  if (s === 'schedule_block' || s.includes('schedule')) return 'Schedule';
  if (s === 'swr_serve_stale' || s === 'serve_stale') return 'Stale';
  if (s === 'ddr_discovery' || s === 'ddr_svcb') return 'DDR';
  if (s === 'custom_block') return 'Custom';
  if (s === 'whitelist_feed' || s === 'whitelisted' || s.includes('whitelist')) return 'Whitelist';
  if (s === 'cache_hit') return 'AeroCache';
  if (s === 'servfail') return 'Servfail';
  var m = String(raw).replace(/[^a-zA-Z0-9]/g, ' ').trim().split(/\s+/)[0];
  if (!m) return 'Filter';
  return m.charAt(0).toUpperCase() + m.slice(1);
}

function formatResolverName(raw) {
  if (!raw || raw === 'none' || raw === '-') return 'None';
  var s = String(raw).toLowerCase().trim();
  if (s.includes('mullvad')) return 'Mullvad';
  if (s.includes('quad9')) return 'Quad9';
  if (s.includes('adguard')) return 'AdGuard';
  if (s.includes('cloudflare')) return 'Cloudflare';
  if (s.includes('digitale')) return 'Digitale';
  if (s.includes('nextdns')) return 'NextDNS';
  if (s.includes('controld') || s.includes('control d') || s.includes('control')) return 'ControlD';
  if (s.includes('dnssb') || s.includes('dns.sb') || s.includes('sb')) return 'DNSSB';
  if (s.includes('google')) return 'Google';
  if (s.includes('opendns')) return 'OpenDNS';
  if (s.includes('rethink')) return 'Rethink';
  if (s.includes('aerocache') || s.includes('cache')) return 'AeroCache';
  if (s.includes('root')) return 'Root';
  if (s.includes('filter') || s.includes('block') || s.includes('0.0.0.0')) return 'Filter';
  if (s.includes('rebind')) return 'RebindGuard';
  if (s.includes('ttl')) return 'TTLGuard';
  if (s.includes('dnssec')) return 'DNSSEC';
  if (s.includes('amardns')) return 'AmarDNS';
  var m = String(raw).replace(/[^a-zA-Z0-9]/g, ' ').trim().split(/\s+/)[0];
  if (!m) return 'Upstream';
  return m.charAt(0).toUpperCase() + m.slice(1);
}

var _lastLogFilterKey = '';

function buildLogRowHtml(l, isSel, isNew) {
  var d = new Date(l.t || Date.now());
  var timeStr = String(d.getHours()).padStart(2, '0') + ':' +
                String(d.getMinutes()).padStart(2, '0') + ':' +
                String(d.getSeconds()).padStart(2, '0') + '.' +
                String(d.getMilliseconds()).padStart(3, '0');

  var proto = (l.proto || 'DoH').toUpperCase();
  var protoClass = 'll-proto-doh';
  var protoLabel = 'DOH';
  if (proto.includes('DOQ') || proto === 'QUIC') {
    protoClass = 'll-proto-doq';
    protoLabel = 'DOQ';
  } else if (proto.includes('DOH3') || proto.includes('H3') || proto.includes('HTTP/3')) {
    protoClass = 'll-proto-doh3';
    protoLabel = 'DOH3';
  } else if (proto.includes('DOT') || proto.includes('TLS')) {
    protoClass = 'll-proto-dot';
    protoLabel = 'DOT';
  } else if (proto.includes('UDP')) {
    protoClass = 'll-proto-udp';
    protoLabel = 'UDP';
  } else if (proto.includes('TCP')) {
    protoClass = 'll-proto-tcp';
    protoLabel = 'TCP';
  } else if (proto.includes('JSON')) {
    protoClass = 'll-proto-json';
    protoLabel = 'JSON';
  } else if (proto.includes('PLAIN')) {
    protoClass = 'll-proto-udp';
    protoLabel = 'UDP';
  } else {
    protoClass = 'll-proto-doh';
    protoLabel = 'DOH';
  }

  var devStr = l.client || '127.0.0.1';
  if (devStr.length > 14) devStr = devStr.substring(0, 13) + '…';

  var typeStr = (l.qtype || 'A').toUpperCase();
  var domainStr = l.domain || '—';

  var statusStr = l.status || 'RESOLVED';
  var statusClass = 'll-status-ok';
  var stUpper = (l.status || '').toUpperCase();
  if (stUpper === 'HIT') {
    statusStr = '-> CACHE_HIT';
    statusClass = 'll-status-hit';
  } else if (stUpper === 'STALE_HIT') {
    statusStr = '-> STALE_HIT';
    statusClass = 'll-status-stale';
  } else if (stUpper.includes('GSB')) {
    statusStr = '-> GSB_BLOCK';
    statusClass = 'll-status-gsb';
  } else if (stUpper.includes('REBIND')) {
    statusStr = '-> REBIND_BLOCK';
    statusClass = 'll-status-rebind';
  } else if (stUpper.includes('TTL')) {
    statusStr = '-> TTL_GUARD';
    statusClass = 'll-status-ttl';
  } else if (stUpper.includes('BLOCK') || stUpper === 'NEG_HIT') {
    statusStr = '-> BLOCKED';
    statusClass = 'll-status-blk';
  } else if (stUpper.includes('FAIL')) {
    statusStr = '-> SERVFAIL';
    statusClass = 'll-status-fail';
  } else {
    var secVal = l.dnssec || 'INSECURE';
    if (secVal === 'SECURE') {
      statusStr = '-> VALIDATED';
      statusClass = 'll-status-val';
    } else if (secVal === 'BOGUS') {
      statusStr = '-> BOGUS';
      statusClass = 'll-status-bog';
    } else {
      statusStr = '-> UNSIGNED';
      statusClass = 'll-status-ins';
    }
  }

  var latStr = '(' + (l.lat != null ? l.lat : 0) + 'ms, ' + (l.rcode === 0 ? 'NOERROR' : (l.rcode === 3 ? 'NXDOMAIN' : (l.rcode === 2 ? 'SERVFAIL' : 'RCODE:' + (l.rcode != null ? l.rcode : 0)))) + ')';

  var isBlocked = stUpper.includes('BLOCK') || stUpper.includes('REBIND') || stUpper.includes('GSB') || stUpper.includes('TTL') || stUpper === 'NEG_HIT';
  var rawMeta = isBlocked ? (l.reason || 'Filter') : (l.upstream || 'AeroCache');
  var metaText = isBlocked ? formatReasonTag(rawMeta) : formatResolverName(rawMeta);
  if (!metaText) metaText = isBlocked ? 'Filter' : 'AeroCache';
  var metaLower = metaText.toLowerCase();

  // All upstream resolvers (Mullvad, Quad9, Cloudflare, Google, AdGuard, NextDNS, ControlD, DNSSB, Digitale, OpenDNS, Rethink, Root, etc.) have the exact same Ash font color (#94a3b8)
  var metaColor = '#94a3b8'; // Ash font color
  if (metaLower.includes('aerocache') || metaLower === 'cache') {
    metaColor = '#8be9fd'; // Cyan for AeroCache
  } else if (metaLower === 'gsb') {
    metaColor = '#ff79c6'; // Hot Pink for GSB
  } else if (isBlocked || metaLower.includes('guard') || metaLower.includes('threat') || metaLower.includes('filter') || metaLower.includes('dga') || metaLower.includes('typosquat') || metaLower.includes('brain') || metaLower.includes('schedule') || metaLower.includes('feed')) {
    metaColor = '#ff5555'; // Red for Security Blocks & Defense Rules
  } else if (metaLower.includes('whitelist')) {
    metaColor = '#50fa7b'; // Green for Whitelist
  } else {
    metaColor = '#94a3b8'; // Ash font color for all upstreams
  }

  var cls = 'log-line' + (isSel ? ' active' : '') + (isNew ? ' log-new' : '');

  return '<div class="' + cls + '" data-log-id="' + l.id + '">' +
    '<span class="ll-ts">' + timeStr + '</span>' +
    '<span class="ll-proto ' + protoClass + '">' + protoLabel + '</span>' +
    '<span class="ll-dev" title="' + escHtml(l.client) + '">' + escHtml(devStr) + '</span>' +
    '<span class="ll-type">' + escHtml(typeStr) + '</span>' +
    '<span class="ll-domain" title="' + escHtml(domainStr) + '">' + escHtml(domainStr) + '</span>' +
    '<span class="ll-status ' + statusClass + '">' + escHtml(statusStr) + '</span>' +
    '<span class="ll-lat">' + escHtml(latStr) + '</span>' +
    '<span class="ll-meta" style="color:' + metaColor + ';font-weight:600" title="' + escHtml(metaText) + '">[' + escHtml(metaText) + ']</span>' +
    '</div>';
}

function renderLogs(d) {
  if (!d) return;
  if (!_logPaused && d.recentQueries && Array.isArray(d.recentQueries)) {
    var map = new Map();
    _logs.forEach(function(l){ if(l && l.id != null) map.set(l.id, l); });
    d.recentQueries.forEach(function(l){ if(l && l.id != null) map.set(l.id, l); });
    _logs = Array.from(map.values()).sort(function(a, b){ return (a.id || 0) - (b.id || 0); });
    if (_logs.length > 300) _logs = _logs.slice(_logs.length - 300);
  }

  var box = document.getElementById('log-console-box');
  var countBadge = document.getElementById('log-count-badge');
  var speedStat = document.getElementById('log-speed-stat');

  if (!box) return;

  var currentQueries = d.dnsRequestsTotal != null ? d.dnsRequestsTotal : (d.totalQueries != null ? d.totalQueries : (d.stats ? d.stats.totalQueries : 0));
  var now = Date.now();
  var speedVal = 0.0;

  if (_lastTotalQueries > 0 && now > _lastLogTime) {
    var deltaQ = Math.max(0, currentQueries - _lastTotalQueries);
    var deltaSec = (now - _lastLogTime) / 1000.0;
    if (deltaSec > 0 && deltaQ > 0) {
      speedVal = deltaQ / deltaSec;
    }
  }

  // Also check backend instant RPS (d.ai.rps)
  if (speedVal === 0.0 && d.ai && d.ai.rps != null && d.ai.rps > 0) {
    speedVal = Number(d.ai.rps);
  }

  // Check queries in recent 5s window from in-memory stream for real-time live responsiveness
  if (_logs && _logs.length > 0) {
    var recentWindow = _logs.filter(function(l){ return l.t && (now - l.t) <= 5000; }).length;
    if (recentWindow > 0) {
      var liveRps = recentWindow / 5.0;
      if (liveRps > speedVal) speedVal = liveRps;
    }
  }

  // Calculate live average latency from recent queries in memory or backend
  var avgLatencyNum = 0;
  if (_logs && _logs.length > 0) {
    var latSum = 0;
    var latCount = 0;
    var recentSlice = _logs.slice(-50);
    for (var i = 0; i < recentSlice.length; i++) {
      if (recentSlice[i].lat != null) {
        latSum += recentSlice[i].lat;
        latCount++;
      }
    }
    if (latCount > 0) {
      avgLatencyNum = Math.round(latSum / latCount);
    }
  }
  if (avgLatencyNum === 0) {
    var bAvg = d.performance && d.performance.avgLatencyMs != null ? d.performance.avgLatencyMs : (d.avgLatency != null ? d.avgLatency : 0);
    avgLatencyNum = Math.round(bAvg);
  }

  if (speedStat) {
    speedStat.textContent = speedVal.toFixed(1) + ' R/s · ' + avgLatencyNum + 'ms avg';
  }

  if (currentQueries > 0) {
    _lastTotalQueries = currentQueries;
    _lastLogTime = now;
  }

  if (countBadge) {
    countBadge.textContent = _logs.length + ' logged';
  }

  // Preserve user scroll position if they manually scrolled up
  var isScrolledToBottom = box.scrollHeight - box.clientHeight <= box.scrollTop + 35;
  if (!isScrolledToBottom) {
    _userScrolledLogs = true;
  } else {
    _userScrolledLogs = false;
  }

  var filtered = _logs.filter(function(l) {
    if (_filterStatus && _filterStatus !== 'ALL') {
      var s = (l.status || '').toUpperCase();
      if (_filterStatus === 'BLOCKED') {
        if (!s.includes('BLOCK') && !s.includes('REBIND') && !s.includes('GSB') && !s.includes('TTL') && s !== 'NEG_HIT') return false;
      } else if (_filterStatus === 'CACHE') {
        if (s !== 'HIT' && s !== 'STALE_HIT') return false;
      } else if (_filterStatus === 'RESOLVED') {
        if (s !== 'RESOLVED' && s !== 'ALLOW') return false;
      }
    }

    if (_filterProto && _filterProto !== 'ALL') {
      var p = (l.proto || '').toUpperCase();
      if (_filterProto === 'DOQ') {
        if (!p.includes('DOQ') && p !== 'QUIC') return false;
      } else if (_filterProto === 'DOH3') {
        if (!p.includes('DOH3') && !p.includes('H3')) return false;
      } else if (_filterProto === 'DOT') {
        if (!p.includes('DOT') && !p.includes('TLS')) return false;
      } else if (_filterProto === 'DOH') {
        if (!p.includes('DOH') && !p.includes('HTTP') && !p.includes('JSON')) return false;
      } else if (_filterProto === 'UDP') {
        if (!p.includes('UDP') && !p.includes('PLAIN')) return false;
      } else if (_filterProto === 'TCP') {
        if (!p.includes('TCP')) return false;
      } else if (!p.includes(_filterProto)) {
        return false;
      }
    }

    var q = (_logFilter || _filterSearch || '').toLowerCase();
    if (q) {
      var dom = (l.domain || '').toLowerCase();
      var cl = (l.client || '').toLowerCase();
      var rea = (l.reason || '').toLowerCase();
      var ups = (l.upstream || '').toLowerCase();
      var stStr = (l.status || '').toLowerCase();
      var qType = (l.qtype || '').toLowerCase();
      var pStr = (l.proto || '').toLowerCase();
      if (!dom.includes(q) && !cl.includes(q) && !rea.includes(q) && !ups.includes(q) && !stStr.includes(q) && !qType.includes(q) && !pStr.includes(q)) return false;
    }
    return true;
  });

  if (filtered.length === 0) {
    box.innerHTML = '<div style="color:var(--sub);font-size:11px;padding:12px 0;font-family:monospace;text-align:center">No matching queries found</div>';
    _lastLogFilterKey = '__EMPTY__';
    updateParamInspector(null);
    return;
  }

  var inspected = null;
  if (_selectedLogId != null) {
    inspected = filtered.find(function(l) { return l.id === _selectedLogId; });
  }
  if (!inspected && filtered.length > 0) {
    inspected = filtered[filtered.length - 1];
  }

  var filterKey = (_filterStatus || '') + ':' + (_filterProto || '') + ':' + (_logFilter || _filterSearch || '');
  var existingLines = box.querySelectorAll('.log-line');
  var existingCount = existingLines.length;

  var shouldScroll = _logAutoScroll && !_userScrolledLogs;

  if (existingCount === 0 || _lastLogFilterKey !== filterKey) {
    // Fresh render or filter changed: render all filtered rows cleanly without reflow jitter
    _lastLogFilterKey = filterKey;
    var linesHtml = filtered.map(function(l) {
      return buildLogRowHtml(l, inspected && inspected.id === l.id, false);
    }).join('');
    box.innerHTML = linesHtml;
    if (shouldScroll) {
      box.scrollTop = box.scrollHeight;
    }
  } else {
    // Incremental update: append only new incoming log rows
    var lastRenderedEl = existingLines[existingLines.length - 1];
    var lastRenderedId = lastRenderedEl ? Number(lastRenderedEl.dataset.logId) : -1;

    var newItems = [];
    var startIndex = -1;
    for (var i = 0; i < filtered.length; i++) {
      if (filtered[i].id > lastRenderedId) {
        startIndex = i;
        break;
      }
    }
    if (startIndex !== -1) {
      newItems = filtered.slice(startIndex);
    }

    if (newItems.length > 0) {
      var frag = document.createDocumentFragment();
      var tempDiv = document.createElement('div');
      var newHtml = newItems.map(function(l) {
        return buildLogRowHtml(l, inspected && inspected.id === l.id, true);
      }).join('');
      tempDiv.innerHTML = newHtml;
      while (tempDiv.firstChild) {
        frag.appendChild(tempDiv.firstChild);
      }
      box.appendChild(frag);

      // Prune excess older lines from top of terminal to keep DOM light and fast
      while (box.children.length > 300) {
        box.removeChild(box.firstChild);
      }

      if (shouldScroll) {
        box.scrollTo({ top: box.scrollHeight, behavior: 'smooth' });
      }
    }

    // Update active highlight without re-rendering existing rows
    existingLines = box.querySelectorAll('.log-line');
    for (var j = 0; j < existingLines.length; j++) {
      var lineEl = existingLines[j];
      var lid = Number(lineEl.dataset.logId);
      var isAct = inspected && inspected.id === lid;
      if (isAct && !lineEl.classList.contains('active')) {
        lineEl.classList.add('active');
      } else if (!isAct && lineEl.classList.contains('active')) {
        lineEl.classList.remove('active');
      }
    }
  }

  updateParamInspector(inspected);
}

function updateParamInspector(l) {
  var badge = document.getElementById('param-inspect-badge');
  var actions = document.getElementById('param-quick-actions');
  if (!l) {
    if (badge) badge.textContent = 'None Selected';
    st('pv-client', '—');
    st('pv-proto', '—');
    st('pv-domain', '—');
    st('pv-type', '—');
    st('pv-dnssec', '—');
    st('pv-dnssec-sub', '—');
    st('pv-latency', '—');
    st('pv-rcode', '—');
    st('pv-reason', '—');
    st('pv-verdict', '—');
    st('pv-time', '—');
    st('pv-age', '—');
    st('pv-raw', 'No query selected.');
    if (actions) actions.innerHTML = '';
    return;
  }

  if (badge) {
    badge.textContent = (_selectedLogId === l.id ? 'Pinned Query #' : 'Latest Query #') + (l.id != null ? l.id : '');
    badge.style.borderColor = _selectedLogId === l.id ? 'var(--acc)' : 'rgba(0,255,231,.25)';
  }

  st('pv-client', escHtml(l.client || 'unknown'));
  var protoRaw = (l.proto || 'DoH').toUpperCase();
  var protoBadge = '';
  if (protoRaw.includes('DOQ') || protoRaw === 'QUIC') {
    protoBadge = '<span class="ll-proto ll-proto-doq">DOQ</span> <span style="color:#bd93f9;font-weight:600">DNS-over-QUIC</span> (UDP 853)';
  } else if (protoRaw.includes('DOH3') || protoRaw.includes('H3')) {
    protoBadge = '<span class="ll-proto ll-proto-doh3">DOH3</span> <span style="color:#ff79c6;font-weight:600">DNS-over-HTTP/3</span> (UDP 443)';
  } else if (protoRaw.includes('DOT') || protoRaw.includes('TLS')) {
    protoBadge = '<span class="ll-proto ll-proto-dot">DOT</span> <span style="color:#50fa7b;font-weight:600">DNS-over-TLS</span> (TCP 853)';
  } else if (protoRaw.includes('UDP') || protoRaw.includes('PLAIN')) {
    protoBadge = '<span class="ll-proto ll-proto-udp">UDP</span> <span style="color:#ffb86c;font-weight:600">Plain DNS</span> (UDP 53)';
  } else if (protoRaw.includes('TCP')) {
    protoBadge = '<span class="ll-proto ll-proto-tcp">TCP</span> <span style="color:#f1fa8c;font-weight:600">Plain DNS</span> (TCP 53)';
  } else if (protoRaw.includes('JSON')) {
    protoBadge = '<span class="ll-proto ll-proto-json">JSON</span> <span style="color:#38bdf8;font-weight:600">DoH JSON API</span> (TCP 443)';
  } else {
    protoBadge = '<span class="ll-proto ll-proto-doh">DOH</span> <span style="color:#00ffe7;font-weight:600">DNS-over-HTTPS</span> (RFC 8484)';
  }
  st('pv-proto', protoBadge);

  st('pv-domain', escHtml(l.domain || '—'));
  st('pv-type', 'Type: ' + escHtml(l.qtype || 'A') + ' (IN Class 1)');

  // DNSSEC Parameter Card
  var secVal = l.dnssec || 'INSECURE';
  if (secVal === 'SECURE') {
    var algName = l.dnssec_alg || l.dnssecAlg || 'Cryptographically Validated';
    var kTag = l.dnssec_key_tag || l.dnssecKeyTag;
    var isAd = l.ad_flag != null ? l.ad_flag : l.adFlag;
    st('pv-dnssec', '<span style="color:#50fa7b;font-weight:700">VALIDATED</span>');
    st('pv-dnssec-sub', escHtml(algName + (kTag ? ' · Key Tag #' + kTag : '') + (isAd ? ' · AD=1' : '')));
  } else if (secVal === 'BOGUS') {
    st('pv-dnssec', '<span style="color:#ff5555;font-weight:700">BOGUS</span>');
    st('pv-dnssec-sub', 'Cryptographic signature mismatch or expired RRSIG');
  } else {
    st('pv-dnssec', '<span style="color:#f1fa8c;font-weight:700">UNSIGNED</span>');
    st('pv-dnssec-sub', 'Standard domain (No RRSIG records)');
  }

  var latColor = (l.lat != null && l.lat < 5) ? 'var(--good)' : ((l.lat != null && l.lat < 50) ? 'var(--acc)' : 'var(--warn)');
  st('pv-latency', '<span style="color:' + latColor + '">' + (l.lat != null ? l.lat : 0) + ' ms</span>');
  var rcName = l.rcode === 0 ? 'NOERROR (0)' : (l.rcode === 3 ? 'NXDOMAIN (3)' : (l.rcode === 2 ? 'SERVFAIL (2)' : 'RCODE ' + (l.rcode != null ? l.rcode : 0)));
  st('pv-rcode', escHtml(rcName));

  var rawReason = l.reason && l.reason !== 'none' ? l.reason : '';
  var reasonTag = formatReasonTag(rawReason);
  var reasonText = reasonTag || 'No threat detected';
  var reasonColor = rawReason ? 'var(--bad)' : 'var(--good)';
  st('pv-reason', '<span style="color:' + reasonColor + '">' + escHtml(reasonText) + '</span>');
  var stUpper = String(l.status || 'RESOLVED').toUpperCase();
  var isBlocked = stUpper.includes('BLOCK') || stUpper.includes('REBIND') || stUpper.includes('GSB') || stUpper.includes('TTL') || stUpper === 'NEG_HIT';
  var verdictText = isBlocked ? ('Blocked by ' + (reasonTag || 'Filter')) : ('Resolver: ' + formatResolverName(l.upstream || 'AeroCache'));
  st('pv-verdict', escHtml(verdictText));

  var dObj = new Date(l.t || Date.now());
  var timeFmt = dObj.toLocaleTimeString() + '.' + String(dObj.getMilliseconds()).padStart(3, '0');
  var ageSec = Math.max(0, Math.round((Date.now() - (l.t || Date.now())) / 1000));
  st('pv-time', timeFmt);
  st('pv-age', ageSec < 60 ? ageSec + 's ago' : Math.round(ageSec / 60) + 'm ago');

  var rawStr = '[' + dObj.toISOString() + '] client=' + (l.client || 'unknown') + ' proto=' + (l.proto || 'DoH') + ' qname=' + (l.domain || '—') + ' qtype=' + (l.qtype || 'A') + ' status=' + (l.status || 'RESOLVED') + ' rcode=' + (l.rcode != null ? l.rcode : 0) + ' lat=' + (l.lat != null ? l.lat : 0) + 'ms upstream="' + (l.upstream || 'AeroCache') + '" reason="' + (l.reason || 'none') + '"';
  st('pv-raw', escHtml(rawStr));

  if (actions) {
    var dom = l.domain || '';
    actions.innerHTML = '<button class="btn btn-s" style="padding:3px 8px;font-size:10px" data-act="block" data-dom="' + escHtml(dom) + '">+ Block Domain</button>' +
                        '<button class="btn btn-s" style="padding:3px 8px;font-size:10px;margin-left:6px" data-act="wl" data-dom="' + escHtml(dom) + '">+ Whitelist</button>' +
                        '<button class="btn btn-s" style="padding:3px 8px;font-size:10px;margin-left:6px" data-act="heatmap" data-dom="' + escHtml(dom) + '">Heatmap</button>';
  }
}

var _brainData = null;
var _brainDecisions = [];
var _selectedBrainId = null;
var _brainFilter = 'all';
var _brainSearch = '';
var _brainLoading = false;

var _lastBrainLoad = 0;

function renderBrain(d) {
  if (!d) return;
  var ai = d.ai || {};
  if (ai.brainVersion) {
    var vEl = document.getElementById('brn-chip-version');
    if (vEl) vEl.textContent = 'VERSION: ' + ai.brainVersion;
  }
  var clockEl = document.getElementById('brain-hero-clock');
  if (clockEl) {
    var upSec = ai.brainUptimeSec != null ? ai.brainUptimeSec : (d.uptime != null ? d.uptime : 0);
    var upStr = upSec < 60 ? upSec + 's' : upSec < 3600 ? Math.floor(upSec / 60) + 'm ' + (upSec % 60) + 's' : Math.floor(upSec / 3600) + 'h ' + Math.floor((upSec % 3600) / 60) + 'm';
    clockEl.textContent = 'AI Engine Online · Uptime: ' + upStr + ' · ' + (ai.learningCycles || 0) + ' Cycles';
  }
  if (d.avgLatency != null) {
    var savedEl = document.getElementById('bst-saved');
    if (savedEl && (savedEl.textContent === '—' || !_brainData)) {
      savedEl.textContent = '~' + d.avgLatency + ' ms';
    }
  }

  var now = Date.now();
  if (!_brainData || now - _lastBrainLoad > 1500) {
    _lastBrainLoad = now;
    loadBrainData();
  }
}

var _brainActiveMetric = 'queries';

function loadBrainData() {
  if (_brainLoading) return;
  _brainLoading = true;
  api('/api/ai/brain').then(function(res) {
    _brainLoading = false;
    if (!res || !res.ok) return;
    _brainData = res;

    var s = res.stats || {};
    st('bst-utility', (s.unblockedQueryPercent != null ? s.unblockedQueryPercent + '%' : '—'));
    st('bst-evals', fmt(s.totalEvaluations));
    st('bst-dga', fmt(s.zeroDayBlocks));
    st('bst-typo', fmt(s.typoBlocks));
    st('bst-neg', fmt(s.negCacheHits));
    st('bst-iq', fmt(s.domainIQCount));
    st('bst-markov', fmt(s.markovBigrams));
    st('bst-cycles', fmt(s.trainingCycles));
    st('bst-speed', (s.inferenceSpeedMs != null ? s.inferenceSpeedMs + ' ms' : '—'));
    st('bst-fp', fmt(s.fpSuppressions));
    st('bst-saved', s.averageUpstreamLatencyMs != null ? s.averageUpstreamLatencyMs + ' ms' : '—');
    st('bst-mem', (s.memoryKB || 0) + ' KB');
    var infSpeedStr = s.inferenceSpeedMs != null ? s.inferenceSpeedMs + ' ms' : '—';
    st('brn-term-inference', 'INFERENCE: ' + infSpeedStr);

    var infEl = document.getElementById('brn-chip-inf-val');
    if (infEl) infEl.textContent = infSpeedStr;
    var effEl = document.getElementById('brn-chip-eff-val');
    if (effEl) effEl.textContent = (s.unblockedQueryPercent != null ? s.unblockedQueryPercent + '%' : '—');

    // Update dynamic summary strip under chart
    st('bcs-evals', fmt(s.totalEvaluations));
    st('bcs-cycles', fmt(s.trainingCycles));
    st('bcs-iq', fmt(s.domainIQCount));
    st('bcs-markov', fmt(s.markovBigrams));
    st('bcs-dga', fmt(s.zeroDayBlocks));
    st('bcs-neg', fmt(s.negCacheHits));

    // Update dynamic Proof of Utility table counters
    st('pou-dga-blocks', fmt(s.zeroDayBlocks));
    st('pou-typo-blocks', fmt(s.typoBlocks));
    st('pou-neg-drops', fmt(s.negCacheHits));
    st('pou-fp-suppressions', fmt(s.fpSuppressions));

    var vEl = document.getElementById('brn-chip-version');
    if (vEl && res.version) vEl.textContent = 'VERSION: ' + res.version;

    if (res.chart) {
      renderBrainCoordinateChart(res.chart);
    }
    updateBrainPresets();

    if (res.recentDecisions && Array.isArray(res.recentDecisions)) {
      _brainDecisions = res.recentDecisions;
      renderBrainTerminal();
    }
  }).catch(function(err) {
    _brainLoading = false;
  });
}

function updateBrainPresets() {
  var cont = document.getElementById('brn-sim-presets-container');
  if (!cont) return;
  var domains = [];
  if (_D.hotDomains && Array.isArray(_D.hotDomains)) {
    _D.hotDomains.forEach(function(h) {
      var d = typeof h === 'string' ? h : h.domain;
      if (d && domains.indexOf(d) === -1) domains.push(d);
    });
  }
  if (_brainDecisions && Array.isArray(_brainDecisions)) {
    _brainDecisions.forEach(function(b) {
      if (b.domain && domains.indexOf(b.domain) === -1) domains.push(b.domain);
    });
  }
  if (_D.recentQueries && Array.isArray(_D.recentQueries)) {
    _D.recentQueries.forEach(function(q) {
      if (q.name && domains.indexOf(q.name) === -1) domains.push(q.name);
    });
  }
  domains = domains.slice(0, 6);
  if (!domains.length) {
    cont.innerHTML = '<span style="font-size:10px;color:var(--sub);line-height:22px">Dynamic Presets: Listening for live queries...</span>';
    return;
  }
  var html = '<span style="font-size:10px;color:var(--sub);line-height:22px">Live Active Presets:</span>' +
    domains.map(function(d) {
      return '<button class="brain-preset-btn" data-domain="' + escHtml(d) + '">' + escHtml(d) + '</button>';
    }).join('');
  cont.innerHTML = html;
}

function renderBrainCoordinateChart(chart) {
  var svg = document.getElementById('brain-coord-chart');
  if (!svg) return;
  var points = (chart && chart.points && Array.isArray(chart.points)) ? chart.points.slice(0) : [];
  var metricKey = _brainActiveMetric || 'queries';
  var getMetricVal = function(p) {
    if (metricKey === 'domains') return p.domains != null ? p.domains : (p.domainsProfiled != null ? p.domainsProfiled : 0);
    if (metricKey === 'threats') return p.threats != null ? p.threats : (p.threatsBlocked != null ? p.threatsBlocked : 0);
    var v = p[metricKey];
    return typeof v === 'number' ? v : 0;
  };
  var chartFp = metricKey + '_' + points.map(function(p){ return p.label + ':' + getMetricVal(p); }).join(',');
  if (svg.dataset.fp === chartFp) return;
  svg.dataset.fp = chartFp;

  if (metricKey === 'unblockedPercent') points = points.filter(function(p) { return typeof p.unblockedPercent === 'number'; });
  if (!points.length) { svg.replaceChildren(); return; }

  var metricTitle = 'Queries / Hour';
  var metricUnit = 'queries';
  if (metricKey === 'unblockedPercent') {
    metricTitle = 'Unblocked queries';
    metricUnit = '%';
  } else if (metricKey === 'domains') {
    metricTitle = 'Distinct domains';
    metricUnit = 'domains';
  } else if (metricKey === 'threats') {
    metricTitle = 'Autonomous Blocks';
    metricUnit = 'threats';
  }

  var values = points.map(getMetricVal);

  var minVal = Math.min.apply(null, values);
  var maxVal = Math.max.apply(null, values);

  if (metricKey === 'unblockedPercent') {
    minVal = 0;
    maxVal = 100;
  } else {
    if (minVal === maxVal) {
      if (maxVal === 0) { maxVal = 10; minVal = 0; }
      else { maxVal = Math.ceil(maxVal * 1.3); minVal = 0; }
    } else {
      minVal = 0;
      maxVal = Math.ceil(maxVal * 1.15);
    }
  }

  // Geometry matching Image 2 coordinate line graph
  var x0 = 75; // Origin X
  var y0 = 270; // Origin Y
  var topY = 35; // Top Y
  var rightX = 765; // Right X
  var plotW = 630;
  var plotH = y0 - topY; // 235

  var svgParts = [];

  // Y-axis grid lines and labels (5 ticks)
  var yTicks = 4;
  for (var s = 0; s <= yTicks; s++) {
    var tickY = y0 - (s * (plotH / yTicks));
    var tickVal = minVal + (s * (maxVal - minVal) / yTicks);
    var valStr = metricKey === 'unblockedPercent' ? tickVal.toFixed(1) : Math.round(tickVal);

    // Horizontal grid line
    svgParts.push('<line x1="' + x0 + '" y1="' + tickY.toFixed(1) + '" x2="745" y2="' + tickY.toFixed(1) + '" stroke="rgba(255,255,255,0.08)" stroke-width="1.2" />');
    // Tick mark
    svgParts.push('<line x1="' + (x0 - 7) + '" y1="' + tickY.toFixed(1) + '" x2="' + x0 + '" y2="' + tickY.toFixed(1) + '" stroke="#475569" stroke-width="2" />');
    // Tick text label
    svgParts.push('<text x="' + (x0 - 11) + '" y="' + (tickY + 4).toFixed(1) + '" fill="#94a3b8" font-size="11px" font-family="\'Fira Code\',monospace" font-weight="600" text-anchor="end">' + valStr + '</text>');
  }

  // Calculate coordinates for points
  var coords = [];
  var n = points.length;
  for (var i = 0; i < n; i++) {
    var px = 125 + (i * (plotW / Math.max(n - 1, 1)));
    var val = values[i];
    var norm = maxVal > minVal ? ((val - minVal) / (maxVal - minVal)) : 0;
    norm = Math.max(0, Math.min(1, norm));
    var py = y0 - (norm * plotH);
    coords.push({ x: px, y: py, val: val, p: points[i] });

    // Vertical grid line
    svgParts.push('<line x1="' + px.toFixed(1) + '" y1="' + y0 + '" x2="' + px.toFixed(1) + '" y2="' + topY + '" stroke="rgba(255,255,255,0.08)" stroke-width="1.2" />');
    // Tick mark on X axis
    svgParts.push('<line x1="' + px.toFixed(1) + '" y1="' + y0 + '" x2="' + px.toFixed(1) + '" y2="' + (y0 + 6) + '" stroke="#475569" stroke-width="2" />');
    // Angled X-axis label (-45 degrees) matching Image 2
    svgParts.push('<text x="' + px.toFixed(1) + '" y="' + (y0 + 20) + '" transform="rotate(-45 ' + px.toFixed(1) + ' ' + (y0 + 20) + ')" fill="#94a3b8" font-size="11px" font-family="\'Fira Code\',monospace" font-weight="600" text-anchor="end">' + escHtml(points[i].label) + '</text>');
  }

  // Axes lines meeting at origin with dark bold stroke
  svgParts.push('<line x1="' + x0 + '" y1="' + y0 + '" x2="' + x0 + '" y2="24" stroke="#475569" stroke-width="3" stroke-linecap="square" />');
  svgParts.push('<line x1="' + x0 + '" y1="' + y0 + '" x2="' + rightX + '" y2="' + y0 + '" stroke="#475569" stroke-width="3" stroke-linecap="square" />');

  // Upward arrowhead on Y axis (matching Image 2)
  svgParts.push('<polygon points="' + x0 + ',10 ' + (x0 - 7) + ',26 ' + (x0 + 7) + ',26" fill="#475569" />');
  // Rightward arrowhead on X axis (matching Image 2)
  svgParts.push('<polygon points="' + (rightX + 16) + ',' + y0 + ' ' + (rightX) + ',' + (y0 - 7) + ' ' + (rightX) + ',' + (y0 + 7) + '" fill="#475569" />');

  // The Data Line (thick cyan line matching Image 2)
  if (coords.length > 1) {
    var ptsStr = coords.map(function(c) { return c.x.toFixed(1) + ',' + c.y.toFixed(1); }).join(' ');
    svgParts.push('<polyline points="' + ptsStr + '" fill="none" stroke="#00ffe7" stroke-width="4.5" stroke-linecap="round" stroke-linejoin="round" style="filter:drop-shadow(0 2px 8px rgba(0,255,231,0.3))" />');
  }

  // Circular markers (nodes): concentric white-center, cyan outer ring matching Image 2
  coords.forEach(function(c, idx) {
    svgParts.push('<circle cx="' + c.x.toFixed(1) + '" cy="' + c.y.toFixed(1) + '" r="6.5" fill="#ffffff" stroke="#00ffe7" stroke-width="4" class="chart-point-node" data-idx="' + idx + '" data-val="' + c.val + '" data-lbl="' + escHtml(c.p.label) + '" data-mtitle="' + escHtml(metricTitle) + '" data-munit="' + escHtml(metricUnit) + '" />');
  });

  svg.innerHTML = svgParts.join('');
}

function renderBrainTerminal() {
  var body = document.getElementById('brain-terminal-body');
  var badge = document.getElementById('brn-log-badge');
  if (!body) return;

  var q = (_brainSearch || '').toLowerCase().trim();
  var filtered = _brainDecisions.filter(function(d) {
    if (_brainFilter === 'blocks' && !d.action.includes('BLOCK') && !d.action.includes('DROP')) return false;
    if (_brainFilter === 'dga' && !d.reason.includes('dga') && d.entropy < 3.5) return false;
    if (_brainFilter === 'safe' && !d.action.includes('SAFE')) return false;
    if (q) {
      var hay = (d.domain + ' ' + d.action + ' ' + d.reason + ' ' + (d.utilityProof || d.utility_proof || '')).toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  if (badge) badge.textContent = filtered.length + ' ACTIONS LOGGED';

  if (!filtered.length) {
    body.innerHTML = '<div style="padding:24px;text-align:center;color:var(--sub);font-family:monospace">No decisions matching filter.</div>';
    return;
  }

  if (!_selectedBrainId && filtered.length > 0) {
    _selectedBrainId = filtered[0].id;
    selectBrainDecision(filtered[0]);
  }

  var latestId = filtered.length ? filtered[0].id : 0;
  var termFp = latestId + '_' + filtered.length + '_' + _brainFilter + '_' + q + '_' + (_selectedBrainId || 0);
  if (body.dataset.fp === termFp) return;
  body.dataset.fp = termFp;

  var html = filtered.map(function(d) {
    var isSel = _selectedBrainId === d.id;
    var dObj = new Date(d.timestamp);
    var timeStr = dObj.toLocaleTimeString();

    var actColor = d.action.includes('BLOCK') ? '#ff5555' : (d.action.includes('DROP') ? '#ff79c6' : '#50fa7b');
    var scoreVal = d.threatScore != null ? d.threatScore : (d.threat_score != null ? d.threat_score : 0);
    var scoreColor = scoreVal > 0.8 ? '#ff5555' : (scoreVal > 0.5 ? '#ffb86c' : '#50fa7b');
    var proofText = d.utilityProof || d.utility_proof || '';

    var signalsStr = 'H: ' + (d.entropy != null ? d.entropy.toFixed(2) : '—') + ' · ' + escHtml(d.reason);

    return '<div class="brain-log-line' + (isSel ? ' active' : '') + '" data-bid="' + d.id + '">' +
      '<div class="bll-ts">' + timeStr + '</div>' +
      '<div class="bll-domain" title="' + escHtml(d.domain) + '">' + escHtml(d.domain) + '</div>' +
      '<div class="bll-signals" title="' + escHtml(signalsStr) + '">' + escHtml(signalsStr) + '</div>' +
      '<div class="bll-score" style="color:' + scoreColor + '">' + ((scoreVal * 100).toFixed(0)) + '% Score</div>' +
      '<div class="bll-act" style="color:' + actColor + '">[' + escHtml(d.action) + ']</div>' +
      '<div class="bll-proof" title="' + escHtml(proofText) + '">' + escHtml(proofText) + '</div>' +
    '</div>';
  }).join('');

  body.innerHTML = html;
}

function selectBrainDecision(d) {
  if (!d) return;
  _selectedBrainId = d.id;
  st('brn-sel-domain', escHtml(d.domain));
  st('biv-domain', escHtml(d.domain));

  var dObj = new Date(d.timestamp);
  st('biv-ts', dObj.toLocaleTimeString() + ' (ID #' + d.id + ')');

  var scoreVal = d.threatScore != null ? d.threatScore : (d.threat_score != null ? d.threat_score : 0);
  var pct = (scoreVal * 100).toFixed(1) + '%';
  var scoreColor = scoreVal > 0.8 ? 'var(--bad)' : (scoreVal > 0.5 ? 'var(--warn)' : 'var(--good)');
  st('biv-score', '<span style="color:' + scoreColor + '">' + pct + '</span>');
  st('biv-verdict', scoreVal > 0.8 ? 'Autonomous Neural Block' : 'Resolution Benign');

  st('biv-entropy', (d.entropy != null ? d.entropy.toFixed(2) : '—') + ' bits/char');
  st('biv-entropy-sub', d.entropy > 3.8 ? 'High Algorithmic Entropy (DGA)' : 'Normal Dictionary Density');

  var actColor = d.action.includes('BLOCK') ? 'var(--bad)' : (d.action.includes('DROP') ? 'var(--acc5)' : 'var(--good)');
  st('biv-action', '<span style="color:' + actColor + '">[' + escHtml(d.action) + ']</span>');
  st('biv-reason', escHtml(d.reason));

  if (d.action.includes('BLOCK')) {
    st('biv-policy', '0ms SYNTHETIC DROP');
    st('biv-cache', 'Injected to AeroCache (60s Cooldown)');
  } else if (d.action.includes('DROP')) {
    st('biv-policy', '0ms RAM DROP');
    st('biv-cache', 'Served from AeroCache Negative');
  } else {
    st('biv-policy', 'SAFE RESOLUTION');
    st('biv-cache', 'Reputation Reinforced in Domain IQ');
  }

  var proofText = d.utilityProof || d.utility_proof || '';
  st('biv-proof-title', d.action.includes('BLOCK') || d.action.includes('DROP') ? 'SHIELD INTERVENTION' : 'SAFE REINFORCEMENT');
  st('biv-proof-sub', escHtml(proofText));

  var rawJson = {
    domain: d.domain,
    entropy: d.entropy,
    threatScore: scoreVal,
    action: d.action,
    reason: d.reason,
    utilityProof: proofText,
    featureVector: {
      f0_domainLength: d.features ? d.features[0] : 0,
      f1_shannonEntropy: d.features ? d.features[1] : 0,
      f2_vowelRatio: d.features ? d.features[2] : 0,
      f3_digitRatio: d.features ? d.features[3] : 0,
      f4_consonantCluster: d.features ? d.features[4] : 0,
      f5_markovAnomaly: d.features ? d.features[5] : 0,
      f6_brandSquatting: d.features ? d.features[6] : 0,
      f7_safeIqHistory: d.features ? d.features[7] : 0
    },
    inferenceOverhead: (_brainData && _brainData.stats && _brainData.stats.inferenceSpeedMs != null ? _brainData.stats.inferenceSpeedMs + ' ms' : '—') + ' (Zero GC)'
  };
  st('biv-raw', escHtml(JSON.stringify(rawJson, null, 2)));

  var rows = document.querySelectorAll('.brain-log-line');
  rows.forEach(function(r) {
    if (r.dataset.bid == d.id) r.classList.add('active');
    else r.classList.remove('active');
  });
}

function runBrainSimulator(domain) {
  var input = document.getElementById('brn-sim-input');
  var dom = (domain || (input ? input.value : '')).trim().toLowerCase();
  if (!dom) {
    toast('Please enter a domain to analyze', 'er');
    return;
  }
  if (input) input.value = dom;

  var out = document.getElementById('brn-sim-output');
  if (!out) return;
  out.className = 'brain-sim-out active';
  out.innerHTML = '<div style="color:var(--acc);font-family:monospace;padding:10px">Extracting 8D feature vector and running neural inference for ' + escHtml(dom) + '...</div>';

  api('/api/dga-test', 'POST', { domain: dom }).then(function(res) {
    if (!res || !res.ok) {
      out.innerHTML = '<div style="color:var(--bad)">Analysis failed: ' + escHtml((res && res.error) || 'unknown error') + '</div>';
      return;
    }
    var isBlk = res.blocked;
    var f = res.features || {};
    var badgeCls = isBlk ? 'badge err' : 'badge ok';
    var badgeTxt = isBlk ? 'MALICIOUS THREAT DETECTED' : 'BENIGN DOMAIN VERIFIED';
    var scoreColor = isBlk ? 'var(--bad)' : 'var(--good)';

    out.innerHTML = '<div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;border-bottom:1px solid rgba(0,255,231,.15);padding-bottom:10px;margin-bottom:12px">' +
      '<div>' +
        '<span class="' + badgeCls + '" style="font-size:11px;padding:3px 8px;font-weight:700">[' + res.action + '] ' + badgeTxt + '</span>' +
        '<span style="font-family:monospace;font-size:13px;font-weight:700;color:#fff;margin-left:8px">' + escHtml(res.domain) + '</span>' +
      '</div>' +
      '<div style="font-family:monospace;font-size:12px;font-weight:700;color:' + scoreColor + '">' +
        'Threat Probability: ' + (res.neuralScore != null ? (res.neuralScore * 100).toFixed(1) : res.score) + '%' +
      '</div>' +
    '</div>' +
    '<div style="font-size:11.5px;color:#a4b3c6;margin-bottom:12px;line-height:1.5">' +
      '<b style="color:var(--acc)">Tangible Utility Proof:</b> ' + escHtml(res.utilityProof || '') +
    '</div>' +
    '<div style="font-size:10px;font-weight:700;letter-spacing:.12em;text-transform:uppercase;color:var(--sub);margin-bottom:6px">Decomposed 8-Dimensional Feature Vector:</div>' +
    '<div class="brain-sim-res-grid">' +
      '<div class="param-card"><div class="param-k">Domain Length (f0)</div><div class="param-v">' + (f.domainLengthRatio != null ? f.domainLengthRatio : '—') + '</div><div class="param-sub">' + dom.length + ' chars</div></div>' +
      '<div class="param-card"><div class="param-k">Shannon Entropy (f1)</div><div class="param-v highlight">' + (res.entropy != null ? res.entropy : '—') + '</div><div class="param-sub">H bits/char</div></div>' +
      '<div class="param-card"><div class="param-k">Vowel / Digit Ratio (f2, f3)</div><div class="param-v">' + (f.vowelRatio != null ? f.vowelRatio : '—') + ' / ' + (f.digitRatio != null ? f.digitRatio : '—') + '</div><div class="param-sub">Character distribution</div></div>' +
      '<div class="param-card"><div class="param-k">Markov Anomaly (f5)</div><div class="param-v">' + (f.markovBigramAnomaly != null ? f.markovBigramAnomaly : '—') + '</div><div class="param-sub">2-gram anomaly score</div></div>' +
    '</div>' +
    '<div style="margin-top:12px;display:flex;gap:8px">' +
      '<button class="btn btn-s" style="padding:4px 9px;font-size:10px" data-simact="block" data-dom="' + escHtml(dom) + '">+ Add to Blocklist</button>' +
      '<button class="btn btn-s" style="padding:4px 9px;font-size:10px" data-simact="wl" data-dom="' + escHtml(dom) + '">+ Add to Whitelist</button>' +
    '</div>';
  }).catch(function(err) {
    out.innerHTML = '<div style="color:var(--bad)">Simulation failed: ' + escHtml(err.message) + '</div>';
  });
}

function addBlockManual(dom){
  if(!dom)return;
  api('/api/blocklist','POST',{domains:[dom]}).then(function(r){
    toast('Blocked: '+dom,'ok');
    loadBlock();go();
  }).catch(function(e){toast(e.message,'er');});
}

function addWlManual(dom){
  if(!dom)return;
  api('/api/whitelist','POST',{domains:[dom]}).then(function(r){
    toast('Whitelisted: '+dom,'ok');
    loadWhitelist();go();
  }).catch(function(e){toast(e.message,'er');});
}

function lookupHeatmap(dom){
  if(!dom)return;
  var inEl=document.getElementById('hm-lookup-in');
  if(inEl){inEl.value=dom;}
  var hmTab=document.querySelector('.tab[data-tab="heatmap"]');
  if(hmTab){tab(hmTab);setTimeout(function(){var btn=document.getElementById('btn-hm-lookup');if(btn)btn.click();},100);}
}

function renderUpstreams(d){
  var ups=d.upstreams||[];
  var grid=document.getElementById('ugrid');if(!grid)return;
  if(isNodeSelected(grid)||(_isMouseDown&&grid.contains(document.activeElement)))return;
  if(grid.children.length===ups.length&&ups.length>0){
    for(var i=0;i<ups.length;i++){
      var card=grid.children[i];
      if(isNodeSelected(card))continue;
      var u=ups[i];
      var uBase=u.base||u.url||'';
      var lp=Math.min(100,((u.latencyMs||0)/300)*100)+'%';
      var lc=(u.latencyMs||0)<30?'cv-g':(u.latencyMs||0)<120?'cv-t':'cv-w';
      var fullUrl=uBase.replace('https://','').replace('http://','');
      var cardCls='uc '+(u.healthy?'uok':'udn');
      if(card.className!==cardCls)card.className=cardCls;
      var un=card.querySelector('.un');
      if(un&&un.textContent!==fullUrl){un.textContent=fullUrl;un.title=uBase;}
      var ui=card.querySelector('.ui');
      var uiTxt='up['+(u.index!=null?u.index:i)+']  ·  score: '+(u.score||0);
      if(ui&&ui.textContent!==uiTxt)ui.textContent=uiTxt;
      var bdg=card.querySelector('.bdg');
      var bdgCls='bdg '+(u.healthy?'ok':'dn');
      var bdgTxt=u.healthy?'● LIVE':' DOWN';
      if(bdg){
        if(bdg.className!==bdgCls)bdg.className=bdgCls;
        if(bdg.textContent!==bdgTxt)bdg.textContent=bdgTxt;
      }
      var usvs=card.querySelectorAll('.usv');
      if(usvs.length>=4){
        var latHtml=(u.latencyMs||0)+su('ms');
        if(usvs[0].innerHTML!==latHtml&&!isNodeSelected(usvs[0])){
          usvs[0].innerHTML=latHtml;
          usvs[0].className='usv '+lc;
        }
        var uHits=u.hits!=null?u.hits:(u.pulls||0);
        var hitsTxt=fmt(uHits);
        if(usvs[1].textContent!==hitsTxt&&!isNodeSelected(usvs[1]))usvs[1].textContent=hitsTxt;
        var uErrs=u.totalErrors!=null?u.totalErrors:(u.errors||0);
        var errsTxt=String(uErrs);
        var errsCls='usv '+(uErrs>0?'cv-w':'cv-t');
        if(usvs[2].className!==errsCls)usvs[2].className=errsCls;
        if(usvs[2].textContent!==errsTxt&&!isNodeSelected(usvs[2]))usvs[2].textContent=errsTxt;
        var uErrRate=u.errorRatePct!=null?u.errorRatePct:0;
        var errPctHtml=uErrRate+su('%');
        var errPctCls='usv '+(uErrRate>20?'cv-b':uErrRate>5?'cv-w':'cv-t');
        if(usvs[3].className!==errPctCls)usvs[3].className=errPctCls;
        if(usvs[3].innerHTML!==errPctHtml&&!isNodeSelected(usvs[3]))usvs[3].innerHTML=errPctHtml;
      }
      var latfill=card.querySelector('.latfill');
      if(latfill&&latfill.style.width!==lp)latfill.style.width=lp;
    }
    return;
  }
  var newHtml=ups.map(function(u,idx){
    var uBase=u.base||u.url||'';
    var lp=Math.min(100,((u.latencyMs||0)/300)*100)+'%';
    var lc=(u.latencyMs||0)<30?'cv-g':(u.latencyMs||0)<120?'cv-t':'cv-w';
    var fullUrl=uBase.replace('https://','').replace('http://','');
    var uIdx=u.index!=null?u.index:idx;
    var uScore=u.score!=null?u.score:0;
    var uHits=u.hits!=null?u.hits:(u.pulls||0);
    var uErrs=u.totalErrors!=null?u.totalErrors:(u.errors||0);
    var uErrRate=u.errorRatePct!=null?u.errorRatePct:0;
    return'<div class="uc '+(u.healthy?'uok':'udn')+'">'+
      '<div class="uh"><div style="flex:1;min-width:0"><div class="un" title="'+escHtml(uBase)+'" style="font-size:11px;text-transform:none;letter-spacing:0;word-break:break-all">'+escHtml(fullUrl)+'</div><div class="ui">up['+uIdx+'] &nbsp;·&nbsp; score: '+uScore+'</div></div>'+
      '<span class="bdg '+(u.healthy?'ok':'dn')+'" style="flex-shrink:0">'+(u.healthy?'● LIVE':' DOWN')+'</span></div>'+
      '<div class="ustats">'+
        '<div class="ust"><div class="usv '+lc+'">'+(u.latencyMs||0)+su('ms')+'</div><div class="usl">latency</div></div>'+
        '<div class="ust"><div class="usv cv-t">'+fmt(uHits)+'</div><div class="usl">hits</div></div>'+
        '<div class="ust"><div class="usv '+(uErrs>0?'cv-w':'cv-t')+'">'+uErrs+'</div><div class="usl">errors</div></div>'+
        '<div class="ust"><div class="usv '+(uErrRate>20?'cv-b':uErrRate>5?'cv-w':'cv-t')+'">'+uErrRate+su('%')+'</div><div class="usl">err%</div></div>'+
      '</div>'+
      '<div class="latbar"><div class="latfill" style="width:'+lp+'"></div></div>'+
      '</div>';
  }).join('');
  if(grid.innerHTML!==newHtml)grid.innerHTML=newHtml;
}

function renderProfiles(d){
  var ups=d.upstreams||[];
  var profs=(d.intelligence||{}).upstreamProfiles||[];
  if(!profs.length&&ups.length){
    profs=ups.map(function(u){
      var l=u.latencyMs||0;
      return {
        p50: u.p50!=null?u.p50:l,
        p95: u.p95!=null?u.p95:l,
        p99: u.p99!=null?u.p99:l,
        score: u.score||50,
        errorRate: u.errorRatePct||0,
        samples: u.hits!=null?u.hits:(u.pulls||0)
      };
    });
  }
  var tbody=document.getElementById('ptbody');if(!tbody)return;
  if(isNodeSelected(tbody)||(_isMouseDown&&tbody.contains(document.activeElement)))return;
  if(tbody.children.length===profs.length&&profs.length>0){
    for(var i=0;i<profs.length;i++){
      var tr=tbody.children[i];
      if(isNodeSelected(tr))continue;
      var p=profs[i]||{};
      var u=ups[i]||{};
      var p50=p.p50!=null?p.p50:(u.p50!=null?u.p50:(u.latencyMs!=null?u.latencyMs:0));
      var p95=p.p95!=null?p.p95:(u.p95!=null?u.p95:p50);
      var p99=p.p99!=null?p.p99:(u.p99!=null?u.p99:p50);
      var sc=p.score!=null?+p.score:(u.score!=null?+u.score:50);
      var scC=sc<80?'cv-g':sc<200?'cv-t':sc<400?'cv-w':'cv-b';
      var errRate=p.errorRate!=null?p.errorRate:(u.errorRatePct!=null?u.errorRatePct:0);
      var samples=p.samples!=null?p.samples:(u.hits!=null?u.hits:(u.pulls||0));
      var upUrl=(u.base||u.url||'').replace('https://','').replace('http://','');
      var tds=tr.children;
      if(tds.length>=8){
        var h0='up['+i+'] <span style="color:var(--sub);font-size:11px">'+escHtml(upUrl)+'</span>';
        if(tds[0].innerHTML!==h0&&!isNodeSelected(tds[0]))tds[0].innerHTML=h0;
        if(tds[1].textContent!==(p50+'ms')&&!isNodeSelected(tds[1]))tds[1].textContent=p50+'ms';
        if(tds[2].textContent!==(p95+'ms')&&!isNodeSelected(tds[2]))tds[2].textContent=p95+'ms';
        if(tds[3].textContent!==(p99+'ms')&&!isNodeSelected(tds[3]))tds[3].textContent=p99+'ms';
        if(!isNodeSelected(tds[4])){
          if(tds[4].textContent!==String(sc))tds[4].textContent=sc;
          if(tds[4].className!==scC)tds[4].className=scC;
        }
        var errCls=errRate>20?'cv-b':errRate>5?'cv-w':'cv-t';
        if(!isNodeSelected(tds[5])){
          if(tds[5].textContent!==(errRate+'%'))tds[5].textContent=errRate+'%';
          if(tds[5].className!==errCls)tds[5].className=errCls;
        }
        if(tds[6].textContent!==String(samples)&&!isNodeSelected(tds[6]))tds[6].textContent=samples;
        var liveCls=u.healthy?'cv-g':'cv-b';
        var liveTxt=u.healthy?'LIVE':'DOWN';
        if(!isNodeSelected(tds[7])){
          if(tds[7].textContent!==liveTxt)tds[7].textContent=liveTxt;
          if(tds[7].className!==liveCls)tds[7].className=liveCls;
        }
      }
    }
    return;
  }
  var html=profs.map(function(p,i){
    var u=ups[i]||{};
    var p50=p.p50!=null?p.p50:(u.p50!=null?u.p50:(u.latencyMs!=null?u.latencyMs:0));
    var p95=p.p95!=null?p.p95:(u.p95!=null?u.p95:p50);
    var p99=p.p99!=null?p.p99:(u.p99!=null?u.p99:p50);
    var sc=p.score!=null?+p.score:(u.score!=null?+u.score:50);
    var scC=sc<80?'cv-g':sc<200?'cv-t':sc<400?'cv-w':'cv-b';
    var errRate=p.errorRate!=null?p.errorRate:(u.errorRatePct!=null?u.errorRatePct:0);
    var samples=p.samples!=null?p.samples:(u.hits!=null?u.hits:(u.pulls||0));
    var upUrl=(u.base||u.url||'').replace('https://','').replace('http://','');
    return'<tr><td style="white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:300px">up['+i+'] <span style="color:var(--sub);font-size:11px">'+escHtml(upUrl)+'</span></td>'+
      '<td style="color:var(--acc)">'+p50+'ms</td><td style="color:var(--warn)">'+p95+'ms</td><td style="color:var(--bad)">'+p99+'ms</td>'+
      '<td class="'+scC+'">'+sc+'</td><td class="'+(errRate>20?'cv-b':errRate>5?'cv-w':'cv-t')+'">'+errRate+'%</td>'+
      '<td style="color:var(--mut)">'+samples+'</td><td class="'+(u.healthy?'cv-g':'cv-b')+'">'+(u.healthy?'LIVE':'DOWN')+'</td></tr>';
  }).join('');
  if(tbody.innerHTML!==html)tbody.innerHTML=html||'<tr><td colspan="8" style="color:var(--mut);font-size:9px">No data yet.</td></tr>';
}

function renderInc(intel,tid){
  var el=document.getElementById(tid);if(!el)return;
  var inc=intel.incident;
  if(!inc){el.innerHTML='<div class="inc none"><div class="inc-ico">OK</div><div><div class="inc-ttl" style="color:var(--good)">No Active Incident</div><div class="inc-meta">All systems nominal.</div></div></div>';return;}
  el.innerHTML='<div class="inc '+(intel.incidentActive?'act':'res')+'"><div class="inc-ico">'+(intel.incidentActive?'[!]':'[v]')+'</div><div>'+
    '<div class="inc-ttl">'+escHtml(inc.type.replace(/_/g,' ').toUpperCase())+'</div>'+
    '<div class="inc-meta">Detected: '+new Date(inc.detectedAt).toLocaleTimeString()+
    (inc.resolvedAt?' · Resolved':'  · <b style="color:var(--bad)">Ongoing</b>')+'</div>'+
  '</div></div>';
}

function renderIntelligence(d){
  if(!d)return;
  var ai=d.ai||{};
  var bsB=ai.brainSyncBytes||(ai.brainMemoryKB?ai.brainMemoryKB*1024:0);
  var bsStr=bsB>=1048576?(bsB/1048576).toFixed(2)+' MB':bsB>=1024?(bsB/1024).toFixed(1)+' KB':bsB+' B';
  var bsAge=ai.brainSyncAge!=null?(ai.brainSyncAge<120?ai.brainSyncAge+'s ago':Math.floor(ai.brainSyncAge/60)+'m ago'):(ai.brainUptimeSec!=null?'Active':'—');
  var totalUpSec=(d.uptime!=null)?d.uptime:(ai.brainUptimeSec!=null?ai.brainUptimeSec:0);
  var bsUptime=totalUpSec<60?totalUpSec+'s':totalUpSec<3600?Math.floor(totalUpSec/60)+'m '+(totalUpSec%60)+'s':Math.floor(totalUpSec/3600)+'h '+Math.floor((totalUpSec%3600)/60)+'m';
  renderDP('dp-brain',[
    ['Brain Loaded',ai.brainLoading?'Loading…':'Yes',ai.brainLoading?'cv-w':'cv-g'],
    ['Brain Version',ai.brainVersion||'1.00.00','cv-t'],
    ['Brain Size',bsStr,bsB>0?'cv-g':'cv-i'],
    ['Last Sync',bsAge,'cv-i'],
    ['Isolate Uptime',bsUptime,'cv-i'],
    ['Learning Cycles',fmt(ai.learningCycles||0),'cv-i'],
    ['Domain IQ Size',fmt(ai.domainIQSize||0),'cv-i'],
    ['Markov Chains',fmt(ai.markovSize||0),'cv-i'],
    ['Brain Utilization',ai.brainLoading?'Warming up…':(ai.brainUtilization||0)+su('%'),ai.brainLoading?'cv-w':'cv-g'],
    ['Ledger Calibration', (ai.learningCycles != null ? ai.learningCycles + ' cycles (Online SGD)' : '—'), ''],
    ['Total Queries',fmt(d.dnsRequestsTotal||0),'cv-t'],
  ]);
  // AI decisions


  // Live Machine Logs
  var mLog = d.machineLogs || (d.intelligence && d.intelligence.machineLogs) || (d.ai && d.ai.machineLogs) || [];
  var mlBox = document.getElementById('machine-logbox');
  if (mlBox && mLog.length) {
    if (!mlBox._userScrolled && document.activeElement !== mlBox && !_isMouseDown) {
      mlBox.innerHTML = mLog.map(function(line) {
        var cls = 'color:var(--txt)';
        if (line.indexOf(' ERROR ') !== -1 || line.indexOf('[ERROR]') !== -1) cls = 'color:var(--bad);font-weight:700';
        else if (line.indexOf(' WARN ') !== -1 || line.indexOf('[WARN]') !== -1) cls = 'color:var(--warn)';
        else if (line.indexOf(' INFO ') !== -1 || line.indexOf('[INFO]') !== -1) cls = 'color:var(--acc)';
        return '<div style="' + cls + ';font-size:9.5px;font-family:var(--fm);white-space:pre-wrap;word-break:break-all;line-height:1.4">' + escapeHtml(line) + '</div>';
      }).join('');
      mlBox.scrollTop = mlBox.scrollHeight;
    }
  }
}

function renderSecurity(d){
  if(!d)return;
  var ai=d.ai||{};
  var sec=d.dnssec||{};
  var feat=d.features||{};
  renderDP('dp-threats',[
    ['DGA Blocked',fmt(ai.dgaBlocked),ai.dgaBlocked>0?'cv-b':'cv-g'],
    ['DNS Rebind Blocks',fmt(ai.rebindBlocks),ai.rebindBlocks>0?'cv-b':'cv-g'],
    ['Alike Domain Blocks',fmt(ai.alikeBlocks),ai.alikeBlocks>0?'cv-w':'cv-b'],
    ['Swarm Alarms',fmt(ai.swarmAlarms||0),ai.swarmAlarms>0?'cv-b':'cv-g'],
    ['NX Alarms',fmt(ai.nxAlarms),ai.nxAlarms>0?'cv-w':'cv-g'],
    ['Auto Blocks Active',fmt(ai.autoBlockActive),ai.autoBlockActive>0?'cv-b':'cv-g'],
    ['Category Hits',fmt(ai.dccHits),ai.dccHits>0?'cv-w':'cv-g'],
    ['ABIR Blocks',fmt(ai.abirBlocks||0),ai.abirBlocks>0?'cv-b':'cv-g'],
    ['GSB API Blocks',fmt(ai.gsbBlocks||0),ai.gsbBlocks>0?'cv-b':'cv-g'],
    feedCrossMatchRow(ai),
    ['Common Whitelist',ai.commonTotalEntries||ai.commonSize?Number(String(ai.commonTotalEntries||ai.commonSize).replace(/_/g,'')).toLocaleString()+' rules':'OFFLINE',ai.commonOk?'cv-g':'cv-b'],
    ['Neural Classifications',fmt(ai.decisionsMade||0),'cv-t'],
    ['Answer Drifts',fmt(ai.answerDrifts),ai.answerDrifts>0?'cv-w':'cv-g'],
    ['TTL Inflations',fmt(ai.ttlEvents&&ai.ttlEvents.inflations||0),ai.ttlEvents&&ai.ttlEvents.inflations>0?'cv-w':''],
    ['TTL Deflations',fmt(ai.ttlEvents&&ai.ttlEvents.deflations||0),ai.ttlEvents&&ai.ttlEvents.deflations>0?'cv-w':''],
  ]);
  // DNSSEC Cryptographic Trust Chain
  renderDP('dp-sec-dnssec',[
    ['Forwarding mode', sec.status || 'Unknown', ''],
    ['Trusted upstream AD', fmt(sec.secure || 0), 'cv-g'],
    ['Rejected answers', fmt(sec.bogus || 0), sec.bogus > 0 ? 'cv-b' : ''],
    ['Trusted upstreams configured', fmt(sec.trustedUpstreams || 0), ''],
    ['IANA anchor inventory', fmt(sec.rootTrustAnchors || 0), '']
  ]);
  // Fingerprints
  var fps=ai.fpSuspicious||[];
  renderDP('dp-fp',fps.length?fps.slice(0,25).map(function(f){return[f.ip,f.type+' ('+f.queries+'q)','cv-b'];}):
    [['No suspicious clients detected','Clean network traffic','cv-g']]);
  // Circuit breakers
  renderDP('dp-cb',(d.upstreams||[]).map(function(u,idx){
    var uBase=u.base||u.url||'';
    var shortUrl=uBase.replace('https://','').replace('http://','');
    var uIdx=u.index!=null?u.index:idx;
    return['up['+uIdx+'] '+shortUrl,u.healthy?'HEALTHY':'CB OPEN',u.healthy?'cv-g':'cv-b'];
  }));
  // Signals
  var rlHard=(feat.rateLimiter&&feat.rateLimiter.blockedCount)||ai.blockedCount||0;
  var rlSoft=(feat.rateLimiter&&feat.rateLimiter.softLimitHits)||ai.softLimitHits||0;
  var authFails=(d.selfHeal&&d.selfHeal.authFails)||0;
  renderDP('dp-signals',[
    ['Composite Threat Score',(ai.cts||0),(ai.cts>60?'cv-b':ai.cts>30?'cv-w':'cv-g')],
    ['Anomaly Score',((ai.cts||0)/100).toFixed(2),''],
    ['Rate Limiter Hard Drops',fmt(rlHard),rlHard>0?'cv-b':'cv-g'],
    ['Rate Limiter Soft Limits',fmt(rlSoft),rlSoft>0?'cv-w':'cv-g'],
    ['Authentication Failures',fmt(authFails),authFails>0?'cv-w':'cv-g'],
    ['Client NX Flood Alarms',fmt(ai.nxAlarms||0),ai.nxAlarms>0?'cv-w':'cv-g'],
    ['Query Burst Spikes',fmt(ai.burstEvents||0),ai.burstEvents>0?'cv-w':'cv-g'],
    ['Swarm Flood Alarms',fmt(ai.swarmAlarms||0),ai.swarmAlarms>0?'cv-b':'cv-g'],
    ['DNS Rebind Interceptions',fmt(ai.rebindBlocks||0),ai.rebindBlocks>0?'cv-b':'cv-g'],
  ]);
}

function renderAdmin(d){
  if(!d)return;
  if(d.config&&d.config.dnsMode)updateDnsModeUI(d.config.dnsMode);
  if(d.config&&d.config.blockingEnabled!==undefined)updateBlockingUI(d.config.blockingEnabled);
  var st=d.storage||{};var ac=st.cache||{};var pdb=st.db||{};
  var walStr=pdb.walBytes!=null?(pdb.walBytes>=1048576?(pdb.walBytes/1048576).toFixed(2)+su('MB'):(pdb.walBytes/1024).toFixed(1)+su('KB')):((pdb.walMB||0)+su('MB'));
  renderDP('dp-storage',[
    ['Cache Engine','AeroCache (W-TinyLFU)','cv-g'],
    ['Cached Records',fmt(ac.size||0)+' / '+(ac.maxEntries!=null?fmt(ac.maxEntries):'—'),'cv-t'],
    ['Cache Memory',(ac.memoryMB||0)+su('MB')+' (Dynamic Zero-GC)','cv-t'],
    ['Cache Hit Rate',ac.hitRate||'0%','cv-g'],
    ['Database Engine','PulseDB (WAL)','cv-g'],
    ['Blocked Domains',fmt(pdb.blocklistDomains||0),'cv-w'],
    ['WAL Disk Size',walStr,'cv-t'],
    ['WAL Records',fmt(pdb.totalRecords||0),'cv-t'],
  ]);
  if(!window._fwChecked){window._fwChecked=true;checkBinaryUpdate();}
}

// Heatmap
function heatmapCard(record) {
  var card = document.createElement('div');
  card.className = 'hm-card';
  function row(className, text) {
    var el = document.createElement('div');
    el.className = className;
    el.textContent = text;
    card.appendChild(el);
    return el;
  }
  var name = row('hm-domain', record.domain);
  name.title = record.domain;
  name.style.fontSize = record.domain.length > 35 ? '7px' : record.domain.length > 25 ? '9px' : record.domain.length > 18 ? '10px' : '12px';
  row('hm-peak', 'Peak: ' + String(record.peak).padStart(2, '0') + ':00 UTC');
  var bars = row('hm-bars', '');
  var counts = record.hourly || [];
  var maximum = Math.max(1, ...counts);
  counts.forEach(function(value, hour) {
    var pct = Math.round(100 * value / maximum);
    var bar = document.createElement('div');
    bar.className = 'hm-bar';
    bar.style.height = Math.max(2, pct) + '%';
    bar.style.background = hour === record.peak ? 'var(--acc3)' : pct > 70 ? 'var(--bad)' : pct > 40 ? 'var(--warn)' : pct ? 'var(--acc)' : 'var(--brd)';
    bars.appendChild(bar);
  });
  row('hm-meta', fmt(record.total) + ' total' + (record.peakRps == null ? '' : ' · ' + record.peakRps + ' peak/h'));
  return card;
}
function loadHeatmap() {
  api('/api/heatmap/top').then(function(data) {
    var grid = document.getElementById('hm-grid');
    if (!grid) return;
    var records = (data.domains || []).slice(0, 32);
    grid.replaceChildren(...records.map(heatmapCard));
    if (!records.length) grid.textContent = 'No heatmap data yet.';
  }).catch(function(e){toast('Heatmap error: '+e.message,'er');});
}
function hmLookup() {
  var name = document.getElementById('hm-lookup-in').value.trim().toLowerCase();
  if (!name) { toast('Enter a domain','er'); return; }
  api('/api/heatmap/lookup?domain=' + encodeURIComponent(name)).then(function(record) {
    var el = document.getElementById('hm-lookup-result');
    if (record.found || record.total != null) el.replaceChildren(heatmapCard(record));
    else el.textContent = 'Not tracked yet.';
  }).catch(function(e){toast(e.message,'er');});
}

function groupDomainsByRoot(rows){
  var groups=Object.create(null),order=[];
  for(var i=0;i<rows.length;i++){
    var row=rows[i];
    var dom=typeof row==='string'?row:row.domain;
    if(!dom)continue;
    var d=dom.toLowerCase().trim();
    var clean=d.startsWith('*.')?d.slice(2):d;
    var p=clean.split('.');
    var root=clean;
    if(p.length>2){
      var tld2=['co.uk','org.uk','gov.uk','com.bd','net.bd','org.bd','com.au','net.au','co.nz','com.br','co.jp','co.kr'];
      var last2=p.slice(-2).join('.');
      if(tld2.indexOf(last2)!==-1&&p.length>=3){
        root=p.slice(-3).join('.');
      }else{
        root=p.slice(-2).join('.');
      }
    }
    if(!groups[root]){groups[root]=[];order.push(root);}
    groups[root].push(row);
  }
  return {groups:groups,order:order};
}
function toggleDomainGroup(hdr){
  var container=hdr.nextElementSibling;
  if(!container)return;
  var grp=hdr.closest('.btag-group, .wltag-group, .bptag-group');
  var root=grp?grp.getAttribute('data-group'):null;
  var isOpen=container.style.display!=='none';
  if(isOpen){
    container.style.display='none';
    if(root)_expandedGroups.delete(root);
  }else{
    container.style.display='flex';
    if(root)_expandedGroups.add(root);
  }
  var arrow=hdr.querySelector('.grp-arrow');
  if(arrow)arrow.textContent=isOpen?'▾':'▴';
}
function renderBlockRow(row){
  var dom=typeof row==='string'?row:row.domain;
  var rs=typeof row==='object'&&row.reason?row.reason:'';
  var rawSrc=(typeof row==='object'&&(row.tag||row.source)?(row.tag||row.source):'').toUpperCase();
  var isAuto=typeof row==='object'&&Boolean(row.auto);
  var ru=(rs+' '+rawSrc).toUpperCase();
  var tagType='MANUAL';
  if(rawSrc==='FEED'||ru.includes('FEED')||ru.includes('ABIR')||ru.includes('GSB')||ru.includes('INSTANT')||ru.includes('REBIND')){
    tagType='FEED';
  }else if(isAuto||rawSrc==='AI'||rawSrc==='AUTO'||ru.includes('DGA')||ru.includes('BRAND')||ru.includes('ALIKE')||ru.includes('LOOKALIKE')||ru.includes('TYPO')||ru.includes('ANOMALY')||ru.includes('BURST')){
    tagType='AI';
  }
  var tagStyle=tagType==='FEED'?
    'background:rgba(168,85,247,0.2);border:1px solid rgba(168,85,247,0.5);color:#c084fc;':
    tagType==='AI'?
      'background:rgba(0,255,231,0.2);border:1px solid rgba(0,255,231,0.5);color:#00ffe7;':
      'background:rgba(255,45,107,0.2);border:1px solid rgba(255,45,107,0.5);color:#ff2d6b;';
  var tagBadge='<span class="btag-pill" style="font-size:8px;font-weight:700;letter-spacing:0.05em;padding:1px 5px;border-radius:2px;display:inline-block;margin-right:5px;line-height:1.2;'+tagStyle+'">'+tagType+'</span>';
  var bClr=tagType==='FEED'?'rgba(168,85,247,0.4)':tagType==='AI'?'rgba(0,255,231,0.4)':'rgba(255,45,107,0.3)';
  var bg=tagType==='FEED'?'rgba(168,85,247,0.06)':tagType==='AI'?'rgba(0,255,231,0.06)':'rgba(255,45,107,0.05)';
  var style='border-color:'+bClr+';background:'+bg+';color:var(--txt)';
  var tip=rs?(' title="'+String(rs).replace(/"/g,'&quot;')+'"'):'';
  if(tagType==='AI'||isAuto){
    return'<div class="btag-auto" style="'+style+'"'+tip+'>'+tagBadge+'<span>'+escHtml(dom)+'</span><span class="btag-x" data-domain="'+escHtml(dom)+'" data-auto="1"></span></div>';
  }
  return'<div class="btag" style="'+style+'"'+tip+'>'+tagBadge+'<span>'+escHtml(dom)+'</span><span class="btag-x" data-domain="'+escHtml(dom)+'" data-auto="0"></span></div>';
}
function renderPagination(containerId, currentPage, totalPages, totalGroups, totalDomains, pageHandler){
  var pEl=document.getElementById(containerId);
  if(!pEl)return;
  if(totalDomains===0){
    pEl.innerHTML='';
    return;
  }
  if(totalPages<=1&&totalGroups<=25){
    pEl.innerHTML='<span style="color:var(--mut);font-size:9px">Total: '+totalDomains+' domains ('+totalGroups+' root groups)</span>';
    return;
  }
  var start=(currentPage-1)*25+1;
  var end=Math.min(currentPage*25,totalGroups);
  var prevDis=currentPage<=1?'disabled style="opacity:0.35;cursor:not-allowed;padding:2px 8px;font-size:10px"':'style="padding:2px 8px;font-size:10px"';
  var nextDis=currentPage>=totalPages?'disabled style="opacity:0.35;cursor:not-allowed;padding:2px 8px;font-size:10px"':'style="padding:2px 8px;font-size:10px"';

  pEl.innerHTML=
    '<span>Showing <b>'+start+'–'+end+'</b> of <b>'+totalGroups+'</b> groups ('+totalDomains+' domains)</span>'+
    '<div style="display:flex;gap:6px;align-items:center">'+
      '<button class="btn btn-d" '+prevDis+' data-page="'+(currentPage-1)+'">◀ Prev</button>'+
      '<span style="font-family:var(--fm);color:var(--acc)">'+currentPage+' / '+totalPages+'</span>'+
      '<button class="btn btn-d" '+nextDis+' data-page="'+(currentPage+1)+'">Next ▶</button>'+
    '</div>';
  pEl.querySelectorAll('button[data-page]').forEach(function(button) {
    button.onclick = function() { pageHandler(Number(button.dataset.page)); };
  });
}

// Blocklist
function setBlockPage(p){
  _blockPage=p;
  loadBlock();
}
function loadBlock(){
  api('/api/blocklist').then(function(d){
    var recent = document.getElementById('observed-blocks');
    if (recent) {
      var observations = (d.observed || []).slice().sort(function(a,b){return b.createdAt-a.createdAt;});
      recent.replaceChildren();
      if (observations.length) {
        var heading=document.createElement('strong');
        heading.textContent='Recently blocked domains';
        recent.appendChild(heading);
        observations.forEach(function(entry){
          var item=document.createElement('div');
          item.className='btag';
          item.textContent=entry.domain;
          item.title=entry.reason;
          recent.appendChild(item);
        });
      }
    }
    var tags=document.getElementById('btags');
    if(!d.domains||!d.domains.length){
      tags.innerHTML='<span style="color:var(--mut);font-size:8px">Blocklist empty.</span>';
      renderPagination('btags-paging',1,1,0,0,setBlockPage);
      return;
    }
    var grouped=groupDomainsByRoot(d.domains);
    var totalPages=Math.max(1,Math.ceil(grouped.order.length/_blockPageSize));
    if(_blockPage>totalPages)_blockPage=totalPages;
    if(_blockPage<1)_blockPage=1;
    var start=(_blockPage-1)*_blockPageSize;
    var pageRoots=grouped.order.slice(start,start+_blockPageSize);

    var html=[];
    for(var k=0;k<pageRoots.length;k++){
      var root=pageRoots[k];
      var items=grouped.groups[root];
      if(items.length>=3){
        var itemDoms=items.map(function(it){return typeof it==='string'?it:it.domain;});
        var subHtml=items.map(renderBlockRow).join('');
        var allFeed=items.every(function(it){
          var t=(typeof it==='object'&&(it.tag||it.source))||'';
          var r=(typeof it==='object'&&it.reason)||'';
          return t==='FEED'||t==='feed'||r.includes('feed')||r.includes('abir')||r.includes('gsb')||r.includes('instant')||r.includes('rebind');
        });
        var allAi=!allFeed&&items.every(function(it){
          var t=(typeof it==='object'&&(it.tag||it.source))||'';
          var a=typeof it==='object'&&it.auto;
          var r=(typeof it==='object'&&it.reason)||'';
          return a||t==='AI'||t==='ai'||t==='auto'||r.includes('dga')||r.includes('brand')||r.includes('alike');
        });
        var grpTag=allFeed?'FEED':allAi?'AI':'';
        var grpBadge=grpTag?('<span style="font-size:8px;font-weight:700;letter-spacing:0.05em;padding:1px 5px;border-radius:2px;display:inline-block;margin-right:5px;line-height:1.2;'+(grpTag==='FEED'?'background:rgba(168,85,247,0.2);border:1px solid rgba(168,85,247,0.5);color:#c084fc;':'background:rgba(0,255,231,0.2);border:1px solid rgba(0,255,231,0.5);color:#00ffe7;')+'">'+grpTag+'</span>'):'';
        var isOpen=_expandedGroups.has(root);
        var disp=isOpen?'flex':'none';
        var arrowTxt=isOpen?'▴':'▾';
        html.push(
          '<div class="btag-group" data-group="'+escHtml(root)+'">'+
            '<div class="btag btag-group-hdr" style="border-left-color:var(--acc2);background:rgba(255,140,0,0.08);border-color:rgba(255,140,0,0.35);color:var(--txt)">'+
              grpBadge+
              '<span style="color:var(--acc2);font-weight:700">*.'+escHtml(root)+'</span>'+
              '<span class="grp-badge" style="background:rgba(255,140,0,0.2);color:#ff8c00">'+items.length+' subdomains <span class="grp-arrow">'+arrowTxt+'</span></span>'+
              '<span class="btag-x" data-domain="*.'+escHtml(root)+'" data-domains="'+escHtml(JSON.stringify(itemDoms))+'" title="Unblock all '+items.length+' subdomains"></span>'+
            '</div>'+
            '<div class="group-subdomains" style="display:'+disp+';background:rgba(0,0,0,0.3);border:1px dashed rgba(255,140,0,0.25)">'+
              subHtml+
            '</div>'+
          '</div>'
        );
      } else {
        for(var j=0;j<items.length;j++){
          html.push(renderBlockRow(items[j]));
        }
      }
    }
    var newHtml=html.join('');
    if(tags.innerHTML!==newHtml&&!isNodeSelected(tags)){
      tags.innerHTML=newHtml;
    }
    renderPagination('btags-paging',_blockPage,totalPages,grouped.order.length,d.domains.length,setBlockPage);
  }).catch(function(e){var tags=document.getElementById('btags');if(tags&&!tags.children.length)tags.innerHTML='<span style="color:var(--mut);font-size:8px">Blocklist empty.</span>';});
}
function _cleanDom(str) {
  if (!str) return null;
  var s = String(str).trim().toLowerCase();
  if (s.indexOf('://') !== -1) {
    try { s = new URL(s).hostname; } catch(_) { s = s.split('://')[1].split('/')[0]; }
  }
  s = s.split('/')[0].split(':')[0].split('?')[0].split('#')[0].replace(/^\.+|\.+$/g, '');
  if (!s || s.length > 253) return null;
  if (s === 'localhost') return s;
  var domainRegex = /^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
  if (!domainRegex.test(s) && !/^[0-9a-f:.]+$/i.test(s)) {
    return null;
  }
  return s;
}
function addBlock(){
  var v=document.getElementById('block-in').value.trim();
  if(!v)return;
  var rawList=v.split(/[\r\n,]+/).map(function(s){return s.trim();}).filter(Boolean);
  var valid=[], invalid=[];
  for(var i=0;i<rawList.length;i++){
    var cd=_cleanDom(rawList[i]);
    if(cd) valid.push(cd); else invalid.push(rawList[i]);
  }
  if(invalid.length>0) toast('Invalid domain format: '+invalid.slice(0,3).join(', '),'er');
  if(valid.length===0) return;
  api('/api/blocklist','POST',{domains:valid}).then(function(r){
    if(r.added>0) toast('Blocked: '+r.added+' domains','ok');
    if(r.skipped && r.skipped.length>0) toast('EXISTS: '+r.skipped.join(', '),'wl');
    document.getElementById('block-in').value = (r.skipped && r.skipped.length > 0) ? r.skipped.map(function(s){return s.split(' ')[0];}).join(', ') : '';
    loadBlock(); go();
  }).catch(function(e){toast(e.message,'er');});
}
function removeBlock(el,domain,isAuto,domainsList){
  if(domainsList&&Array.isArray(domainsList)){
    var p=isAuto?'/api/auto-block':'/api/blocklist';
    Promise.all(domainsList.map(function(d){return api(p,'DELETE',{domain:d});}))
      .then(function(){
        toast('Unblocked group: '+domain,'ok');
        var grp=el.closest('.btag-group');
        if(grp)grp.remove();
        loadBlock();
        go();
      }).catch(function(e){toast(e.message,'er');});
    return;
  }
  var p=isAuto?'/api/auto-block':'/api/blocklist';
  api(p,'DELETE',{domain:domain}).then(function(){
    toast('Unblocked: '+domain,'ok');
    var grp=el.closest('.btag-group');
    el.closest('.btag,.btag-auto').remove();
    if(grp){
      var rem=grp.querySelectorAll('.group-subdomains .btag, .group-subdomains .btag-auto');
      if(!rem||rem.length===0){
        grp.remove();
      }else{
        var b=grp.querySelector('.grp-badge');
        if(b){b.innerHTML=rem.length+' subdomains <span class="grp-arrow">'+(grp.querySelector('.group-subdomains').style.display==='none'?'▾':'▴')+'</span>';}
      }
    }
    loadBlock();
    go();
  }).catch(function(e){toast(e.message,'er');});
}
function clearBlock(){
  uiConfirm('Clear ALL blocked domains from the blocklist?', {
    title: 'BLOCKLIST // CLEAR CONFIRMATION',
    confirmText: 'CLEAR ALL BLOCKED',
    danger: true
  }, function(ok){
    if(!ok) return;
    api('/api/blocklist/clear','POST').then(function(){toast('Blocklist cleared','ok');loadBlock();go();}).catch(function(){
      // Fallback: not yet a bulk clear endpoint — inform user
      toast('Bulk clear not available — remove entries individually','wl');
    });
  });
}

// Whitelist
function setWlPage(p){
  _wlPage=p;
  loadWhitelist();
}
function renderWhitelistHits(hits, emptyMessage){
  var list=document.getElementById('wl-hits');
  list.replaceChildren();
  if(!hits.length){
    var item=document.createElement('li');
    item.textContent=emptyMessage;
    list.appendChild(item);
    return;
  }
  hits.forEach(function(hit){
    var item=document.createElement('li');
    var label=hit.overridden_block?'Saved from blocking ('+hit.overridden_block+')':'Whitelist hit';
    item.textContent=hit.domain+' · '+label+' · '+new Date(hit.timestamp*1000).toLocaleString();
    list.appendChild(item);
  });
}
function loadWhitelist(){
  api('/api/whitelist').then(function(d){
    renderWhitelistHits(d.recentHits||[],'No whitelist hits yet.');
    var tags=document.getElementById('wltags');
    if(!d.domains||!d.domains.length){
      tags.innerHTML='<span style="color:var(--mut);font-size:8px">Whitelist empty.</span>';
      renderPagination('wltags-paging',1,1,0,0,setWlPage);
      return;
    }
    var grouped=groupDomainsByRoot(d.domains);
    var totalPages=Math.max(1,Math.ceil(grouped.order.length/_wlPageSize));
    if(_wlPage>totalPages)_wlPage=totalPages;
    if(_wlPage<1)_wlPage=1;
    var start=(_wlPage-1)*_wlPageSize;
    var pageRoots=grouped.order.slice(start,start+_wlPageSize);

    var html=[];
    for(var k=0;k<pageRoots.length;k++){
      var root=pageRoots[k];
      var items=grouped.groups[root];
      if(items.length>=3){
        var itemDoms=items.map(function(it){return typeof it==='string'?it:it.domain;});
        var subHtml=items.map(function(dom){
          return '<div class="wltag">'+escHtml(dom)+'<span class="btag-x" data-domain="'+escHtml(dom)+'" data-list="wl"></span></div>';
        }).join('');
        var isOpen=_expandedGroups.has(root);
        var disp=isOpen?'flex':'none';
        var arrowTxt=isOpen?'▴':'▾';
        html.push(
          '<div class="wltag-group" data-group="'+escHtml(root)+'">'+
            '<div class="wltag wltag-group-hdr" style="border-color:rgba(57,255,20,0.4);background:rgba(57,255,20,0.08);color:var(--txt)">'+
              '<span style="color:var(--good);font-weight:700">*.'+escHtml(root)+'</span>'+
              '<span class="grp-badge" style="background:rgba(57,255,20,0.2);color:var(--good)">'+items.length+' subdomains <span class="grp-arrow">'+arrowTxt+'</span></span>'+
              '<span class="btag-x" data-domain="*.'+escHtml(root)+'" data-list="wl" data-domains="'+escHtml(JSON.stringify(itemDoms))+'" title="Remove all '+items.length+' subdomains"></span>'+
            '</div>'+
            '<div class="group-subdomains" style="display:'+disp+';background:rgba(0,0,0,0.3);border:1px dashed rgba(57,255,20,0.25)">'+
              subHtml+
            '</div>'+
          '</div>'
        );
      } else {
        for(var j=0;j<items.length;j++){
          var dom=typeof items[j]==='string'?items[j]:items[j].domain;
          html.push('<div class="wltag">'+escHtml(dom)+'<span class="btag-x" data-domain="'+escHtml(dom)+'" data-list="wl"></span></div>');
        }
      }
    }
    var newHtml=html.join('');if(tags.innerHTML!==newHtml&&!isNodeSelected(tags)&&!_isMouseDown)tags.innerHTML=newHtml;
    renderPagination('wltags-paging',_wlPage,totalPages,grouped.order.length,d.domains.length,setWlPage);
  }).catch(function(){
    renderWhitelistHits([],'Could not load whitelist hits.');
    var tags=document.getElementById('wltags');
    if(tags)tags.textContent='Could not load manual whitelist rules.';
  });
}
function addWhitelist(){
  var v=document.getElementById('wl-in').value.trim();
  if(!v)return;
  var rawList=v.split(/[\r\n,]+/).map(function(s){return s.trim();}).filter(Boolean);
  var valid=[], invalid=[];
  for(var i=0;i<rawList.length;i++){
    var cd=_cleanDom(rawList[i]);
    if(cd) valid.push(cd); else invalid.push(rawList[i]);
  }
  if(invalid.length>0) toast('Invalid domain format: '+invalid.slice(0,3).join(', '),'er');
  if(valid.length===0) return;
  api('/api/whitelist','POST',{domains:valid}).then(function(r){
    if(r.added>0) toast('Whitelisted: '+r.added+' domains','ok');
    if(r.skipped && r.skipped.length>0) toast('EXISTS: '+r.skipped.join(', '),'wl');
    document.getElementById('wl-in').value = (r.skipped && r.skipped.length > 0) ? r.skipped.map(function(s){return s.split(' ')[0];}).join(', ') : '';
    loadWhitelist();
  }).catch(function(e){toast(e.message,'er');});
}
function removeWhitelist(el,domain,domainsList){
  if(domainsList&&Array.isArray(domainsList)){
    Promise.all(domainsList.map(function(d){return api('/api/whitelist','DELETE',{domain:d});}))
      .then(function(){
        var grp=el.closest('.wltag-group');
        if(grp)grp.remove();
        toast('Removed group: '+domain,'ok');
        loadWhitelist();
      }).catch(function(e){toast(e.message,'er');});
    return;
  }
  api('/api/whitelist','DELETE',{domain:domain}).then(function(){
    var grp=el.closest('.wltag-group');
    el.closest('.wltag').remove();
    if(grp){
      var rem=grp.querySelectorAll('.group-subdomains .wltag');
      if(!rem||rem.length===0){
        grp.remove();
      }else{
        var b=grp.querySelector('.grp-badge');
        if(b){b.innerHTML=rem.length+' subdomains <span class="grp-arrow">'+(grp.querySelector('.group-subdomains').style.display==='none'?'▾':'▴')+'</span>';}
      }
    }
    toast('Removed: '+domain,'ok');
    loadWhitelist();
  }).catch(function(e){toast(e.message,'er');});
}
function clearWhitelist(){
  uiConfirm('Clear all whitelisted domains?', {
    title: 'WHITELIST // CLEAR CONFIRMATION',
    confirmText: 'CLEAR WHITELIST',
    danger: true
  }, function(ok){
    if(!ok) return;
    api('/api/whitelist/clear','POST').then(function(){toast('Whitelist cleared','ok');loadWhitelist();}).catch(function(){
      toast('Bulk clear not available — remove entries individually','wl');
    });
  });
}

// Bypasslist
function setBpPage(p){
  _bpPage=p;
  loadBypasslist();
}
function loadBypasslist(){
  api('/api/bypasslist').then(function(d){
    var tags=document.getElementById('bptags');
    if(!d.domains||!d.domains.length){
      tags.innerHTML='<span style="color:var(--mut);font-size:8px">Bypasslist empty.</span>';
      renderPagination('bptags-paging',1,1,0,0,setBpPage);
      return;
    }
    var grouped=groupDomainsByRoot(d.domains);
    var totalPages=Math.max(1,Math.ceil(grouped.order.length/_bpPageSize));
    if(_bpPage>totalPages)_bpPage=totalPages;
    if(_bpPage<1)_bpPage=1;
    var start=(_bpPage-1)*_bpPageSize;
    var pageRoots=grouped.order.slice(start,start+_bpPageSize);

    var html=[];
    for(var k=0;k<pageRoots.length;k++){
      var root=pageRoots[k];
      var items=grouped.groups[root];
      if(items.length>=3){
        var itemDoms=items.map(function(it){return typeof it==='string'?it:it.domain;});
        var subHtml=items.map(function(dom){
          return '<div class="bptag">'+escHtml(dom)+'<span class="btag-x" data-domain="'+escHtml(dom)+'" data-list="bp"></span></div>';
        }).join('');
        var isOpen=_expandedGroups.has(root);
        var disp=isOpen?'flex':'none';
        var arrowTxt=isOpen?'▴':'▾';
        html.push(
          '<div class="bptag-group" data-group="'+escHtml(root)+'">'+
            '<div class="bptag bptag-group-hdr" style="border-color:rgba(0,255,231,0.4);background:rgba(0,255,231,0.08);color:var(--txt)">'+
              '<span style="color:var(--acc);font-weight:700">*.'+escHtml(root)+'</span>'+
              '<span class="grp-badge" style="background:rgba(0,255,231,0.2);color:var(--acc)">'+items.length+' subdomains <span class="grp-arrow">'+arrowTxt+'</span></span>'+
              '<span class="btag-x" data-domain="*.'+escHtml(root)+'" data-list="bp" data-domains="'+escHtml(JSON.stringify(itemDoms))+'" title="Remove all '+items.length+' subdomains"></span>'+
            '</div>'+
            '<div class="group-subdomains" style="display:'+disp+';background:rgba(0,0,0,0.3);border:1px dashed rgba(0,255,231,0.25)">'+
              subHtml+
            '</div>'+
          '</div>'
        );
      } else {
        for(var j=0;j<items.length;j++){
          var dom=typeof items[j]==='string'?items[j]:items[j].domain;
          html.push('<div class="bptag">'+escHtml(dom)+'<span class="btag-x" data-domain="'+escHtml(dom)+'" data-list="bp"></span></div>');
        }
      }
    }
    var newHtml=html.join('');if(tags.innerHTML!==newHtml&&!isNodeSelected(tags)&&!_isMouseDown)tags.innerHTML=newHtml;
    renderPagination('bptags-paging',_bpPage,totalPages,grouped.order.length,d.domains.length,setBpPage);
  }).catch(function(e){var tags=document.getElementById('bptags');if(tags)tags.innerHTML='<span style="color:var(--mut);font-size:8px">Bypasslist empty.</span>';});
}

function _cleanBypassDom(str) {
  if (!str) return null;
  var s = String(str).trim().toLowerCase();
  if (s.indexOf('://') !== -1) {
    try { s = new URL(s).hostname; } catch(_) { s = s.split('://')[1].split('/')[0]; }
  }
  s = s.split('/')[0].split(':')[0].split('?')[0].split('#')[0].replace(/^\.+|\.+$/g, '');
  if (!s || s.length > 253) return null;
  if (s === 'localhost') return s;
  if (/^[a-z0-9*._-]+$/i.test(s) && !s.includes('..')) {
    return s;
  }
  return null;
}

function addBypass(){
  var v=document.getElementById('bp-in').value.trim();
  if(!v)return;
  var rawList=v.split(/[\r\n,;\s]+/).map(function(s){return s.trim();}).filter(Boolean);
  var valid=[], invalid=[];
  for(var i=0;i<rawList.length;i++){
    var cd=_cleanBypassDom(rawList[i]);
    if(cd) valid.push(cd); else invalid.push(rawList[i]);
  }
  if(invalid.length>0) toast('Invalid domain format: '+invalid.slice(0,3).join(', '),'er');
  if(valid.length===0) return;
  api('/api/bypasslist','POST',{domains:valid}).then(function(r){
    if(r.added>0) toast('Bypassed: '+r.added+' domain(s)','ok');
    if(r.skipped && r.skipped.length>0) toast('EXISTS: '+r.skipped.join(', '),'wl');
    document.getElementById('bp-in').value = (r.skipped && r.skipped.length > 0) ? r.skipped.map(function(s){return s.split(' ')[0];}).join(', ') : '';
    loadBypasslist();
  }).catch(function(e){toast(e.message,'er');});
}

function removeBypass(el,domain,domainsList){
  if(domainsList&&Array.isArray(domainsList)){
    Promise.all(domainsList.map(function(d){return api('/api/bypasslist','DELETE',{domain:d});}))
      .then(function(){
        var grp=el.closest('.bptag-group');
        if(grp)grp.remove();
        toast('Removed group from bypass: '+domain,'ok');
        loadBypasslist();
      }).catch(function(e){toast(e.message,'er');});
    return;
  }
  api('/api/bypasslist','DELETE',{domain:domain}).then(function(){
    var grp=el.closest('.bptag-group');
    el.closest('.bptag').remove();
    if(grp){
      var rem=grp.querySelectorAll('.group-subdomains .bptag');
      if(!rem||rem.length===0){
        grp.remove();
      }else{
        var b=grp.querySelector('.grp-badge');
        if(b){b.innerHTML=rem.length+' subdomains <span class="grp-arrow">'+(grp.querySelector('.group-subdomains').style.display==='none'?'▾':'▴')+'</span>';}
      }
    }
    toast('Removed from bypass: '+domain,'ok');
    loadBypasslist();
  }).catch(function(e){toast(e.message,'er');});
}

function clearBypasslist(){
  uiConfirm('Clear all bypassed domains from bypasslist?', {
    title: 'BYPASSLIST // CLEAR CONFIRMATION',
    confirmText: 'CLEAR BYPASSLIST',
    danger: true
  }, function(ok){
    if(!ok) return;
    api('/api/bypasslist/clear','POST').then(function(){toast('Bypasslist cleared','ok');loadBypasslist();}).catch(function(){
      toast('Bulk clear not available — remove entries individually','wl');
    });
  });
}

// Instant Blocker (Zero-Delay Dynamic Block & Release)
function updateInstantBlockerUI(isActive, sourcesText, sourcesCount, rulesCount){
  var badge=document.getElementById('is-status-badge');
  var stats=document.getElementById('is-stats-badge');
  var desc=document.getElementById('is-status-desc');
  var btnAllow=document.getElementById('btn-is-allow');
  var btnBlock=document.getElementById('btn-is-block');
  var ta=document.getElementById('is-sources-input');

  if(badge){
    badge.textContent=isActive?"ACTIVE (BLOCKING)":"RELEASED (ALLOWED)";
    badge.style.background=isActive?"rgba(255,45,107,.15)":"rgba(57,255,20,.15)";
    badge.style.color=isActive?"var(--bad)":"var(--good)";
    badge.style.borderColor=isActive?"rgba(255,45,107,.3)":"rgba(57,255,20,.3)";
  }
  if(stats && typeof rulesCount==='number'){
    stats.textContent=(sourcesCount||0)+' sources · '+(rulesCount||0)+' rules compiled';
  }
  if(desc){
    desc.innerHTML=isActive
      ?"<strong>Active:</strong> Instant Blocker is actively dropping all matching domains and raw blocklist feeds in 0ms. Untoggle to instantly release."
      :"<strong>Released:</strong> Instant Blocker is inactive. Toggle to immediately drop all matching domains and raw blocklist feeds in 0ms via an isolated instant cache. Untoggle to instantly release without clearing warm general DNS cache entries.";
  }
  if(btnAllow)btnAllow.className=isActive?"btn btn-p":"btn btn-g";
  if(btnBlock)btnBlock.className=isActive?"btn btn-d":"btn btn-p";

  if(ta && typeof sourcesText==='string' && document.activeElement!==ta){
    ta.value=sourcesText;
  }
}

function loadInstantBlocker(){
  api('/api/instant-block')
    .then(function(res){
      if(res&&res.ok){
        updateInstantBlockerUI(res.enabled, res.sources, res.sourcesCount, res.rulesCount);
      }
    })
    .catch(function(e){
      console.warn('loadInstantBlocker error:', e);
    });
}

function setInstantBlocker(block){
  var btnAllow=document.getElementById('btn-is-allow');
  var btnBlock=document.getElementById('btn-is-block');
  if(btnAllow)btnAllow.disabled=true;
  if(btnBlock)btnBlock.disabled=true;
  api('/api/instant-block/toggle','POST',{enabled:block})
    .then(function(res){
      updateInstantBlockerUI(res.enabled);
      if(_D&&_D.config)_D.config.instantBlockEnabled=res.enabled;
      toast(res.enabled?"Instant Blocker: ACTIVATED (Traffic blocked, instant cache ready)":"Instant Blocker: RELEASED (Traffic allowed, instant cache flushed in 0ms)","ok");
    })
    .catch(function(err){
      toast("Failed to toggle Instant Blocker: "+(err.message||err),"bad");
    })
    .finally(function(){
      if(btnAllow)btnAllow.disabled=false;
      if(btnBlock)btnBlock.disabled=false;
    });
}

function saveInstantBlockerSources(){
  var ta=document.getElementById('is-sources-input');
  var btn=document.getElementById('btn-is-save');
  var statusSpan=document.getElementById('is-sync-status');
  if(!ta)return;
  var text=ta.value;
  if(btn)btn.disabled=true;
  if(statusSpan)statusSpan.textContent='Syncing & compiling feeds…';
  toast('Syncing Instant Blocker sources…','in');

  api('/api/instant-block/sources','POST',{sources:text})
    .then(function(res){
      if(statusSpan)statusSpan.textContent='Synced: '+res.rulesCount+' rules from '+res.sourcesCount+' sources';
      toast("Instant Blocker synced: "+res.sourcesCount+" sources, "+res.rulesCount+" rules compiled!","ok");
      var badge=document.getElementById('is-status-badge');
      var isActive=badge && badge.textContent.indexOf('ACTIVE')!==-1;
      updateInstantBlockerUI(isActive, null, res.sourcesCount, res.rulesCount);
    })
    .catch(function(err){
      if(statusSpan)statusSpan.textContent='Sync error';
      toast("Failed to sync sources: "+(err.message||err),"bad");
    })
    .finally(function(){
      if(btn)btn.disabled=false;
    });
}

function clearInstantBlockerSources(){
  if(!confirm('Clear all Instant Blocker sources and compiled rules?'))return;
  var ta=document.getElementById('is-sources-input');
  var statusSpan=document.getElementById('is-sync-status');
  api('/api/instant-block/clear','POST')
    .then(function(res){
      if(ta)ta.value='';
      if(statusSpan)statusSpan.textContent='Sources cleared';
      var badge=document.getElementById('is-status-badge');
      var isActive=badge && badge.textContent.indexOf('ACTIVE')!==-1;
      updateInstantBlockerUI(isActive, '', 0, 0);
      toast('Instant Blocker sources cleared','ok');
    })
    .catch(function(err){
      toast('Failed to clear sources: '+(err.message||err),'bad');
    });
}


// Brain
async function exportBrain() {
  try {
    var result = await api('/api/ai/export');
    if (!result.ok || typeof result.data !== 'string') throw new Error(result.error || 'Invalid backup response');
    var blob = new Blob([result.data], {type: 'application/json'});
    var link = document.createElement('a');
    link.href = URL.createObjectURL(blob);
    link.download = 'amar-dns-brain-' + Date.now() + '.json';
    link.click();
    setTimeout(function() { URL.revokeObjectURL(link.href); }, 1000);
    toast('Exported backup (' + Math.round(blob.size / 1024) + ' KiB)', 'ok');
  } catch (err) { toast(err.message, 'er'); }
}
async function importBrain(input) {
  var file = input.files[0];
  if (!file) return;
  input.value = '';
  if (file.size > 16 * 1024 * 1024) { toast('The backup exceeds 16 MiB.', 'er'); return; }
  try {
    var snapshot = JSON.parse(await file.text());
    var result = await api('/api/ai/import', 'POST', snapshot);
    if (!result.ok) throw new Error(result.error || 'Import failed');
    toast('Restored ' + result.restored + ' entries', 'ok');
  } catch (err) { toast(err.message, 'er'); }
}
function pruneNoise(){
  api('/api/ai/prune','POST').then(function(){toast('Noise pruned','ok');}).catch(function(e){toast(e.message,'er');});
}

// DGA test
function dgaTest(){
  var raw=document.getElementById('dga-in').value.trim();if(!raw)return;
  var d=_cleanDom(raw);
  if(!d){toast('Invalid domain format','er');return;}
  api('/api/dga-test','POST',{domain:d}).then(function(r){
    var cls=r.blocked?'cv-b':r.flagged?'cv-w':'cv-g';
    var verdict=r.blocked?'BLOCKED':r.flagged?'FLAGGED':'CLEAN';
    document.getElementById('dga-out').innerHTML='<div class="dp"><div class="dr"><span class="dk">'+_esc(d)+'</span><span class="dv '+cls+'">'+verdict+' (score: '+r.score+')</span></div></div>';
  }).catch(function(e){toast(e.message,'er');});
}

// Admin actions
function updateBlockingUI(enabled){
  var isActive=enabled===true||enabled==="true"||enabled==="active"||enabled==="1";
  var badge=document.getElementById("block-status-badge");
  var desc=document.getElementById("block-status-desc");
  var btnAct=document.getElementById("btn-block-active");
  var btnDeact=document.getElementById("btn-block-deactive");
  var pill=document.getElementById("block-pill");
  if(badge){
    badge.textContent=isActive?"ACTIVE":"DEACTIVATED (PASSTHROUGH)";
    badge.style.background=isActive?"rgba(0,255,231,.15)":"rgba(255,170,0,.15)";
    badge.style.color=isActive?"var(--acc)":"#ffaa00";
    badge.style.borderColor=isActive?"rgba(0,255,231,.3)":"rgba(255,170,0,.3)";
  }
  if(desc){
    desc.innerHTML=isActive
      ?"<strong>Active:</strong> Threat feeds, ad/tracker blocklists, AI threat scoring, DGA heuristics, and homoglyph typo protections are active."
      :"<strong>Deactivated (Passthrough):</strong> All queries pass through unimpeded. Threat & ad blocking, DGA detection, and DNS rebinding protections are disabled.";
  }
  if(btnAct)btnAct.className=isActive?"btn btn-g":"btn btn-p";
  if(btnDeact)btnDeact.className=isActive?"btn btn-p":"btn btn-g";
  if(pill)pill.style.display=isActive?"none":"inline-block";
}
function setBlockingMode(enabled){
  var btnAct=document.getElementById("btn-block-active");
  var btnDeact=document.getElementById("btn-block-deactive");
  if(btnAct)btnAct.disabled=true;
  if(btnDeact)btnDeact.disabled=true;
  api("/api/settings/blocking","POST",{enabled:enabled})
    .then(function(res){
      updateBlockingUI(res.blockingEnabled);
      if(_D&&_D.config)_D.config.blockingEnabled=res.blockingEnabled;
      toast(res.blockingEnabled?"Protection: ACTIVE (Threat & ad blocking enabled)":"Protection: DEACTIVATED (All queries passing through)","ok");
    })
    .catch(function(err){
      toast("Failed to update blocking: "+(err.message||err),"bad");
    })
    .finally(function(){
      if(btnAct)btnAct.disabled=false;
      if(btnDeact)btnDeact.disabled=false;
    });
}
function updateDnsModeUI(mode){
  var isPub=mode==='public';
  var badge=document.getElementById('dns-mode-badge');
  var desc=document.getElementById('dns-mode-desc');
  var btnPub=document.getElementById('btn-mode-public');
  var btnPriv=document.getElementById('btn-mode-private');
  if(badge){
    badge.textContent=isPub?'PUBLIC':'PRIVATE';
    badge.style.background=isPub?'rgba(0,255,231,.15)':'rgba(255,45,107,.15)';
    badge.style.color=isPub?'var(--acc)':'var(--bad)';
    badge.style.borderColor=isPub?'rgba(0,255,231,.3)':'rgba(255,45,107,.3)';
  }
  if(desc){
    desc.innerHTML=isPub
      ?'<strong>Public:</strong> DNS query authentication is disabled. DoH (<code>/dns-query</code>, <code>/resolve</code>) and DoT (port 853) queries are freely resolved without requiring tokens or keys.'
      :'<strong>Private:</strong> DNS query authentication is enforced. Clients must provide Masterkey or HMAC token in headers or path.';
  }
  if(btnPub)btnPub.className=isPub?'btn btn-p':'btn btn-g';
  if(btnPriv)btnPriv.className=isPub?'btn btn-g':'btn btn-p';
}
function setDnsMode(mode){
  var btnPub=document.getElementById('btn-mode-public');
  var btnPriv=document.getElementById('btn-mode-private');
  if(btnPub)btnPub.disabled=true;
  if(btnPriv)btnPriv.disabled=true;
  api('/api/settings/dns-mode','POST',{mode:mode})
    .then(function(res){
      updateDnsModeUI(res.mode);
      if(_D&&_D.config)_D.config.dnsMode=res.mode;
      toast(res.mode==='public'?'DNS Mode: PUBLIC (Queries open to all)':'DNS Mode: PRIVATE (Authentication enforced)','ok');
    })
    .catch(function(err){
      toast('Failed to update DNS mode: '+(err.message||err),'bad');
    })
    .finally(function(){
      if(btnPub)btnPub.disabled=false;
      if(btnPriv)btnPriv.disabled=false;
    });
}
function genToken(){
  var p=document.getElementById('tok-path').value||(BASE+'/');
  var numEl=document.getElementById('tok-num');
  var unitEl=document.getElementById('tok-unit');
  var num=Math.max(1,parseInt(numEl?numEl.value:'1',10)||1);
  var unit=unitEl?unitEl.value:'d';
  var ttl=num+unit;
  var tokHdrs={'cache-control':'no-store','x-amardns-session':'1'};
  fetch(BASE+'/api/token?path='+encodeURIComponent(p)+'&ttl='+encodeURIComponent(ttl),{headers:tokHdrs}).then(function(r){
    return r.text().then(function(t){
      var j;try{j=JSON.parse(t);}catch(_){j={error:t||('HTTP '+r.status)};}
      if(!r.ok){var err=new Error(j.error||('HTTP '+r.status));err.status=r.status;throw err;}
      if(j && j.peerError) toast('Applied locally. Peer synchronization needs attention.', 'warn');
      return j;
    });
  }).then(function(d){
    document.getElementById('tok-url').value=location.origin+d.fullPath;
    document.getElementById('tok-result').style.display='';
    var unitNames={'h':'Hour','d':'Day','w':'Week','m':'Month','y':'Year'};
    var unitLabel=(unitNames[unit]||'Day')+(num>1?'s':'');
    document.getElementById('tok-exp').textContent='Expires in: '+num+' '+unitLabel+' ('+d.expiresIn+') · View-Only Scope';
    toast('Token generated ('+num+' '+unitLabel+')','ok');
  }).catch(function(e){toast(e.message,'er');});
}
function tokCopy(){
  var v=document.getElementById('tok-url').value;
  if(navigator.clipboard)navigator.clipboard.writeText(v).then(function(){toast('Copied','ok');});
  else{document.getElementById('tok-url').select();document.execCommand('copy');toast('Copied','ok');}
}
function resetCB(){
  uiConfirm('Reset all circuit breakers?', {
    title: 'CIRCUIT BREAKERS // RESET CONFIRMATION',
    confirmText: 'RESET CIRCUIT BREAKERS'
  }, function(ok){
    if(!ok) return;
    api('/api/reset-cb','POST').then(function(){toast('CBs reset','ok');go();}).catch(function(e){toast(e.message,'er');});
  });
}
function clearSH(){
  uiConfirm('Clear self-heal state?', {
    title: 'SELF-HEAL // CLEAR STATE CONFIRMATION',
    confirmText: 'CLEAR SELF-HEAL'
  }, function(ok){
    if(!ok) return;
    api('/api/self-heal','DELETE').then(function(){toast('Cleared','ok');go();}).catch(function(e){toast(e.message,'er');});
  });
}
function clearInc(){api('/api/incident','DELETE').then(function(){toast('Incident cleared','ok');go();}).catch(function(e){toast(e.message,'er');});}

// Binary Firmware Management
function renderRunningBuild(runtime){
  var version=document.getElementById('fw-cur-ver');
  if(version)version.textContent='v'+runtime.current_version;
  var build=document.getElementById('fw-running-build');
  if(build){
    build.textContent=runtime.running_build_tag ||
      (runtime.running_sha256 ? 'SHA-256 '+runtime.running_sha256.slice(0,12) : 'Unavailable');
    build.title=runtime.running_sha256 || '';
  }
}
var _updateAvailable = false;
var _updateCheckSequence = 0;

function setBinaryUpdateAvailable(available){
  _updateAvailable = available;
  var button = document.getElementById('btn-apply-update');
  if(button)button.disabled = !available || Boolean(_D && _D.isViewOnly);
}

function checkBinaryUpdate(){
  var sequence = ++_updateCheckSequence;
  setBinaryUpdateAvailable(false);
  var msg=document.getElementById('fw-msg');
  if(msg){msg.style.display='block';msg.style.background='rgba(0,229,204,0.1)';msg.style.color='var(--acc)';msg.textContent='Querying GitHub releases…';}
  api('/api/system/update/runtime').then(renderRunningBuild).catch(function(){});
  api('/api/system/update/check').then(function(d){
    if(sequence !== _updateCheckSequence)return;
    if(d.ok){
      setBinaryUpdateAvailable(d.update_available === true);
      var srcEl=document.getElementById('fw-source');
      var latEl=document.getElementById('fw-lat-ver');
      if(srcEl){srcEl.textContent=d.has_backup?'Active (/amardns) [Fallback Ready]':'Active (/amardns)';srcEl.style.color=d.has_backup?'var(--good)':'var(--acc)';}
      renderRunningBuild(d);
      if(latEl){latEl.textContent=d.latest_version;}
      if(msg){
        if(d.update_available){
          msg.style.background='rgba(0,255,100,0.15)';
          msg.style.color='var(--good)';
          msg.textContent='Update Available: '+d.latest_version+'. Click "Update Binary Now" to hot-deploy.';
        } else {
          msg.style.background='rgba(0,229,204,0.1)';
          msg.style.color='var(--acc)';
          msg.textContent='AmarDNS engine is up to date ('+d.latest_version+').';
        }
      }
    }
  }).catch(function(e){
    if(sequence !== _updateCheckSequence)return;
    if(msg){msg.style.display='block';msg.style.background='rgba(255,45,107,0.1)';msg.style.color='var(--bad)';msg.textContent='Update check failed: '+e.message;}
    toast(e.message,'er');
  });
}

function _fwLog(msg, color) {
  var c = document.getElementById('fw-log-console');
  if (!c) return;
  var d = new Date();
  var ts = d.toTimeString().split(' ')[0] + '.' + ('00' + d.getMilliseconds()).slice(-3);
  var div = document.createElement('div');
  div.style.color = color || '#94a3b8';
  div.style.fontSize = '9px';
  div.style.lineHeight = '1.45';
  div.textContent = '[' + ts + '] ' + msg;
  c.appendChild(div);
  c.scrollTop = c.scrollHeight;
}

function _fwSetProgress(pct, statusText, stepText) {
  var bar = document.getElementById('fw-progress-bar');
  var pctBadge = document.getElementById('fw-percent-badge');
  var statusBadge = document.getElementById('fw-status-badge');
  var stepLabel = document.getElementById('fw-step-label');
  if (bar) bar.style.width = pct + '%';
  if (pctBadge) pctBadge.textContent = pct + '%';
  if (statusBadge && statusText) statusBadge.textContent = statusText;
  if (stepLabel && stepText) stepLabel.textContent = stepText;
}

function _fwHidePanelAfterSuccess() {
  setTimeout(function() {
    var p = document.getElementById('fw-update-panel');
    if (p) {
      p.style.opacity = '0';
      p.style.transform = 'translateY(-8px)';
      setTimeout(function() {
        p.style.display = 'none';
        p.style.opacity = '1';
        p.style.transform = '';
      }, 500);
    }
  }, 3500);
}

var _allReleasesCache = [];
var _latestReleaseTag = null;
var _vpFilterMode = 'all';

function _resetSelectedVersion() {
  var ind = document.getElementById('fw-target-indicator');
  if (ind) ind.style.display = 'none';
}

function openVersionPicker() {
  var backdrop = document.getElementById('version-picker-backdrop');
  if (!backdrop) return;
  backdrop.classList.add('open');
  backdrop.setAttribute('aria-hidden', 'false');

  var curVerEl = document.getElementById('vp-cur-ver');
  var fwBuild = document.getElementById('fw-running-build');
  if (curVerEl && fwBuild) curVerEl.textContent = fwBuild.textContent;

  var searchIn = document.getElementById('vp-search-input');
  if (searchIn) {
    searchIn.value = '';
    setTimeout(function(){ searchIn.focus(); }, 150);
  }

  loadRemoteReleases();
}

function closeVersionPicker() {
  var backdrop = document.getElementById('version-picker-backdrop');
  if (backdrop) {
    backdrop.classList.remove('open');
    backdrop.setAttribute('aria-hidden', 'true');
  }
}

function loadRemoteReleases() {
  var listEl = document.getElementById('vp-release-list');
  var countEl = document.getElementById('vp-count-label');
  if (listEl) {
    listEl.innerHTML = '<div style="padding:30px 10px;text-align:center;color:var(--mut);font-family:var(--fm);font-size:11px">Querying GitHub Releases repository…</div>';
  }

  Promise.all([
    api('/api/system/update/releases'),
    api('/api/system/update/check').catch(function() { return null; })
  ]).then(function(results) {
    var d = results[0];
    var latest = results[1];
    _latestReleaseTag = latest && latest.ok ? latest.latest_version : null;
    if (d && d.ok && Array.isArray(d.releases)) {
      _allReleasesCache = d.releases;
      renderReleaseList();
    } else {
      if (listEl) listEl.innerHTML = '<div style="padding:20px;text-align:center;color:var(--bad)">No releases found or failed to parse response.</div>';
    }
  }).catch(function(e) {
    if (listEl) listEl.innerHTML = '<div style="padding:20px;text-align:center;color:var(--bad)">Failed to load releases: ' + escapeHtml(e.message) + '</div>';
    if (countEl) countEl.textContent = 'Error';
  });
}

function _updateVpFilterButtons() {
  var bAll = document.getElementById('vp-filter-all');
  var bStb = document.getElementById('vp-filter-stable');
  var bCmp = document.getElementById('vp-filter-compat');
  if (bAll) {
    bAll.style.borderColor = _vpFilterMode === 'all' ? 'var(--acc)' : 'var(--brd)';
    bAll.style.color = _vpFilterMode === 'all' ? 'var(--acc)' : 'var(--txt)';
  }
  if (bStb) {
    bStb.style.borderColor = _vpFilterMode === 'stable' ? 'var(--acc)' : 'var(--brd)';
    bStb.style.color = _vpFilterMode === 'stable' ? 'var(--acc)' : 'var(--txt)';
  }
  if (bCmp) {
    bCmp.style.borderColor = _vpFilterMode === 'compat' ? 'var(--acc)' : 'var(--brd)';
    bCmp.style.color = _vpFilterMode === 'compat' ? 'var(--acc)' : 'var(--txt)';
  }
}

function renderReleaseList() {
  var listEl = document.getElementById('vp-release-list');
  var countEl = document.getElementById('vp-count-label');
  var searchIn = document.getElementById('vp-search-input');
  var q = (searchIn ? searchIn.value : '').trim().toLowerCase();

  var filtered = _allReleasesCache.filter(function(r) {
    if (_vpFilterMode === 'stable' && r.prerelease) return false;
    if (_vpFilterMode === 'compat' && !r.has_binary) return false;
    if (q) {
      var matchTag = r.tag.toLowerCase().indexOf(q) !== -1;
      var matchName = (r.name || '').toLowerCase().indexOf(q) !== -1;
      var matchAge = (r.relative_age || '').toLowerCase().indexOf(q) !== -1;
      var matchDate = (r.published_at || '').toLowerCase().indexOf(q) !== -1;
      return matchTag || matchName || matchAge || matchDate;
    }
    return true;
  });

  if (countEl) countEl.textContent = filtered.length + ' release' + (filtered.length === 1 ? '' : 's') + ' available';

  if (!listEl) return;
  if (filtered.length === 0) {
    listEl.innerHTML = '<div style="padding:30px 10px;text-align:center;color:var(--mut);font-family:var(--fm);font-size:11px">No matching releases found. Try adjusting your search query.</div>';
    return;
  }

  listEl.innerHTML = '';
  filtered.forEach(function(r) {
    var row = document.createElement('div');
    row.style.background = 'rgba(6,12,24,0.7)';
    row.style.border = '1px solid ' + (r.is_current ? 'rgba(0,255,200,0.35)' : 'var(--brd)');
    row.style.borderRadius = '5px';
    row.style.padding = '9px 12px';
    row.style.display = 'flex';
    row.style.justifyContent = 'space-between';
    row.style.alignItems = 'center';
    row.style.gap = '12px';

    var left = document.createElement('div');
    left.style.minWidth = '0';
    left.style.flex = '1';

    var headerRow = document.createElement('div');
    headerRow.style.display = 'flex';
    headerRow.style.alignItems = 'center';
    headerRow.style.gap = '6px';
    headerRow.style.flexWrap = 'wrap';

    var tagSpan = document.createElement('span');
    tagSpan.style.fontFamily = 'var(--fm)';
    tagSpan.style.fontSize = '12px';
    tagSpan.style.fontWeight = '700';
    tagSpan.style.color = r.is_current ? 'var(--acc)' : 'var(--txt)';
    tagSpan.textContent = r.tag;
    headerRow.appendChild(tagSpan);

    if (r.is_current) {
      var badgeCur = document.createElement('span');
      badgeCur.className = 'badge';
      badgeCur.style.background = 'rgba(0,255,200,0.15)';
      badgeCur.style.color = 'var(--acc)';
      badgeCur.style.fontSize = '8.5px';
      badgeCur.textContent = 'CURRENT';
      headerRow.appendChild(badgeCur);
    }
    if (r.tag === _latestReleaseTag) {
      var badgeLat = document.createElement('span');
      badgeLat.className = 'badge';
      badgeLat.style.background = 'rgba(0,255,100,0.15)';
      badgeLat.style.color = 'var(--good)';
      badgeLat.style.fontSize = '8.5px';
      badgeLat.textContent = 'LATEST';
      headerRow.appendChild(badgeLat);
    }
    if (r.prerelease) {
      var badgePre = document.createElement('span');
      badgePre.className = 'badge';
      badgePre.style.background = 'rgba(255,170,0,0.15)';
      badgePre.style.color = 'var(--warn)';
      badgePre.style.fontSize = '8.5px';
      badgePre.textContent = 'PRE-RELEASE';
      headerRow.appendChild(badgePre);
    }
    if (r.has_binary) {
      var badgeBin = document.createElement('span');
      badgeBin.className = 'badge';
      badgeBin.style.background = 'rgba(0,180,255,0.12)';
      badgeBin.style.color = '#38bdf8';
      badgeBin.style.fontSize = '8.5px';
      badgeBin.textContent = 'STATIC MUSL';
      headerRow.appendChild(badgeBin);
    }

    left.appendChild(headerRow);

    var subRow = document.createElement('div');
    subRow.style.fontSize = '9.5px';
    subRow.style.color = 'var(--mut)';
    subRow.style.marginTop = '3px';
    subRow.style.fontFamily = 'var(--fm)';
    var pubDate = r.published_at ? r.published_at.split('T')[0] : '';
    subRow.textContent = (pubDate ? (pubDate + ' • ') : '') + r.relative_age + (r.name && r.name !== r.tag ? (' — ' + r.name) : '');
    left.appendChild(subRow);

    row.appendChild(left);

    var right = document.createElement('div');
    right.style.flexShrink = '0';

    if (r.is_current) {
      var actBtn = document.createElement('button');
      actBtn.className = 'btn btn-sm';
      actBtn.disabled = true;
      actBtn.style.opacity = '0.4';
      actBtn.style.fontSize = '9.5px';
      actBtn.style.padding = '3px 8px';
      actBtn.textContent = 'Active';
      right.appendChild(actBtn);
    } else {
      var instBtn = document.createElement('button');
      instBtn.className = 'btn btn-sm ' + (r.has_binary ? 'btn-ok' : 'btn-w');
      instBtn.style.fontSize = '9.5px';
      instBtn.style.padding = '3px 9px';
      instBtn.disabled = !r.has_binary;
      instBtn.textContent = r.has_binary ? 'Install ' + r.tag : 'Unavailable';
      instBtn.onclick = function() {
        closeVersionPicker();
        var ind = document.getElementById('fw-target-indicator');
        var selVer = document.getElementById('fw-selected-ver');
        if (ind && selVer) {
          selVer.textContent = r.tag;
          ind.style.display = 'block';
        }
        applyBinaryUpdate(r.tag);
      };
      right.appendChild(instBtn);
    }

    row.appendChild(right);
    listEl.appendChild(row);
  });
}

function applyBinaryUpdate(customVer) {
  if((_D && _D.isViewOnly) || (!customVer && !_updateAvailable))return;
  var targetVer = customVer || null;
  var label = targetVer ? ('version ' + targetVer) : 'the latest AmarDNS binary';
  uiConfirm('Download and hot-deploy ' + label + '? The server verifies the signature and restarts with the selected release.', {
    title: 'FIRMWARE // LIVE UPDATE CONFIRMATION',
    confirmText: targetVer ? ('INSTALL ' + targetVer) : 'START HOT-DEPLOY',
    type: 'accent'
  }, function(ok){
    if(!ok) return;
    var panel = document.getElementById('fw-update-panel');
    var logConsole = document.getElementById('fw-log-console');
    var msg = document.getElementById('fw-msg');
    if (msg) msg.style.display = 'none';
    if (logConsole) logConsole.innerHTML = '';
    if (panel) {
      panel.style.display = 'block';
      panel.style.opacity = '1';
      panel.style.transform = '';
    }

  _fwSetProgress(25, 'REQUESTING UPDATE…', 'Waiting for the server to verify the release');
  _fwLog('Requested update to ' + (targetVer || 'the latest release') + '.', 'var(--acc)');

  toast('Downloading and verifying update…', 'wl', 8000);

  var payload = targetVer ? { version: targetVer } : {};
  api('/api/system/update', 'POST', payload).then(function(d) {
    verifyBinaryRestart(d, 'Update');
  }).catch(function(e) {
    _fwSetProgress(100, 'UPDATE FAILED', 'Error');
    _fwLog('ERROR: ' + e.message, 'var(--bad)');
    if (msg) {
      msg.style.display = 'block';
      msg.style.background = 'rgba(255,45,107,0.15)';
      msg.style.color = 'var(--bad)';
      msg.textContent = 'Update failed: ' + e.message;
    }
    toast(e.message, 'er');
  });
  });
}

function verifyBinaryRestart(d, action) {
    _fwSetProgress(80, 'WAITING FOR RESTART…', 'Verifying the running version');
    _fwLog(d.message, 'var(--acc)');
    var attempts = 0;
    function verifyRestart() {
      attempts++;
      api('/api/system/update/runtime').then(function(runtime) {
        if (runtime.process_epoch === d.previous_epoch ||
            runtime.current_version !== d.installed_version ||
            (d.installed_sha256 && runtime.running_sha256 !== d.installed_sha256)) {
          throw new Error('The requested binary has not started');
        }
        var build = runtime.running_build_tag || 'v' + runtime.current_version;
        _fwSetProgress(100, action + ' COMPLETE', 'AmarDNS ' + build);
        _fwLog('Running AmarDNS ' + build, 'var(--good)');
        renderRunningBuild(runtime);
        toast(action + ' complete · ' + build, 'ok', 6000);
        _resetSelectedVersion();
        checkBinaryUpdate();
        _fwHidePanelAfterSuccess();
        setTimeout(go, 1500);
      }).catch(function() {
        if (attempts < 20) {
          setTimeout(verifyRestart, 1000);
        } else {
          _fwSetProgress(100, 'RESTART UNCONFIRMED', 'Check the running version before retrying');
          _fwLog('Could not confirm the requested version is running.', 'var(--warn)');
        }
      });
    }
    setTimeout(verifyRestart, 1000);
}

function rollbackBinaryUpdate() {
  uiConfirm('Restore a verified backup and restart AmarDNS?', {
    title: 'FIRMWARE // FALLBACK ROLLBACK CONFIRMATION',
    confirmText: 'RESTORE FALLBACK BACKUP',
    danger: true
  }, function(ok){
    if(!ok) return;
    var panel = document.getElementById('fw-update-panel');
    var logConsole = document.getElementById('fw-log-console');
    var msg = document.getElementById('fw-msg');
    if (msg) msg.style.display = 'none';
    if (logConsole) logConsole.innerHTML = '';
    if (panel) {
      panel.style.display = 'block';
      panel.style.opacity = '1';
      panel.style.transform = '';
    }

  _fwSetProgress(20, 'REQUESTING ROLLBACK…', 'Waiting for the server to verify the backup');
  _fwLog('Requested restoration of a signed backup.', 'var(--warn)');

  api('/api/system/rollback', 'POST').then(function(d) {
    verifyBinaryRestart(d, 'Rollback');
  }).catch(function(e) {
    _fwSetProgress(100, 'ROLLBACK FAILED', 'Error');
    _fwLog('ERROR: ' + e.message, 'var(--bad)');
    if (msg) {
      msg.style.display = 'block';
      msg.style.background = 'rgba(255,45,107,0.15)';
      msg.style.color = 'var(--bad)';
      msg.textContent = 'Rollback failed: ' + e.message;
    }
    toast(e.message, 'er');
  });
  });
}

// Nuclear wipe
function nuclearWipe(){
  var input=document.getElementById('nuke-confirm');
  if(input.value.trim()!=='NUKE'){toast('Type NUKE to confirm','er');return;}
  uiConfirm('Erase rules, learned data, caches, and logs, then restart with the deployed settings?', {
    title: 'Factory reset',
    confirmText: 'Erase and restart',
    danger: true
  }, function(ok){
    if(!ok)return;
    var btn=document.getElementById('btn-nuke');
    var result=document.getElementById('nuke-result');
    btn.disabled=true;
    result.textContent='Requesting reset…';
    api('/api/nuke-token').then(function(token){
      if(!token.nukeToken)throw new Error('Reset token unavailable');
      return api('/api/nuclear-wipe','POST',{confirm:'NUCLEAR_WIPE_CONFIRMED',nukeToken:token.nukeToken},token.machineId);
    }).then(function(reset){
      input.value='';
      result.textContent=reset.message+(reset.peerError?' '+reset.peerError:'');
      if(reset.peerError)toast(reset.peerError,'wl',12000);
      var attempts=0;
      function reconnect(){
        api('/api/status','GET',null,reset.machineId).then(function(){window.location.reload();})
          .catch(function(error){
            if(error.status===401||error.status===403){window.location.replace('/');return;}
            if(++attempts<40)setTimeout(reconnect,1500);
            else {result.textContent='Restart has not completed. Reopen the dashboard to check status.';btn.disabled=false;}
          });
      }
      setTimeout(reconnect,reset.peerError?8000:2000);
    }).catch(function(error){
      result.textContent='Reset failed: '+error.message;
      btn.disabled=false;
      toast(error.message,'er');
    });
  });
}

// API helper — header-only authorization (clean URL paths)
function api(p,method,body,instance){
  var o={method:method||'GET',headers:{'cache-control':'no-store','x-amardns-session':'1'}};
  var target=instance||_TARGET_INSTANCE;
  if(target&&target!=='rust-machine'&&target.length>=14){o.headers['fly-force-instance-id']=target;}
  if(body){o.headers['content-type']='application/json';o.body=JSON.stringify(body);}
  var qIdx=p.indexOf('?');
  var ep=qIdx!==-1?p.slice(0,qIdx):p;
  var q=qIdx!==-1?p.slice(qIdx):'';
  var u=BASE+ep+q;
  return fetch(u,o).then(function(r){
    return r.text().then(function(t){
      var j;try{j=JSON.parse(t);}catch(_){j={error:t||('HTTP '+r.status)};}
      if(!r.ok){var err=new Error(j.error||('HTTP '+r.status));err.status=r.status;throw err;}
      if(j && j.peerError) toast('Applied locally. Peer synchronization needs attention.', 'warn');
      return j;
    });
  });
}
function go(){
  if(_ref||document.hidden||_sleeping)return;_ref=true;
  var pill=document.getElementById('pill');
  var ac=new AbortController,tout=setTimeout(function(){ac.abort();},4000);
  var hdrs={accept:'application/json','cache-control':'no-store','x-amardns-session':'1'};
  if(_TARGET_INSTANCE&&_TARGET_INSTANCE!=='rust-machine'&&_TARGET_INSTANCE.length>=14){hdrs['fly-force-instance-id']=_TARGET_INSTANCE;}
  var statusUrl=BASE+'/api/status';
  fetch(statusUrl,{headers:hdrs,cache:'no-store',signal:ac.signal})
  .then(function(r){
    if(!r.ok)throw new Error('HTTP '+r.status);
    var srvInst=r.headers.get('fly-machine-id');
    if(srvInst&&srvInst!=='rust-machine'&&srvInst.length>=14&&!_TARGET_INSTANCE)_TARGET_INSTANCE=srvInst;
    return r.json();
  })
  .then(function(d){
    if(d&&d.node&&d.node.machineId&&d.node.machineId!=='rust-machine'&&d.node.machineId.length>=14&&!_TARGET_INSTANCE)_TARGET_INSTANCE=d.node.machineId;
    render(d);
    if(!_sleeping){
      pill.className='pill ok';
      st('pill-txt','Live');
      pill.title='Live · Auto-refreshing every 0.5s';
    }
    if(_bo!==500){_bo=500;_rst();}
  })
  .catch(function(e){
    dismissAppLoader();
    if(e&&e.message&&(e.message.includes('502')||e.message.includes('503')||e.name==='TypeError'))_TARGET_INSTANCE='';
    if(!_sleeping){
      pill.className='pill err';
      st('pill-txt','Error');
    }
    if(e&&e.name!=='AbortError')setAlert(e.message);
    _bo=Math.min(_bo*1.5,_BMAX);
    _rst();
  })
  .finally(function(){clearTimeout(tout);_ref=false;});
}
function _rst(){if(_tmr)clearInterval(_tmr);if(!document.hidden&&!_sleeping)_tmr=setInterval(go,_bo);}
function _enterSleep(){
  if(_sleeping)return;
  _sleeping=true;
  if(_tmr){clearInterval(_tmr);_tmr=null;}
  var pill=document.getElementById('pill');
  if(pill){
    pill.className='pill sleep';
    pill.title='Background tab paused · Returns live on focus';
  }
  st('pill-txt','Paused');
}
function _wakeUp(){
  _lastActive=Date.now();
  _sleeping=false;
  var pill=document.getElementById('pill');
  if(pill){
    pill.className='pill ok';
    pill.title='Live · Actively refreshing';
  }
  st('pill-txt','Live');
  _bo=500;
  go();
  _rst();
}
function _onUserActivity(){
  _lastActive=Date.now();
  if(_sleeping||!_tmr)_wakeUp();
}
['mousemove','mousedown','keydown','touchstart','scroll','wheel'].forEach(function(ev){
  window.addEventListener(ev,_onUserActivity,{passive:true});
});
window.addEventListener('focus',_wakeUp);
document.addEventListener('visibilitychange',function(){
  if(document.hidden){_enterSleep();}
  else{_wakeUp();}
});
if(_idleCheckTmr)clearInterval(_idleCheckTmr);
_idleCheckTmr=setInterval(function(){
  if(document.hidden){
    if(!_sleeping)_enterSleep();
  }else{
    if(_sleeping||!_tmr)_wakeUp();
  }
},1000);
go();_rst();
setTimeout(dismissAppLoader, 5000);
// ── CSP-compliant event wiring — no onclick/onkeydown/onchange in HTML ──────
document.querySelector('.tabs').addEventListener('click',function(e){var el=e.target.closest('.tab');if(el)tab(el);});
(function(){
var $ = function(id){return document.getElementById(id);};
function on(id,ev,fn){var el=$(id);if(el)el.addEventListener(ev,fn);}
on('btn-hm-lookup','click',hmLookup);
on('btn-log-autoscroll','click',function(){
  _logAutoScroll=!_logAutoScroll;
  this.textContent=_logAutoScroll?'Auto-Scroll: ON':'Auto-Scroll: OFF';
  this.className=_logAutoScroll?'btn btn-p':'btn btn-s';
  if(_logAutoScroll){var b=$('log-console-box');if(b)b.scrollTop=b.scrollHeight;}
});
on('btn-log-pause','click',function(){
  _logPaused=!_logPaused;
  this.textContent=_logPaused?'Resume':'Pause';
  this.className=_logPaused?'btn btn-p':'btn btn-s';
});
on('btn-log-clear','click',function(){
  _logs=[];
  _selectedLogId=null;
  renderLogs(_D);
});
on('log-filter-in','input',function(){
  _logFilter=this.value.trim();
  renderLogs(_D);
});
var protoFilters=$('log-proto-filters');
if(protoFilters){
  protoFilters.addEventListener('click',function(e){
    var btn=e.target.closest('.log-pbtn');
    if(!btn)return;
    protoFilters.querySelectorAll('.log-pbtn').forEach(function(b){b.classList.remove('active');});
    btn.classList.add('active');
    _filterProto=btn.dataset.p||'ALL';
    renderLogs(_D);
  });
}
var consoleBox=$('log-console-box');
if(consoleBox){
  consoleBox.addEventListener('click',function(e){
    var line=e.target.closest('.log-line');
    if(line){
      var id=Number(line.dataset.logId);
      if(_selectedLogId===id){_selectedLogId=null;}else{_selectedLogId=id;}
      renderLogs(_D);
    }
  });
  consoleBox.addEventListener('scroll',function(){
    var atBottom=Math.abs(consoleBox.scrollHeight-consoleBox.scrollTop-consoleBox.clientHeight)<20;
    _userScrolledLogs=!atBottom;
  });
}
var quickActions=$('param-quick-actions');
if(quickActions){
  quickActions.addEventListener('click',function(e){
    var btn=e.target.closest('button[data-act]');
    if(!btn)return;
    var act=btn.dataset.act;
    var dom=btn.dataset.dom;
    if(act==='block')addBlockManual(dom);
    else if(act==='wl')addWlManual(dom);
    else if(act==='heatmap')lookupHeatmap(dom);
  });
}

// BRAIN Tab Event Wiring
on('btn-brn-filter-all','click',function(){_brainFilter='all';renderBrainTerminal();});
on('btn-brn-filter-blk','click',function(){_brainFilter='blocks';renderBrainTerminal();});
on('btn-brn-filter-dga','click',function(){_brainFilter='dga';renderBrainTerminal();});
on('btn-brn-filter-safe','click',function(){_brainFilter='safe';renderBrainTerminal();});
on('brn-log-filter','input',function(){_brainSearch=this.value.trim();renderBrainTerminal();});

var brnTerminal=$('brain-terminal-body');
if(brnTerminal){
  brnTerminal.addEventListener('click',function(e){
    var line=e.target.closest('.brain-log-line');
    if(line){
      var id=Number(line.dataset.bid);
      var found=_brainDecisions.find(function(d){return d.id===id;});
      if(found){
        selectBrainDecision(found);
      }
    }
  });
}

on('btn-brn-block-sel','click',function(){
  var dom=$('brn-sel-domain')?$('brn-sel-domain').textContent.trim():'';
  if(dom&&dom!=='NO DOMAIN SELECTED')addBlockManual(dom);
});
on('btn-brn-wl-sel','click',function(){
  var dom=$('brn-sel-domain')?$('brn-sel-domain').textContent.trim():'';
  if(dom&&dom!=='NO DOMAIN SELECTED')addWlManual(dom);
});
on('btn-brn-sim-sel','click',function(){
  var dom=$('brn-sel-domain')?$('brn-sel-domain').textContent.trim():'';
  if(dom&&dom!=='NO DOMAIN SELECTED')runBrainSimulator(dom);
});

on('btn-brn-simulate','click',function(){runBrainSimulator();});
on('brn-sim-input','keydown',function(e){if(e.key==='Enter')runBrainSimulator();});
document.addEventListener('click',function(e){
  var preset=e.target.closest('.brain-preset-btn');
  if(preset&&preset.dataset.domain){
    runBrainSimulator(preset.dataset.domain);
    return;
  }
  var simAct=e.target.closest('button[data-simact]');
  if(simAct){
    var act=simAct.dataset.simact;
    var dom=simAct.dataset.dom;
    if(act==='block')addBlockManual(dom);
    else if(act==='wl')addWlManual(dom);
  }
});

// Coordinate Chart Metric Toggles & Hover Tooltip
['queries','unblockedPercent','domains','threats'].forEach(function(m){
  on('btn-chart-' + m, 'click', function(){
    _brainActiveMetric = m;
    document.querySelectorAll('.brain-chart-toggles .btn').forEach(function(b){
      b.classList.toggle('active', b.dataset.bmetric === m);
    });
    if (_brainData && _brainData.chart) {
      renderBrainCoordinateChart(_brainData.chart);
    }
  });
});

var chartBox = $('brain-coord-chart-box');
if (chartBox) {
  chartBox.addEventListener('mousemove', function(e) {
    var node = e.target.closest('.chart-point-node');
    var tt = $('brain-chart-tooltip');
    if (node && tt) {
      var rect = chartBox.getBoundingClientRect();
      var x = e.clientX - rect.left;
      var y = e.clientY - rect.top;
      tt.style.left = x + 'px';
      tt.style.top = y + 'px';
      tt.style.display = 'block';
      tt.innerHTML = '<span style="color:var(--acc);font-weight:700">' + escHtml(node.dataset.lbl) + '</span><br>' +
        escHtml(node.dataset.mtitle) + ': <b style="color:#fff">' + escHtml(node.dataset.val) + '</b> ' + escHtml(node.dataset.munit);
    } else if (tt && !e.target.closest('.brain-chart-tooltip')) {
      tt.style.display = 'none';
    }
  });
  chartBox.addEventListener('mouseleave', function() {
    var tt = $('brain-chart-tooltip');
    if (tt) tt.style.display = 'none';
  });
}

on('hm-lookup-in','keydown',function(e){if(e.key==='Enter')hmLookup();});
on('btn-clear-block','click',clearBlock);
on('btn-add-block','click',addBlock);
on('block-in','keydown',function(e){if(e.key==='Enter')addBlock();});
on('btn-clear-wl','click',clearWhitelist);
on('btn-add-wl','click',addWhitelist);
on('btn-refresh-wl-hits','click',loadWhitelist);
on('wl-in','keydown',function(e){if(e.key==='Enter')addWhitelist();});
on('btn-clear-bp','click',clearBypasslist);
on('btn-add-bp','click',addBypass);
on('bp-in','keydown',function(e){if(e.key==='Enter')addBypass();});
on('btn-is-allow','click',function(){setInstantBlocker(false);});
on('btn-is-block','click',function(){setInstantBlocker(true);});
on('btn-is-save','click',saveInstantBlockerSources);
on('btn-is-clear','click',clearInstantBlockerSources);
on('btn-export-brain','click',exportBrain);
on('btn-import-brain','click',function(){$('brain-import').click();});
on('btn-prune-noise','click',pruneNoise);
on('brain-import','change',function(){importBrain(this);});
on('btn-dga-test','click',dgaTest);
on('dga-in','keydown',function(e){if(e.key==='Enter')dgaTest();});
on('btn-block-active','click',function(){setBlockingMode(true);});
on('btn-block-deactive','click',function(){setBlockingMode(false);});
on('btn-mode-public','click',function(){setDnsMode('public');});
on('btn-mode-private','click',function(){setDnsMode('private');});
on('btn-gen-token','click',genToken);
on('tok-path','keydown',function(e){if(e.key==='Enter')genToken();});
on('btn-tok-copy','click',tokCopy);
on('btn-reset-cb','click',resetCB);
on('btn-clear-sh','click',clearSH);
on('btn-clear-inc','click',clearInc);
on('btn-check-update','click',checkBinaryUpdate);
on('btn-apply-update','click',function(){ applyBinaryUpdate(); });
on('btn-select-version','click',openVersionPicker);
on('version-picker-close','click',closeVersionPicker);
on('vp-btn-cancel','click',closeVersionPicker);
on('vp-filter-all','click',function(){_vpFilterMode='all';_updateVpFilterButtons();renderReleaseList();});
on('vp-filter-stable','click',function(){_vpFilterMode='stable';_updateVpFilterButtons();renderReleaseList();});
on('vp-filter-compat','click',function(){_vpFilterMode='compat';_updateVpFilterButtons();renderReleaseList();});
var _vpBackdrop=document.getElementById('version-picker-backdrop');
if(_vpBackdrop){
  _vpBackdrop.addEventListener('click',function(e){if(e.target===_vpBackdrop)closeVersionPicker();});
}
var _vpSearch=document.getElementById('vp-search-input');
if(_vpSearch){
  _vpSearch.addEventListener('input',renderReleaseList);
}
on('btn-rollback-update','click',rollbackBinaryUpdate);
on('btn-clear-machinelog','click',function(){var b=$('machine-logbox');if(b)b.innerHTML='<span style="color:var(--mut)">Log view cleared.</span>';});
var _mlb=document.getElementById('machine-logbox');
if(_mlb){_mlb.addEventListener('scroll',function(){_mlb._userScrolled=(_mlb.scrollTop+_mlb.clientHeight<_mlb.scrollHeight-20);});}
on('btn-nuke','click',nuclearWipe);
$('btags').addEventListener('click',function(e){
  var x=e.target.closest('.btag-x');
  if(x){
    var doms=x.dataset.domains?JSON.parse(x.dataset.domains):null;
    removeBlock(x,x.dataset.domain,x.dataset.auto==='1',doms);
    return;
  }
  var hdr=e.target.closest('.btag-group-hdr');
  if(hdr){
    toggleDomainGroup(hdr);
  }
});
$('wltags').addEventListener('click',function(e){
  var x=e.target.closest('.btag-x');
  if(x){
    var doms=x.dataset.domains?JSON.parse(x.dataset.domains):null;
    removeWhitelist(x,x.dataset.domain,doms);
    return;
  }
  var hdr=e.target.closest('.wltag-group-hdr');
  if(hdr){
    toggleDomainGroup(hdr);
  }
});
var _bptagsEl = $('bptags');
if (_bptagsEl) {
  _bptagsEl.addEventListener('click',function(e){
    var x=e.target.closest('.btag-x');
    if(x){
      var doms=x.dataset.domains?JSON.parse(x.dataset.domains):null;
      removeBypass(x,x.dataset.domain,doms);
      return;
    }
    var hdr=e.target.closest('.bptag-group-hdr');
    if(hdr){
      toggleDomainGroup(hdr);
    }
  });
}
}());

// Feature: Interactive Engine Console
var _consoleInitialized=false;
var _consoleHistory=[];
var _consoleHistIdx=-1;
var _consoleCommandsList=[];

function initConsole(){
  var outEl=document.getElementById('console-output');
  var inEl=document.getElementById('console-input');
  if(!outEl||!inEl)return;

  if(_D && _D.isViewOnly){
    outEl.innerHTML=
      '<div style="padding:50px 20px;text-align:center;font-family:var(--fm)">'+
        '<div style="font-size:18px;font-weight:700;color:var(--bad);margin-bottom:10px;letter-spacing:0.08em">ACCESS RESTRICTED</div>'+
        '<div style="font-size:14px;color:var(--txt);font-weight:700;margin-bottom:12px">This feature is only for Admin</div>'+
        '<div style="font-size:11px;color:var(--mut);max-width:520px;margin:0 auto;line-height:1.6">The interactive DNS engine console is strictly restricted to DNS_MASTER_KEY authentication. Regular HMAC tokens and view-only sessions cannot execute console commands.</div>'+
      '</div>';
    inEl.disabled=true;
    inEl.placeholder='This feature is only for Admin (DNS_MASTER_KEY required)';
    var sendBtn=document.getElementById('btn-console-send');
    if(sendBtn){sendBtn.disabled=true;sendBtn.style.opacity='0.4';sendBtn.style.cursor='not-allowed';}
    var chipsContainer=document.getElementById('console-chips');
    if(chipsContainer){chipsContainer.style.opacity='0.35';chipsContainer.style.pointerEvents='none';}
    return;
  }

  if(!_consoleInitialized){
    _consoleInitialized=true;

    // Fetch command list for auto-complete
    api('/api/console/commands').then(function(d){
      if(d&&d.commands)_consoleCommandsList=d.commands;
    }).catch(function(){});

    // Run initial banner
    runConsoleCommand('motd', true);

    // Event listeners for input
    inEl.addEventListener('keydown',function(e){
      if(e.key==='Enter'){
        e.preventDefault();
        var cmd=inEl.value.trim();
        if(cmd){
          _consoleHistory.push(cmd);
          _consoleHistIdx=_consoleHistory.length;
          inEl.value='';
          hideAutocomplete();
          runConsoleCommand(cmd);
        }
      }else if(e.key==='ArrowUp'){
        e.preventDefault();
        if(_consoleHistory.length>0){
          if(_consoleHistIdx>0)_consoleHistIdx--;
          inEl.value=_consoleHistory[_consoleHistIdx]||'';
        }
      }else if(e.key==='ArrowDown'){
        e.preventDefault();
        if(_consoleHistory.length>0){
          if(_consoleHistIdx<_consoleHistory.length-1){
            _consoleHistIdx++;
            inEl.value=_consoleHistory[_consoleHistIdx]||'';
          }else{
            _consoleHistIdx=_consoleHistory.length;
            inEl.value='';
          }
        }
      }else if(e.key==='Tab'){
        e.preventDefault();
        handleConsoleTab();
      }else if(e.key==='l'&&e.ctrlKey){
        e.preventDefault();
        clearConsoleBuffer();
      }else if(e.key==='Escape'){
        hideAutocomplete();
      }
    });

    inEl.addEventListener('input',function(){
      var val=inEl.value.trim().toLowerCase();
      if(!val){hideAutocomplete();return;}
      showAutocomplete(val);
    });

    var sendBtn=document.getElementById('btn-console-send');
    if(sendBtn){
      sendBtn.addEventListener('click',function(){
        var cmd=inEl.value.trim();
        if(cmd){
          _consoleHistory.push(cmd);
          _consoleHistIdx=_consoleHistory.length;
          inEl.value='';
          hideAutocomplete();
          runConsoleCommand(cmd);
        }
      });
    }

    var clrBtn=document.getElementById('btn-console-clear');
    if(clrBtn){
      clrBtn.addEventListener('click',clearConsoleBuffer);
    }

    var cpyBtn=document.getElementById('btn-console-copy');
    if(cpyBtn){
      cpyBtn.addEventListener('click',function(){
        var text=outEl.innerText;
        if(navigator.clipboard&&navigator.clipboard.writeText){
          navigator.clipboard.writeText(text).then(function(){
            toast('Console output copied to clipboard','ok');
          }).catch(function(){toast('Failed to copy output','er');});
        }
      });
    }

    // Quick preset chip clicks
    var chipsContainer=document.getElementById('console-chips');
    if(chipsContainer){
      chipsContainer.addEventListener('click',function(e){
        var chip=e.target.closest('.chip-cmd');
        if(chip&&chip.dataset.cmd){
          inEl.value=chip.dataset.cmd;
          inEl.focus();
        }
      });
    }
  }

  setTimeout(function(){inEl.focus();},100);
}

function clearConsoleBuffer(){
  var outEl=document.getElementById('console-output');
  if(outEl)outEl.innerHTML='<div style="color:var(--mut);font-size:10px;margin-bottom:8px">// Buffer cleared. Type "help" or "motd" to begin.</div>';
}

function runConsoleCommand(cmd, isInitial){
  var outEl=document.getElementById('console-output');
  if(!outEl)return;

  var lineEl=document.createElement('div');
  lineEl.className='console-line';

  if(!isInitial){
    var ts=new Date().toLocaleTimeString();
    var promptLine=document.createElement('div');
    promptLine.className='console-prompt-line';
    promptLine.innerHTML='<span><span style="color:var(--acc);font-weight:700">amardns » </span><span style="color:#ffffff">'+escapeHtml(cmd)+'</span></span><span style="font-size:9px;color:var(--mut)">'+ts+'</span>';
    lineEl.appendChild(promptLine);
  }

  var loadingEl=document.createElement('div');
  loadingEl.style.color='var(--mut)';
  loadingEl.style.fontSize='10px';
  loadingEl.textContent='Executing command in engine...';
  lineEl.appendChild(loadingEl);
  outEl.appendChild(lineEl);
  outEl.scrollTop=outEl.scrollHeight;

  api('/api/console/exec','POST',{command:cmd}).then(function(res){
    loadingEl.remove();
    if(res.output==='__CLEAR__'){
      clearConsoleBuffer();
      return;
    }
    var resEl=document.createElement('div');
    resEl.className='console-output-text';
    if(res.status==='error'){
      resEl.style.color='#ff2d6b';
      resEl.innerHTML=formatConsoleOutput(res.output||'Error executing command');
    }else{
      resEl.innerHTML=formatConsoleOutput(res.output||'');
    }
    if(!isInitial&&res.elapsed_ms!=null){
      var timeBadge=document.createElement('div');
      timeBadge.style.fontSize='9px';
      timeBadge.style.color='var(--mut)';
      timeBadge.style.textAlign='right';
      timeBadge.style.marginTop='4px';
      timeBadge.textContent='Completed in '+res.elapsed_ms.toFixed(2)+' ms';
      resEl.appendChild(timeBadge);
    }
    if(cmd.trim().toLowerCase()==='reboot'||cmd.trim().toLowerCase().indexOf('reboot')===0||cmd.trim().toLowerCase()==='restart'){
      toast('System is rebooting... Reconnecting in 3 seconds...','in');
      setTimeout(function(){window.location.reload();},3500);
    }
    lineEl.appendChild(resEl);
    outEl.scrollTop=outEl.scrollHeight;
  }).catch(function(err){
    loadingEl.remove();
    var errEl=document.createElement('div');
    errEl.className='console-output-text';
    errEl.style.color='#ff2d6b';
    errEl.textContent='Console Error: '+(err.message||'Failed to execute command');
    lineEl.appendChild(errEl);
    outEl.scrollTop=outEl.scrollHeight;
  });
}

function formatConsoleOutput(text){
  if(!text)return'';
  var escaped=escapeHtml(text);
  escaped=escaped.replace(/(── \[ .+? \] ──+)/g,'<span style="color:var(--acc);font-weight:700">$1</span>');
  escaped=escaped.replace(/(\b(?:ALLOW|HEALTHY|ACTIVE|YES|NOERROR|VALID|SECURE|PASSED|PASS)\b)/g,'<span style="color:#39ff14;font-weight:700">$1</span>');
  escaped=escaped.replace(/(\b(?:BLOCKED|BLOCK|OFFLINE|SERVFAIL|DEGRADED|ERROR|THREAT DETECTED|BOGUS|FAIL)\b)/g,'<span style="color:#ff2d6b;font-weight:700">$1</span>');
  escaped=escaped.replace(/(\b(?:ANOMALOUS|SUSPICIOUS|NXDOMAIN|DEGRADED|WARN)\b)/g,'<span style="color:#ffaa00;font-weight:700">$1</span>');
  escaped=escaped.replace(/(\b(?:DoH|DoT|UDP|TCP|DNSSEC)\b)/g,'<span style="color:#c084fc;font-weight:700">$1</span>');
  escaped=escaped.replace(/(\[\d+\/\d+\])/g,'<span style="color:var(--acc2);font-weight:700">$1</span>');
  return escaped;
}

function escapeHtml(str){
  if(!str)return'';
  return str.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#039;');
}

function showAutocomplete(val){
  var acEl=document.getElementById('console-autocomplete');
  if(!acEl)return;
  var matches=_consoleCommandsList.filter(function(c){
    return c.name.toLowerCase().startsWith(val)||c.syntax.toLowerCase().startsWith(val);
  });
  if(matches.length===0){hideAutocomplete();return;}

  var html=matches.slice(0,6).map(function(c,i){
    return '<div class="console-ac-item '+(i===0?'active':'')+'" data-cmd="'+escapeHtml(c.syntax.split(' ')[0])+'">'+
      '<div><b style="color:var(--acc)">'+escapeHtml(c.name)+'</b> <span style="color:var(--sub);font-size:9.5px">'+escapeHtml(c.syntax)+'</span></div>'+
      '<span style="color:var(--mut);font-size:9px">'+escapeHtml(c.category)+'</span>'+
    '</div>';
  }).join('');

  acEl.innerHTML=html;
  acEl.style.display='block';

  acEl.querySelectorAll('.console-ac-item').forEach(function(item){
    item.addEventListener('click',function(){
      var inEl=document.getElementById('console-input');
      if(inEl){
        inEl.value=item.dataset.cmd+' ';
        inEl.focus();
      }
      hideAutocomplete();
    });
  });
}

function hideAutocomplete(){
  var acEl=document.getElementById('console-autocomplete');
  if(acEl)acEl.style.display='none';
}

function handleConsoleTab(){
  var acEl=document.getElementById('console-autocomplete');
  var inEl=document.getElementById('console-input');
  if(!inEl)return;
  if(acEl&&acEl.style.display!=='none'){
    var active=acEl.querySelector('.console-ac-item.active')||acEl.querySelector('.console-ac-item');
    if(active&&active.dataset.cmd){
      inEl.value=active.dataset.cmd+' ';
      hideAutocomplete();
      return;
    }
  }
  var val=inEl.value.trim().toLowerCase();
  if(!val)return;
  var match=_consoleCommandsList.find(function(c){return c.name.toLowerCase().startsWith(val);});
  if(match){
    inEl.value=match.name+' ';
    hideAutocomplete();
  }
}

// Feature 8: Real-Time SSE Log Stream for live query monitoring
var _sseSource=null;
function initSSE(){
  if(typeof EventSource==='undefined'||_sseSource)return;
  try{
    var sseUrl=BASE+'/api/logs/stream';
    _sseSource=new EventSource(sseUrl);
    var _sseRenderTimer=null;
    _sseSource.onmessage=function(e){
      if(!e||!e.data)return;
      try{
        var item=JSON.parse(e.data);
        if(!item)return;
        if(item.type==='threat_feed_synced'){
          go();
          if(typeof toast==='function'){
            toast('Threat feed synced: '+Number(item.blockedCount||0).toLocaleString()+' rules loaded','ok',4000);
          }
          return;
        }
        if(item.type==='connected'||!item.domain)return;
        if(!_logPaused&&Array.isArray(_logs)){
          if(!_logs.some(function(x){return x.id===item.id;})){
            _logs.push(item);
            if(_logs.length>300)_logs.shift();
            if(!_sseRenderTimer){
              _sseRenderTimer=setTimeout(function(){
                _sseRenderTimer=null;
                renderLogs(_D||{});
              },80);
            }
          }
        }
      }catch(err){}
    };
    _sseSource.onerror=function(){
      if(_sseSource){_sseSource.close();_sseSource=null;setTimeout(initSSE,10000);}
    };
  }catch(e){}
}
initSSE();
if(typeof window!=='undefined'){
  window.initConsole=initConsole;
  window.runConsoleCommand=runConsoleCommand;
  window.clearConsoleBuffer=clearConsoleBuffer;
}

document.getElementById('reset-selected-version').addEventListener('click', _resetSelectedVersion);
