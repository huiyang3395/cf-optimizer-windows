package main

const indexHTML = `<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>CFOptimizer Windows — IP 优选</title>
<style>
:root{--bg:#0f1220;--card:#1a1f36;--line:#2c3358;--text:#e8ebff;--muted:#9aa3c7;--acc:#6c7cff;--ok:#2ecc8f;--warn:#ffb347;--bad:#ff6b81}
*{box-sizing:border-box}body{margin:0;font-family:"Microsoft YaHei",system-ui,sans-serif;background:var(--bg);color:var(--text)}
header{padding:16px 20px 8px;display:flex;align-items:baseline;gap:12px;flex-wrap:wrap}
h1{font-size:22px;margin:0}.sub{color:var(--muted);font-size:13px}
nav{display:flex;gap:8px;padding:8px 20px;flex-wrap:wrap}
nav button{background:var(--card);color:var(--text);border:1px solid var(--line);border-radius:8px;padding:8px 16px;cursor:pointer;font-size:15px}
nav button.on{background:var(--acc);border-color:var(--acc);color:#fff}
main{padding:8px 20px 40px;max-width:1280px;margin:auto}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px;margin:12px 0}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px}
label{font-size:13px;color:var(--muted);display:block;margin-bottom:4px}
input,select,textarea{width:100%;background:#12162b;color:var(--text);border:1px solid var(--line);border-radius:8px;padding:8px;font-size:14px}
textarea{min-height:90px}
button.act{background:var(--acc);color:#fff;border:0;border-radius:8px;padding:10px 22px;font-size:15px;cursor:pointer}
button.ghost{background:transparent;color:var(--text);border:1px solid var(--line);border-radius:8px;padding:9px 16px;cursor:pointer}
button:disabled{opacity:.45;cursor:default}
.row{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-top:12px}
table{width:100%;border-collapse:collapse;font-size:13.5px}
th,td{padding:7px 8px;border-bottom:1px solid var(--line);text-align:left;white-space:nowrap}
th{color:var(--muted);cursor:pointer;user-select:none}
tr.r:hover{background:#222949;cursor:pointer}
.badge{display:inline-block;padding:1px 8px;border-radius:99px;background:#26305c;font-size:12px}
.fine{color:var(--ok)}.coarse{color:var(--warn)}
#log{background:#0b0e1c;border:1px solid var(--line);border-radius:8px;padding:10px;height:150px;overflow:auto;font-family:Consolas,monospace;font-size:12.5px;white-space:pre-wrap}
progress{width:100%;height:14px}
.modal{display:none;position:fixed;inset:0;background:rgba(0,0,0,.65);z-index:9}
.modal .box{background:var(--card);max-width:760px;margin:4vh auto;border-radius:12px;padding:20px;max-height:90vh;overflow:auto}
pre{background:#0b0e1c;padding:10px;border-radius:8px;overflow:auto;font-size:12.5px;white-space:pre-wrap;word-break:break-all}
.small{font-size:12.5px;color:var(--muted)}
.tab{display:none}.tab.on{display:block}
.chk{display:flex;gap:6px;align-items:center}.chk input{width:auto}
</style></head><body>
<header><h1>CFOptimizer Windows</h1><span class="sub">扫描 · 测速 · 筛选 · 导出 — 每个结果都有依据 · v1.0.0</span></header>
<nav>
<button data-tab="scan" class="on">扫描测速</button>
<button data-tab="node">节点</button>
<button data-tab="tg">Telegram 频道</button>
<button data-tab="carrier">运营商</button>
<button data-tab="history">历史</button>
</nav>
<main>
<section id="tab-scan" class="tab on">
<div class="card">
<div class="grid">
<div><label>IP 来源</label><select id="source"><option value="official">Cloudflare 官方段直扫</option><option value="custom">自定义 IP / CIDR / 列表</option></select></div>
<div><label>候选数量</label><input id="count" type="number" value="1000" min="10" max="200000"></div>
<div><label>端口（逗号分隔）</label><input id="ports" value="443" title="TLS:443,2053,2083,2087,2096,8443 明文:80,8080,8880,2052,2082,2086,2095"></div>
<div><label>并发</label><input id="conc" type="number" value="200" min="10" max="1000"></div>
<div><label>每 IP 探测次数</label><input id="probes" type="number" value="3" min="1" max="10"></div>
<div><label>超时 ms</label><input id="timeout" type="number" value="2500" min="300" max="10000"></div>
<div><label>运营商（决定测速源）</label><select id="carrier"><option value="auto">自动</option><option value="cm">移动</option><option value="ct">电信</option><option value="cu">联通</option></select></div>
<div><label>测速源</label><select id="speedSource"><option value="auto">自动（按运营商）</option><option value="cloudflare">speed.cloudflare.com</option><option value="cf090227">cf.090227.xyz</option><option value="okl">speed.okl.abrdns.com</option><option value="custom">自定义大文件 URL</option></select></div>
<div><label>粗测个数（并行排序）</label><input id="coarseTop" type="number" value="100" min="0"></div>
<div><label>精测个数（串行真数）</label><input id="fineTop" type="number" value="20" min="0"></div>
<div><label>精测秒数/个</label><input id="fineSecs" type="number" value="4" min="1" max="30"></div>
<div><label>机房筛选（如 HKG,NRT，空=不限）</label><input id="coloFilter" placeholder="HKG,SIN,NRT"></div>
</div>
<div id="customBox" style="display:none;margin-top:12px"><label>自定义列表（IP、IP:端口、CIDR、CSV、导出的 txt 都可粘贴）</label>
<textarea id="customText" placeholder="104.16.1.1&#10;104.17.0.0/22&#10;172.64.5.5:8443#HKG"></textarea></div>
<div id="customSpeedBox" style="display:none;margin-top:12px"><label>自定义测速 URL</label>
<input id="customSpeed" placeholder="https://你的域名/10MB.bin"></div>
<div class="row">
<label class="chk"><input type="checkbox" id="refresh" checked> 扫描前刷新官网 IP 段</label>
<label class="chk"><input type="checkbox" id="upload"> 精测时测上传</label>
</div>
<div class="row">
<button class="act" id="startBtn" onclick="startScan()">开始扫描</button>
<button class="ghost" id="stopBtn" onclick="stopScan()" disabled>停止（保留已测）</button>
<span class="small" id="phaseText">就绪。粗测是共享带宽只用于排序；精测串行独占带宽，才是可引用的速度。</span>
</div>
<div class="row"><progress id="prog" value="0" max="100"></progress></div>
<div id="log" style="margin-top:10px"></div>
</div>

<div class="card">
<div class="grid">
<div><label>筛选：机房</label><input id="fColo" placeholder="HKG" oninput="render()"></div>
<div><label>筛选：延迟 ≤ ms</label><input id="fLat" type="number" placeholder="不限" oninput="render()"></div>
<div><label>筛选：速度 ≥ MB/s</label><input id="fSpeed" type="number" placeholder="不限" oninput="render()"></div>
<div><label>筛选：丢包 ≤ %</label><input id="fLoss" type="number" placeholder="不限" oninput="render()"></div>
<div><label>只看</label><select id="fOnly" onchange="render()"><option value="usable">可用（确认机房）</option><option value="connectable">可连通</option><option value="all">全部</option><option value="fine">已精测</option></select></div>
<div><label>导出 SNI/Host（Clash/sing-box）</label><input id="sni" value="speed.cloudflare.com"></div>
</div>
<div class="row">
<button class="ghost" onclick="copyTop()">复制前 20（IP:端口#机房 速度）</button>
<button class="ghost" onclick="doExport('txt')">导出 TXT</button>
<button class="ghost" onclick="doExport('csv')">导出 CSV（含证据）</button>
<button class="ghost" onclick="doExport('json')">导出 JSON（全证据）</button>
<button class="ghost" onclick="doExport('clash')">Clash YAML</button>
<button class="ghost" onclick="doExport('singbox')">sing-box JSON</button>
<span class="small" id="countText"></span>
</div>
<div style="overflow:auto;margin-top:10px"><table>
<thead><tr><th>#</th><th>IP:端口</th><th>机房</th><th>延迟中位</th><th>抖动</th><th>丢包</th><th>下载 MB/s</th><th>阶段</th><th>综合分</th><th>来源</th></tr></thead>
<tbody id="tbody"></tbody></table></div>
<p class="small">点任意一行看证据链：探测样本、trace 原文、测速源、实收字节、分片速度、分数构成。综合分 = 速度(≤50) + 延迟(≤30) + 稳定性(≤20)，构成在证据里逐项列出。</p>
</div>
</section>

<section id="tab-node" class="tab"><div class="card">
<label>节点链接（vless/vmess/trojan/ss/hysteria2/tuic，一行一个）或订阅链接 https://…</label>
<textarea id="nodeInput" placeholder="vless://uuid@域名:443?security=tls&amp;sni=域名&amp;type=ws&amp;host=域名&amp;path=/路径#名字"></textarea>
<div class="row"><button class="act" onclick="parseNodes()">解析并探测端点</button><span class="small" id="nodeNote"></span></div>
<p class="small">本版做：解析、端点 TCP/TLS 探测、把地址换成优选 IP（保留 SNI/Host/凭据）导出新链接。隧道内全程测速（数据面）在实施方案第二阶段，界面不拿端点延迟冒充隧道速度。节点链接只存本机内存，不上传。</p>
<div id="nodeList"></div>
</div></section>

<section id="tab-tg" class="tab"><div class="card">
<div class="grid">
<div><label>频道名（t.me/s/ 后面那段）</label><input id="tgChannel" value="C_CFly"></div>
<div><label>抓取页数</label><input id="tgPages" type="number" value="3" min="1" max="50"></div>
</div>
<div class="row"><button class="act" onclick="fetchTG()">拉取频道 IP</button>
<button class="ghost" id="tgScanBtn" onclick="scanTG()" disabled>送去扫描实测</button>
<span class="small" id="tgNote"></span></div>
<div id="tgList" style="margin-top:10px"></div>
</div></section>

<section id="tab-carrier" class="tab"><div class="card">
<div class="row"><button class="act" onclick="detectCarrier()">检测本机运营商</button>
<span class="small">多源交叉：Cloudflare trace + ip-api + ipwho.is，每源原始回答都列出，结论注明依据。</span></div>
<div id="carrierOut" style="margin-top:12px"></div>
</div></section>

<section id="tab-history" class="tab"><div class="card">
<div class="row"><button class="act" onclick="loadHistory()">刷新历史</button><span class="small" id="histNote"></span></div>
<div id="histList" style="margin-top:10px"></div>
</div></section>
</main>

<div class="modal" id="modal" onclick="if(event.target==this)this.style.display='none'">
<div class="box"><div class="row" style="justify-content:space-between;margin:0">
<b id="modalTitle">证据链</b><button class="ghost" onclick="document.getElementById('modal').style.display='none'">关闭</button></div>
<div id="modalBody"></div></div></div>

<script>
var results=[],sortKey='score',tgEntries=[],nodes=[];
document.querySelectorAll('nav button').forEach(function(b){b.onclick=function(){
 document.querySelectorAll('nav button').forEach(function(x){x.classList.remove('on')});
 document.querySelectorAll('.tab').forEach(function(x){x.classList.remove('on')});
 b.classList.add('on');document.getElementById('tab-'+b.dataset.tab).classList.add('on');
 if(b.dataset.tab==='history')loadHistory();
}});
document.getElementById('source').onchange=function(){document.getElementById('customBox').style.display=this.value==='custom'?'block':'none'};
document.getElementById('speedSource').onchange=function(){document.getElementById('customSpeedBox').style.display=this.value==='custom'?'block':'none'};
function esc(s){return String(s==null?'':s).replace(/[&<>"]/g,function(c){return{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]})}
function num(id){return parseFloat(document.getElementById(id).value)||0}
function options(){return{source:document.getElementById('source').value,
 customText:document.getElementById('customText').value,
 count:num('count'),ports:document.getElementById('ports').value.split(',').map(function(x){return parseInt(x)}).filter(Boolean),
 concurrency:num('conc'),probes:num('probes'),timeoutMs:num('timeout'),
 carrier:document.getElementById('carrier').value,speedSource:document.getElementById('speedSource').value,
 customSpeed:document.getElementById('customSpeed').value,
 coarseTop:num('coarseTop'),fineTop:num('fineTop'),coarseSecs:1.5,fineSecs:num('fineSecs'),
 testUpload:document.getElementById('upload').checked,
 coloFilter:document.getElementById('coloFilter').value.split(',').map(function(x){return x.trim().toUpperCase()}).filter(Boolean),
 refreshRange:document.getElementById('refresh').checked}}
function startScan(cands){
 var body={options:options()};if(cands)body.candidates=cands;
 fetch('/api/scan/start',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)})
 .then(function(r){if(!r.ok)return r.text().then(function(t){alert(t)});poll()});
}
function stopScan(){fetch('/api/scan/stop',{method:'POST'})}
var polling=false;
function poll(){if(polling)return;polling=true;
 (function tick(){fetch('/api/state').then(function(r){return r.json()}).then(function(s){
  results=s.results||[];
  document.getElementById('log').textContent=(s.log||[]).join('\n');
  var lg=document.getElementById('log');lg.scrollTop=lg.scrollHeight;
  document.getElementById('prog').value=s.total?Math.round(s.done/s.total*100):0;
  var phase={idle:'就绪',starting:'准备中',scan:'扫描中', 'coarse-speed':'粗测下载中','fine-speed':'精测下载中（串行）',done:'完成',cancelled:'已取消'}[s.phase]||s.phase;
  document.getElementById('phaseText').textContent=phase+' · '+s.done+'/'+s.total+(s.rangeNote?' · '+s.rangeNote:'');
  document.getElementById('startBtn').disabled=s.running;
  document.getElementById('stopBtn').disabled=!s.running;
  render();
  if(s.running)setTimeout(tick,700);else polling=false;
 }).catch(function(){polling=false})})();
}
function filtered(){
 var colo=document.getElementById('fColo').value.trim().toUpperCase();
 var lat=num('fLat'),sp=num('fSpeed'),loss=document.getElementById('fLoss').value;
 var only=document.getElementById('fOnly').value;
 return results.filter(function(r){
  if(only==='usable'&&!(r.connectable&&r.colo))return false;
  if(only==='connectable'&&!r.connectable)return false;
  if(only==='fine'&&r.speedStage!=='fine')return false;
  if(colo&&r.colo!==colo)return false;
  if(lat&&(r.latencyMs==null||r.latencyMs>lat))return false;
  if(sp&&(r.downloadMBps==null||r.downloadMBps<sp))return false;
  if(loss!==''&&r.lossPercent>parseFloat(loss))return false;
  return true});
}
function render(){
 var rows=filtered();
 document.getElementById('countText').textContent='显示 '+rows.length+' / 共 '+results.length+' 条';
 var html='';
 rows.slice(0,500).forEach(function(r,i){
  html+='<tr class="r" onclick="showEvidence('+results.indexOf(r)+')"><td>'+(i+1)+'</td><td>'+esc(r.ip)+':'+r.port+'</td>'+
  '<td><span class="badge">'+esc(r.colo||'—')+'</span></td>'+
  '<td>'+(r.latencyMs!=null?r.latencyMs.toFixed(0)+' ms':'—')+'</td>'+
  '<td>'+(r.jitterMs!=null?r.jitterMs.toFixed(0):'—')+'</td>'+
  '<td>'+r.lossPercent+'%</td>'+
  '<td>'+(r.downloadMBps!=null?r.downloadMBps.toFixed(2):'—')+'</td>'+
  '<td class="'+(r.speedStage==='fine'?'fine':'coarse')+'">'+(r.speedStage==='fine'?'精测':r.speedStage==='coarse'?'粗测':'—')+'</td>'+
  '<td>'+r.score+'</td><td>'+esc(r.source)+'</td></tr>'});
 document.getElementById('tbody').innerHTML=html||'<tr><td colspan="10" class="small">暂无结果，先开始一次扫描。</td></tr>';
}
function showEvidence(i){
 var r=results[i];if(!r)return;
 document.getElementById('modalTitle').textContent=r.ip+':'+r.port+' 证据链';
 var e=r.evidence||{};
 var samples=(r.speedSamples||[]).map(function(s){return s.atMs+'ms 累计'+s.bytes+'B 片速'+s.mbps+'MB/s'}).join('\n');
 var parts=Object.keys(r.scoreParts||{}).map(function(k){return k+' = '+r.scoreParts[k].toFixed(1)}).join('，');
 document.getElementById('modalBody').innerHTML=
 '<p>机房 <b>'+esc(r.colo||'未确认')+'</b> 地区 '+esc(r.loc||'—')+' · 延迟中位 '+(r.latencyMs!=null?r.latencyMs+'ms':'—')+
 '（样本 '+(r.samplesMs||[]).join(' / ')+' ms）· 丢包 '+r.lossPercent+'% · '+(r.tlsVersion||'')+'</p>'+
 '<p>下载 '+(r.downloadMBps!=null?'<b>'+r.downloadMBps+' MB/s</b>（'+(r.speedStage==='fine'?'精测':'粗测')+'，平均 '+r.downloadAvgMBps+'，峰值 '+r.peakMBps+'）':'未测')+
 (r.uploadMBps!=null?' · 上传 '+r.uploadMBps+' MB/s':'')+'</p>'+
 '<p>综合分 '+r.score+' = '+esc(parts)+'</p>'+
 '<h4>方法（每一步怎么测的）</h4><pre>'+esc((e.method||[]).join('\n'))+'</pre>'+
 (e.traceRaw?'<h4>/cdn-cgi/trace 原文</h4><pre>'+esc(e.traceRaw)+'</pre>':'')+
 (samples?'<h4>下载分片（250ms 一片）</h4><pre>'+esc(samples)+'</pre>':'')+
 ((e.probeErrors||[]).length?'<h4>探测失败记录</h4><pre>'+esc(e.probeErrors.join('\n'))+'</pre>':'')+
 ((e.notes||[]).length?'<h4>备注</h4><pre>'+esc(e.notes.join('\n'))+'</pre>':'')+
 (r.error?'<p style="color:var(--bad)">'+esc(r.error)+'</p>':'')+
 '<p class="small">测试时间 '+esc(r.testedAt)+' · 来源 '+esc(r.source)+'</p>';
 document.getElementById('modal').style.display='block';
}
function copyTop(){
 var rows=filtered().slice(0,20).map(function(r){
  return r.ip+':'+r.port+(r.colo?'#'+r.colo:'')+(r.downloadMBps!=null?' '+r.downloadMBps.toFixed(2)+'MB/s':'')}).join('\n');
 navigator.clipboard.writeText(rows).then(function(){alert('已复制前 '+Math.min(20,filtered().length)+' 条')});
}
function doExport(fmt){
 fetch('/api/export',{method:'POST',headers:{'Content-Type':'application/json'},
 body:JSON.stringify({format:fmt,sni:document.getElementById('sni').value,results:filtered()})})
 .then(function(r){return r.blob()}).then(function(b){
  var a=document.createElement('a');a.href=URL.createObjectURL(b);
  a.download='cf-optimizer.'+({txt:'txt',csv:'csv',json:'json',clash:'yaml',singbox:'json'}[fmt]);a.click()});
}
function parseNodes(){
 document.getElementById('nodeNote').textContent='解析中…';
 fetch('/api/node/parse',{method:'POST',headers:{'Content-Type':'application/json'},
 body:JSON.stringify({input:document.getElementById('nodeInput').value,probe:true})})
 .then(function(r){return r.json()}).then(function(d){
  if(d.error){document.getElementById('nodeNote').textContent=d.error;return}
  nodes=d.nodes||[];document.getElementById('nodeNote').textContent=d.note;
  var best=results.filter(function(r){return r.connectable&&r.colo})[0];
  document.getElementById('nodeList').innerHTML=nodes.map(function(n,i){
   return '<div class="card" style="margin:8px 0"><b>'+esc(n.name)+'</b> <span class="badge">'+esc(n.scheme)+'</span> '+
   esc(n.address)+':'+n.port+' · SNI '+esc(n.sni||'—')+' · 传输 '+esc(n.transport||'tcp')+
   '<br><span class="small">端点探测：'+(n.probeMs!=null?n.probeMs+' ms':'失败 '+esc(n.probeErr||''))+' '+(n.tlsInfo?esc(n.tlsInfo):'')+'</span>'+
   '<div class="row"><input id="nodeIP'+i+'" placeholder="优选 IP" value="'+(best?best.ip:'')+'" style="max-width:220px">'+
   '<button class="ghost" onclick="replaceNode('+i+')">换成这个 IP 并复制新链接</button></div>'+
   '<pre id="nodeOut'+i+'" style="display:none"></pre></div>'}).join('');
 });
}
function replaceNode(i){
 var ip=document.getElementById('nodeIP'+i).value.trim();if(!ip){alert('先填优选 IP（先扫描一次会自动填最快的）');return}
 fetch('/api/node/replace',{method:'POST',headers:{'Content-Type':'application/json'},
 body:JSON.stringify({node:nodes[i],ip:ip,tag:'优选'})})
 .then(function(r){return r.json()}).then(function(d){
  var out=document.getElementById('nodeOut'+i);out.style.display='block';out.textContent=d.link||d.error;
  if(d.link)navigator.clipboard.writeText(d.link)});
}
function fetchTG(){
 document.getElementById('tgNote').textContent='拉取中…';
 fetch('/api/telegram',{method:'POST',headers:{'Content-Type':'application/json'},
 body:JSON.stringify({channel:document.getElementById('tgChannel').value,pages:num('tgPages')})})
 .then(function(r){return r.json()}).then(function(d){
  if(d.error){document.getElementById('tgNote').textContent=d.error;return}
  tgEntries=d.entries||[];document.getElementById('tgNote').textContent=d.note;
  document.getElementById('tgScanBtn').disabled=!tgEntries.length;
  document.getElementById('tgList').innerHTML='<table><tr><th>IP:端口</th><th>标签</th><th>发布时间</th><th>原文</th></tr>'+
   tgEntries.slice(0,200).map(function(e){return '<tr><td>'+esc(e.ip)+':'+e.port+'</td><td>'+esc(e.label||'')+
   '</td><td>'+esc(e.postedAt||'')+'</td><td class="small">'+esc(e.context||'')+'</td></tr>'}).join('')+'</table>';
 });
}
function scanTG(){
 document.querySelector('[data-tab="scan"]').click();
 startScan(tgEntries.map(function(e){return{ip:e.ip,port:e.port,source:'Telegram频道'}}));
}
function detectCarrier(){
 document.getElementById('carrierOut').innerHTML='检测中…';
 fetch('/api/carrier',{method:'POST'}).then(function(r){return r.json()}).then(function(d){
  document.getElementById('carrierOut').innerHTML=
  '<p>出口 IP <b>'+esc(d.ip||'—')+'</b> · 运营商 <b>'+esc(d.carrier||'未识别')+'</b>（依据：'+esc(d.decidedBy||'无')+'）'+
  ' · ASN '+d.asn+' · '+esc(d.org||'')+' · '+esc(d.location||'')+' · CF 机房 '+esc(d.colo||'—')+'</p>'+
  '<p>'+esc(d.advice)+'</p><h4>每个源的原始回答</h4><pre>'+
  esc((d.sources||[]).map(function(s){return (s.ok?'[成功] ':'[失败] ')+s.name+'：'+s.detail}).join('\n'))+'</pre>';
  var map={'移动':'cm','电信':'ct','联通':'cu'};
  if(map[d.carrier])document.getElementById('carrier').value=map[d.carrier];
 });
}
function loadHistory(){
 fetch('/api/history').then(function(r){return r.json()}).then(function(d){
  document.getElementById('histNote').textContent='数据目录：'+d.dataDir+'（本机保存，不上传）';
  var runs=d.runs||[];
  document.getElementById('histList').innerHTML=runs.length?'<table><tr><th>时间</th><th>候选</th><th>可用</th><th>最佳</th><th></th></tr>'+
   runs.map(function(r){return '<tr><td>'+esc(r.startedAt)+'</td><td>'+r.total+'</td><td>'+r.usable+'</td><td>'+esc(r.best||'')+
   '</td><td><button class="ghost" onclick="openHistory(\''+r.id+'\')">载入结果</button> '+
   '<button class="ghost" onclick="delHistory(\''+r.id+'\')">删除</button></td></tr>'}).join('')+'</table>'
   :'<p class="small">暂无历史，扫描一次后自动保存。</p>';
 });
}
function openHistory(id){
 fetch('/api/history?id='+id).then(function(r){return r.json()}).then(function(d){
  results=d.results||[];document.querySelector('[data-tab="scan"]').click();render();
  document.getElementById('phaseText').textContent='已载入历史 '+id+'（'+results.length+' 条）';
 });
}
function delHistory(id){fetch('/api/history?id='+id,{method:'DELETE'}).then(loadHistory)}
poll();
</script></body></html>`
